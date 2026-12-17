use super::*;
use crate::box_actor::PACKAGE_CHECK_DEADLINE;
use boxes::daemon::composer::ComposeOutcome;
use boxes::wire::request::{BoxStep, ContributionVerdict, WireContribution};
use common::SpecHash;
use paths::HostAbsPath;
use std::collections::HashSet;
use std::io::ErrorKind;
use tempfile::TempDir;

/// A stand-in for the client-side project path a box record
/// carries — the identity the composer stamps onto the project's
/// contributions, distinct from the daemon workspace it reads.
fn declared_path() -> paths::HostAbsPath {
    paths::HostAbsPath::try_new("/home/dev/myproject").unwrap()
}

/// Resolves the box's live actor and peeks its held
/// [`Composition`](boxes::core::compose::Composition).
async fn peek_composition(
    mngr: &BoxManagerHandle,
    id: BoxId,
) -> Arc<boxes::core::compose::Composition> {
    mngr.get_box(BoxKeyPredicate::Id(id))
        .await
        .expect("get_session succeeds")
        .expect("session resolves")
        .peek_composition()
        .await
        .expect("the session actor should hold a composition")
}

/// Resolves the box's live actor.
async fn box_handle(mngr: &BoxManagerHandle, id: BoxId) -> BoxHandle {
    mngr.get_box(BoxKeyPredicate::Id(id))
        .await
        .expect("get_session succeeds")
        .expect("session resolves")
}

/// Writes `contents` as the project mfile in the session's daemon-side
/// workspace, standing in for the client's `WorkspaceFilesTarZst`
/// upload. The compose path reads the mfile off that workspace, so
/// tests that want `configure_loadout` to see a project seed it here
/// between `create_session` and `configure_loadout` — exactly the
/// spot a real client's upload lands in.
async fn seed_workspace_mfile(mngr: &BoxManagerHandle, id: BoxId, contents: &str) {
    let paths = box_handle(mngr, id).await.paths().await.unwrap();
    tokio::fs::write(
        paths.working.as_utf8_path().join(mfile::MFILE_NAME),
        contents,
    )
    .await
    .unwrap();
}

/// Creates a box, seeds `mfile` into its workspace, and configures
/// its loadout with an empty client contribution — the whole create
/// flow a client drives, in one call. Returns the manager and the id
/// alongside the compose outcome.
async fn create_and_configure(
    mfile: &str,
) -> (
    TempDir,
    TempDir,
    BoxManagerHandle,
    BoxId,
    Option<boxes::wire::request::ContributionResponse>,
) {
    let (state, cache, mngr) = manager().await;
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    seed_workspace_mfile(&mngr, id, mfile).await;
    let response = box_handle(&mngr, id)
        .await
        .configure_loadout(WireContribution::default())
        .await
        .expect("configuring the loadout should succeed");
    (state, cache, mngr, id, response)
}

/// A project mfile whose `[defaults.session.env_vars]` entry forces the composer down
/// the Pending path: a daemon-collected var must be gated by the client.
const PENDING_VAR_MFILE: &str = "[defaults.session.env_vars]\nRUST_LOG = \"info\"\n";

/// Drives a box to the point of awaiting a verdict: created,
/// workspace seeded with [`PENDING_VAR_MFILE`], loadout configured and
/// come back `Pending`. Returns the manager, the id, and the wire
/// response carrying the pending var.
async fn create_pending_box() -> (
    TempDir,
    TempDir,
    BoxManagerHandle,
    BoxId,
    boxes::wire::request::ContributionResponse,
) {
    let (state, cache, mngr, id, response) = create_and_configure(PENDING_VAR_MFILE).await;
    let response = response.expect("a daemon-side var should pend, not finalize");
    (state, cache, mngr, id, response)
}

/// An approve-everything verdict for the given pending response.
fn approve_all(
    id: BoxId,
    response: &boxes::wire::request::ContributionResponse,
) -> ContributionVerdict {
    ContributionVerdict {
        session_id: id,
        vars: response
            .vars
            .iter()
            .map(|pv| boxes::wire::policy::WireVarVerdict::Approved {
                id: pv.id,
                value: boxes::wire::primitives::WireResolvedVar {
                    name: pv.name.clone(),
                    value: "info".into(),
                    carries_user_data: true,
                },
            })
            .collect(),
        attachments: vec![],
        lifecycle_hooks: vec![],
    }
}

fn sample_config() -> minimald_rpc::BoxConfig {
    minimald_rpc::BoxConfig {
        name: Some("doomed".to_string()),
        project_path: HostAbsPath::try_new("/proj").unwrap(),
        network: boxes::NetworkMode::default(),
        policy: Default::default(),
        task_addresses: Vec::new(),
        box_id: None,
        box_addresses: None,
        hooks_enabled: true,
        ends_with_run: false,
        attrs: Default::default(),
        sealed_deliveries: Vec::new(),
        root_certificate: None,
        host_trusted_cas: Vec::new(),
        creating_verb: minimald_rpc::CreatingVerb::Session,
        project_root: None,
        host_ip_registration: None,
        project_name: None,
    }
}

/// Test helper: create a session via the in-process manager actor (not
/// RPC) and configure its loadout against an empty workspace, so it
/// lands `Active` with an empty composition — the shape most lifecycle
/// tests want.
async fn create_active_box(mngr: &BoxManagerHandle) -> BoxId {
    create_active_box_with(mngr, sample_config()).await
}

/// [`create_active_box`] with a caller-supplied config.
/// Drives the whole `CreateSession → ConfigureLoadout →
/// FinalizeSession` sequence in-process so the returned
/// session's record is `Active` (attachable, hostname
/// registered). No attachments for these fixtures, so the
/// composition-empty short-circuit in `finalize` covers the
/// marker precondition.
async fn create_active_box_with(mngr: &BoxManagerHandle, config: minimald_rpc::BoxConfig) -> BoxId {
    create_active_box_contributing(mngr, config, WireContribution::default()).await
}

/// [`create_active_box_with`] carrying a client contribution —
/// the way a test gets lifecycle hooks into a box's composition.
async fn create_active_box_contributing(
    mngr: &BoxManagerHandle,
    config: minimald_rpc::BoxConfig,
    contribution: WireContribution,
) -> BoxId {
    let id = mngr.create_session(config, None).await.unwrap();
    let handle = box_handle(mngr, id).await;
    let response = handle
        .configure_loadout(contribution)
        .await
        .expect("configuring an empty loadout should succeed");
    assert!(response.is_none(), "an empty loadout should finalize");
    handle
        .finalize()
        .await
        .expect("finalize should succeed for an attachmentless composition");
    id
}

async fn manager() -> (TempDir, TempDir, BoxManagerHandle) {
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let mngr = manager_over(state.path(), cache.path()).await;
    (state, cache, mngr)
}

/// A manager rooted at existing state and cache directories, so a
/// test can stand a second one up over the first's store — the way
/// a daemon restart sees a box it never started.
async fn manager_over(state: &std::path::Path, cache: &std::path::Path) -> BoxManagerHandle {
    manager_over_with(state, cache, graph::LocalLinks::Refuse).await
}

/// A manager whose boxes follow a link to a repository on this machine,
/// as no daemon does today (inbox#1258): for a test whose upstream must
/// resolve offline.
async fn manager_following_local_links() -> (TempDir, TempDir, BoxManagerHandle) {
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    let mngr = manager_over_with(state.path(), cache.path(), graph::LocalLinks::Follow).await;
    (state, cache, mngr)
}

async fn manager_over_with(
    state: &std::path::Path,
    cache: &std::path::Path,
    local_links: graph::LocalLinks,
) -> BoxManagerHandle {
    let state = state.to_path_buf();
    let cache = cache.to_path_buf();
    // These tests never start an `OwnIp` launch (they use the mock
    // launcher), so the switch is never spawned; a placeholder binary path
    // is sufficient.
    let switch = Arc::new(Mutex::new(crate::net::SwitchClient::new(
        "/nonexistent/gvproxy",
        state.join("gvproxy"),
    )));
    // Tests use per-TempDir cache/state dirs so they don't pollute the
    // shared daemon paths a real invocation would touch.
    let mctx_config = mctx::ConfigBuilder::new()
        .with_cache_dir(&cache)
        .with_state_dir(&state)
        .with_daemon_id("test".to_string())
        .with_box_local_links(local_links)
        .build()
        .unwrap();
    let daemon_ctx = Arc::new(mctx::DaemonContext::init(mctx_config).unwrap());
    // `false`: these tests run the default the build ships, not the
    // opt-out.
    // The proxy identity is read under the state directory, so a proxy
    // that publishes on the test host does not change what a test sees.
    BoxManager::init_with_bep_identity(
        daemon_abs(&state),
        daemon_abs(&cache),
        daemon_ctx,
        switch,
        false,
        Some(published_identity_path(&state)),
    )
    .await
    .unwrap()
}

/// A [`DaemonAbsPath`] for a test directory.
fn daemon_abs(p: &std::path::Path) -> DaemonAbsPath {
    DaemonAbsPath::try_new(p.to_str().unwrap()).unwrap()
}

/// `GetScreen` answers every resolution outcome, by id and by name.
///
/// Worth pinning because the probe no longer runs on the manager's
/// mainloop: it is spawned, so the responder travels into a task and a
/// mis-wired arm would leave the caller on a oneshot that is never sent
/// rather than failing loudly. A live session with no host takes the
/// spawned path, which is what proves that wiring delivers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_screen_answers_whether_or_not_a_box_resolves() {
    let (_state, _cache, mngr) = manager().await;

    // Nothing created yet: neither predicate resolves.
    assert!(
        mngr.get_screen(BoxKeyPredicate::Id(BoxId::nil()))
            .await
            .unwrap()
            .is_none(),
        "an unknown id should answer None, not hang or error"
    );
    assert!(
        mngr.get_screen(BoxKeyPredicate::Name("nonesuch".to_string()))
            .await
            .unwrap()
            .is_none(),
        "an unknown name should answer None, not hang or error"
    );

    // A live actor that never launched a host: resolves, so the probe
    // is spawned, and the box reports no screen.
    let id = create_active_box(&mngr).await;
    assert!(
        mngr.get_screen(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "a session with no running host should answer None"
    );
    assert!(
        mngr.get_screen(BoxKeyPredicate::Name("doomed".to_string()))
            .await
            .unwrap()
            .is_none(),
        "resolving by name should reach the same session"
    );

    // The mainloop is still serving after all of it.
    assert_eq!(mngr.list().await.unwrap().len(), 1);
}

/// Destroying a known-but-not-running box removes its record so it no
/// longer resolves or lists, and frees its name for reuse.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroy_removes_a_non_running_box() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;

    mngr.delete_box(id).await.unwrap();

    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the record should be gone after destroy"
    );
    assert!(mngr.list().await.unwrap().is_empty());
    // The name index entry was dropped, so the name can be taken again.
    let _ = create_active_box(&mngr).await;
}

/// Destroying a box whose actor is not running must still go
/// through that actor, because teardown is the actor's job — and now
/// includes running the box's `on_destroy` hooks.
///
/// The shortcut this replaced ("never spawned, so nothing to undo —
/// just remove the record") predated hooks and skipped them in
/// silence for every box whose actor had been reaped, which after
/// a daemon restart is all of them. Asserted through the live-actor
/// count: the destroy has to bring one up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroying_an_idle_box_goes_through_its_actor() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("destroyed");

    let (state, cache, mngr) = manager().await;
    // A destroy hook is the discriminator: both the actor path and the
    // old shortcut delete the record, so only the hook's side effect
    // tells them apart.
    let id = create_active_box_contributing(
        &mngr,
        sample_config(),
        WireContribution {
            lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                hook: boxes::wire::primitives::WireLifecycleHook {
                    on_destroy: Some(boxes::wire::primitives::WireHookScript::Inline {
                        body: format!("echo ran > {}", marker.display()),
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: boxes::wire::primitives::WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        },
    )
    .await;

    // A second manager over the same store knows the box from disk
    // and has never run it — a daemon restart's view, and the state the
    // old shortcut applied to.
    let restarted = manager_over(state.path(), cache.path()).await;
    assert_eq!(restarted.running_count().await, 0);

    restarted.delete_box(id).await.unwrap();

    assert!(
        marker.exists(),
        "destroying an idle session skipped its on_destroy hook",
    );
    assert!(
        restarted
            .get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the record should be gone after destroy"
    );
}

/// `sample_config` for a box created for a `min task run`: marked to end
/// with its run from its create.
fn run_owned_config() -> minimald_rpc::BoxConfig {
    let mut config = sample_config();
    config.ends_with_run = true;
    config
}

/// Waits for the resume's detached teardown of `id` to remove its
/// record. The resume returns before the teardown ends, by design.
///
/// A read that lands while the teardown deletes the record can find
/// the index entry and then miss the record, and answers `NotFound`
/// rather than `None`. Both mean the record is gone.
async fn wait_for_record_gone(mngr: &BoxManagerHandle, id: BoxId) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match mngr.get_record(BoxKeyPredicate::Id(id)).await {
            Ok(None) => break,
            Err(error) if error.kind() == NotFound => break,
            Ok(Some(_)) => {}
            Err(error) => panic!("reading the run-owned box's record failed: {error}"),
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the run-owned box's record should be gone after the resume"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// A box marked run-owned is destroyed by the restart's resume, not
/// resumed: the run it was minted for is over the moment the daemon
/// that accepted it died, and bringing the box back would strand it
/// `Active` forever. The teardown goes through the actor — the same
/// path `DeleteBox` takes — so the box's `on_destroy` hooks run,
/// which the marker file stands in for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_destroys_a_run_owned_box_instead_of_resuming_it() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("destroyed");

    let (state, cache, mngr) = manager().await;
    let id = create_active_box_contributing(
        &mngr,
        run_owned_config(),
        WireContribution {
            lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                hook: boxes::wire::primitives::WireLifecycleHook {
                    on_destroy: Some(boxes::wire::primitives::WireHookScript::Inline {
                        body: format!("echo ran > {}", marker.display()),
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: boxes::wire::primitives::WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        },
    )
    .await;

    // A second manager over the same store: a daemon restart's view,
    // holding a box whose run died with the first daemon.
    let restarted = manager_over(state.path(), cache.path()).await;
    let resumed = restarted.resume_active_boxes().await.unwrap();

    assert_eq!(
        resumed, 0,
        "a run-owned box must not be resumed by a restart",
    );
    wait_for_record_gone(&restarted, id).await;
    assert!(
        marker.exists(),
        "destroying the run-owned box on resume skipped its on_destroy hook",
    );
    wait_for_no_actors(&restarted).await;
}

/// Waits for the manager to hold `count` actors. The resume's teardown
/// evicts its actor only after the actor has deleted the record and
/// answered, so the record goes first.
async fn wait_for_actor_count(mngr: &BoxManagerHandle, count: usize, what: &str) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while mngr.running_count().await != count {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Waits for the manager to hold no actor.
async fn wait_for_no_actors(mngr: &BoxManagerHandle) {
    wait_for_actor_count(mngr, 0, "the destroyed box must leave no actor behind").await;
}

/// A `DeleteBox` that lands while the resume's teardown of a run-owned
/// box runs its `on_destroy` hooks reaches the teardown's own actor, so
/// the hooks run once. The realistic sender is the surviving `min task run`
/// client on Ctrl-C. The hook marks its start, then waits, so the delete
/// lands inside it, and appends one line per run to the marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_during_resume_teardown_runs_the_destroy_hooks_once() {
    let dir = tempfile::tempdir().unwrap();
    let started = dir.path().join("started");
    let marker = dir.path().join("destroyed");

    let (state, cache, mngr) = manager().await;
    let id = create_active_box_contributing(
        &mngr,
        run_owned_config(),
        WireContribution {
            lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                hook: boxes::wire::primitives::WireLifecycleHook {
                    on_destroy: Some(boxes::wire::primitives::WireHookScript::Inline {
                        body: format!(
                            "touch {}; sleep 3; echo ran >> {}",
                            started.display(),
                            marker.display()
                        ),
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: boxes::wire::primitives::WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        },
    )
    .await;

    let restarted = manager_over(state.path(), cache.path()).await;
    let resumed = restarted.resume_active_boxes().await.unwrap();
    assert_eq!(
        resumed, 0,
        "a run-owned box must not be resumed by a restart"
    );

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while !started.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the resume's teardown never started the on_destroy hook",
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    match restarted.delete_box(id).await {
        Ok(hook_failures) => assert!(
            hook_failures.is_empty(),
            "the delete reported hook failures: {hook_failures:?}"
        ),
        // The teardown won the race to the record; still one run.
        Err(error) if error.kind() == NotFound => {}
        Err(error) => panic!("deleting the box during its resume teardown failed: {error}"),
    }

    wait_for_record_gone(&restarted, id).await;
    wait_for_no_actors(&restarted).await;
    let lines = std::fs::read_to_string(&marker).expect("the on_destroy hook never ran");
    assert_eq!(
        lines.lines().count(),
        1,
        "the on_destroy hook must run exactly once, got {lines:?}",
    );
}

/// A resume teardown of a run-owned box whose record delete fails keeps
/// its closed actor, so a later `DeleteBox` reaches that actor and
/// removes the record without running the `on_destroy` hooks again. The
/// store fails the record delete once. The hook appends one line per run
/// to the marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delete_after_a_failed_resume_teardown_runs_the_destroy_hooks_once() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("destroyed");

    let (state, cache, mngr) = manager().await;
    let id = create_active_box_contributing(
        &mngr,
        run_owned_config(),
        WireContribution {
            lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                hook: boxes::wire::primitives::WireLifecycleHook {
                    on_destroy: Some(boxes::wire::primitives::WireHookScript::Inline {
                        body: format!("echo ran >> {}", marker.display()),
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: boxes::wire::primitives::WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        },
    )
    .await;

    crate::store::test_faults::fail_next_delete(id);
    let restarted = manager_over(state.path(), cache.path()).await;
    let resumed = restarted.resume_active_boxes().await.unwrap();
    assert_eq!(
        resumed, 0,
        "a run-owned box must not be resumed by a restart"
    );

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while crate::store::test_faults::delete_failure_armed(&id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the resume's teardown never tried to delete the record",
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // Give the detached teardown time to finish after its failed delete,
    // so an eviction on failure lands before the retry below.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        restarted
            .get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_some(),
        "the failed delete must leave the record on disk",
    );
    assert_eq!(
        restarted.running_count().await,
        1,
        "the failed teardown must keep its closed actor",
    );

    let hook_failures = restarted.delete_box(id).await.unwrap();
    assert!(
        hook_failures.is_empty(),
        "the retry reported hook failures: {hook_failures:?}"
    );

    wait_for_record_gone(&restarted, id).await;
    wait_for_no_actors(&restarted).await;
    let lines = std::fs::read_to_string(&marker).expect("the on_destroy hook never ran");
    assert_eq!(
        lines.lines().count(),
        1,
        "the on_destroy hook must run exactly once across the retry, got {lines:?}",
    );
}

/// The run-owned check takes only the boxes it marked: a plain
/// box in the same store survives the restart. The restart sets it
/// `stopped` and keeps it (BOX-154), and the resume does not bring it
/// back: its next attach does (BOX-025).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_keeps_a_plain_session_stopped_beside_a_run_owned_one() {
    let (state, cache, mngr) = manager().await;
    let marked = create_active_box_with(&mngr, run_owned_config()).await;
    let mut keeper_config = sample_config();
    keeper_config.name = Some("keeper".to_string());
    let keeper = create_active_box_with(&mngr, keeper_config).await;

    let restarted = manager_over(state.path(), cache.path()).await;
    let resumed = restarted.resume_active_boxes().await.unwrap();

    assert_eq!(resumed, 0, "the restart brings no box back");
    wait_for_record_gone(&restarted, marked).await;
    let record = restarted
        .get_record(BoxKeyPredicate::Id(keeper))
        .await
        .unwrap()
        .expect("the plain session's record should survive the resume");
    assert_eq!(
        record.state().unwrap(),
        boxes::core::record::RecordState::Stopped(boxes::core::record::StopEnding::AtDaemonStart),
        "the restart sets the plain session stopped and keeps it"
    );
    wait_for_no_actors(&restarted).await;
}

/// The create writes the run-owned mark on the record itself, so the
/// mark is there before any task starts, and a fresh manager over the
/// same store (a restart's) reads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_persists_the_run_owned_mark_on_the_record() {
    let (state, cache, mngr) = manager().await;
    let marked = create_active_box_with(&mngr, run_owned_config()).await;
    let mut plain_config = sample_config();
    plain_config.name = Some("plain".to_string());
    let plain = create_active_box_with(&mngr, plain_config).await;

    let restarted = manager_over(state.path(), cache.path()).await;
    let read = |id| {
        let restarted = &restarted;
        async move {
            restarted
                .get_record(BoxKeyPredicate::Id(id))
                .await
                .unwrap()
                .expect("the record must survive the create")
        }
    };
    assert!(
        read(marked).await.ends_with_run,
        "a run-owned create must mark its record",
    );
    assert!(
        !read(plain).await.ends_with_run,
        "a plain create must leave its record unmarked",
    );
}

/// The resume's teardown of a run-owned box takes no route for its name
/// and leaves alone a box with the same name. Both boxes are unnamed,
/// with projects that share the basename "app", so both derive the
/// registry name "app". The restart sets the plain box `stopped` and
/// keeps it (BOX-154), so the resume brings only the run-owned box up,
/// to destroy it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resume_teardown_keeps_the_route_of_a_same_named_box() {
    let (state, cache, mngr) = manager().await;
    let plain_project = TempDir::new().unwrap();
    let plain_dir = plain_project.path().join("app");
    std::fs::create_dir_all(&plain_dir).unwrap();
    let run_project = TempDir::new().unwrap();
    let run_dir = run_project.path().join("app");
    std::fs::create_dir_all(&run_dir).unwrap();

    let mut config = sample_config();
    config.name = None;
    config.network = boxes::NetworkMode::HostNet;
    config.project_path = HostAbsPath::try_new(plain_dir.to_str().unwrap()).unwrap();
    let plain = create_active_box_with(&mngr, config).await;
    // Both boxes take the derived name `app`. The store refuses a name a
    // running box holds, so the first one stops before the second is made.
    set_record_state(
        state.path(),
        plain,
        boxes::core::record::RecordState::Stopped(boxes::core::record::StopEnding::AtDaemonStart),
    )
    .await;

    let mut config = run_owned_config();
    config.name = None;
    config.network = boxes::NetworkMode::HostNet;
    config.project_path = HostAbsPath::try_new(run_dir.to_str().unwrap()).unwrap();
    let marked = create_active_box_with(&mngr, config).await;

    let restarted = manager_over(state.path(), cache.path()).await;
    let resumed = restarted.resume_active_boxes().await.unwrap();
    assert_eq!(resumed, 0, "the restart brings no box back");
    wait_for_record_gone(&restarted, marked).await;

    assert!(
        !restarted
            .hostnames()
            .read()
            .expect("registry lock")
            .name_held_by(marked, "app"),
        "the run-owned box's teardown must not take the route of its name",
    );
    let record = restarted
        .get_record(BoxKeyPredicate::Id(plain))
        .await
        .unwrap()
        .expect("the teardown leaves the same-named box's record alone");
    assert_eq!(
        record.state().unwrap(),
        boxes::core::record::RecordState::Stopped(boxes::core::record::StopEnding::AtDaemonStart),
    );
}

/// Reading a box's composition must not resurrect it.
///
/// `min session hooks` is a report, and a report has no business
/// starting what it reports on — `get_box` would, since it
/// brings an actor up from disk on demand. Asserted against the
/// live-actor count because that is the only place the difference
/// shows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reading_a_composition_does_not_start_the_box() {
    let (state, cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;

    // A second manager over the same store: it knows the box
    // from disk and has never run it, which is the state a daemon
    // restart leaves and the one where "did this start an actor?"
    // is answerable.
    let restarted = manager_over(state.path(), cache.path()).await;
    assert_eq!(
        restarted.running_count().await,
        0,
        "a fresh manager should not have started anything",
    );

    // The read answers for the box...
    let composition = restarted
        .get_composition(BoxKeyPredicate::Id(id))
        .await
        .expect("reading the snapshot should succeed");
    assert!(
        composition.is_some(),
        "an Active session should have a persisted composition",
    );
    // ...without bringing it up. `get_box` here would.
    assert_eq!(
        restarted.running_count().await,
        0,
        "reading the composition started the session's actor",
    );
}

/// no host is attached) tears the actor down and removes the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroy_tears_down_a_running_box() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;

    // Bring the session actor up (populating the running map) without
    // attaching a host.
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("session should resolve");
    assert!(
        !handle.is_destroying(),
        "a session nobody destroys is not destroying",
    );

    mngr.delete_box(id).await.unwrap();

    // The handle an exec holds sees the destroy, which is how the
    // exec knows to tell its client why the command stopped.
    assert!(
        handle.is_destroying(),
        "the destroy did not mark the session's handle destroying",
    );

    // The destroy cascade completed: the record is gone, and a fresh
    // get_box no longer resolves the (now removed) box.
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        mngr.get_box(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the session should no longer resolve after destroy"
    );
    drop(handle);
}

/// A destroy that waits on its actor must not hold the mainloop. Here
/// the wait is an `on_destroy` hook that sleeps; in the lab (710d) it
/// was the reap of a box whose actor sat inside a stalled
/// package-graph clone after its client gave up, and `min ls` queued
/// behind it for 70 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_destroy_does_not_hold_the_mainloop() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_contributing(
        &mngr,
        sample_config(),
        WireContribution {
            lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                hook: boxes::wire::primitives::WireLifecycleHook {
                    on_destroy: Some(boxes::wire::primitives::WireHookScript::Inline {
                        body: "sleep 5".to_string(),
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: boxes::wire::primitives::WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        },
    )
    .await;

    let destroying = mngr.clone();
    let destroy = crate::traced::spawn(async move { destroying.delete_box(id).await });
    // Measure once the destroy holds the session (its hook then runs
    // on the teardown task).
    until_claimed(&mngr, id).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), mngr.list())
        .await
        .expect("`list` queued behind a destroy that was waiting on its actor")
        .unwrap();
    assert!(
        !destroy.is_finished(),
        "the destroy hook should still be running"
    );

    let hook_failures = destroy.await.unwrap().unwrap();
    assert!(hook_failures.is_empty(), "{hook_failures:?}");
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the record should be gone after destroy"
    );
}

/// Shutdown waits out a teardown in flight: the destroy runs on a task of
/// its own, and its hook and record delete end before the state volume
/// is quiesced, so neither races the unmount. The hook sleeps, so a
/// shutdown that did not wait would return in milliseconds with the
/// destroy still running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_waits_for_a_teardown_in_flight() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_contributing(
        &mngr,
        sample_config(),
        WireContribution {
            lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                hook: boxes::wire::primitives::WireLifecycleHook {
                    on_destroy: Some(boxes::wire::primitives::WireHookScript::Inline {
                        body: "sleep 2".to_string(),
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: boxes::wire::primitives::WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        },
    )
    .await;

    let destroying = mngr.clone();
    let destroy = crate::traced::spawn(async move { destroying.delete_box(id).await });
    until_claimed(&mngr, id).await;
    let started = std::time::Instant::now();
    mngr.shutdown(false)
        .await
        .expect("a teardown in flight does not refuse an unforced shutdown");
    assert!(
        started.elapsed() >= std::time::Duration::from_secs(1),
        "shutdown returned before the destroy hook could have ended"
    );
    // The destroy answered before shutdown returned: its result is
    // already in, so the join does not wait.
    let hook_failures = tokio::time::timeout(std::time::Duration::from_millis(500), destroy)
        .await
        .expect("shutdown returned with the teardown still running")
        .unwrap()
        .unwrap();
    assert!(hook_failures.is_empty(), "{hook_failures:?}");
}

/// A resume during a teardown brings up nothing for it: the record is
/// still there (it outlives the actor by the teardown's length) and has
/// no actor in `running`, which is what resume looks for, but the
/// box is being destroyed, not idle. Without the tearing-down check a
/// resume mid-teardown started a second actor on the record the first
/// was about to delete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resume_during_a_teardown_does_not_bring_the_box_up() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_contributing(
        &mngr,
        sample_config(),
        WireContribution {
            lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                hook: boxes::wire::primitives::WireLifecycleHook {
                    on_destroy: Some(boxes::wire::primitives::WireHookScript::Inline {
                        body: "sleep 2".to_string(),
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: boxes::wire::primitives::WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        },
    )
    .await;

    let destroying = mngr.clone();
    let destroy = crate::traced::spawn(async move { destroying.delete_box(id).await });
    until_claimed(&mngr, id).await;
    let resumed = mngr.resume_active_boxes().await.unwrap();
    assert_eq!(resumed, 0, "a session being torn down is not resumed");
    assert!(
        mngr.get_composition(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "a session being torn down has no composition to read, as it has no record"
    );
    assert!(
        !destroy.is_finished(),
        "the destroy hook should still be running"
    );

    let hook_failures = destroy.await.unwrap().unwrap();
    assert!(hook_failures.is_empty(), "{hook_failures:?}");
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the record is gone after the destroy, not resurrected by the resume"
    );
}

/// A box being torn down is gone to everyone else: a second destroy
/// in the window is refused, a resolve finds nothing, and the
/// `on_destroy` hook runs once. With the teardown off the mainloop the
/// window is real (the first review of #2224 found it): without the
/// tearing-down set, the second destroy brought up a fresh actor from
/// the still-present record and ran the hook again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_destroy_during_a_teardown_runs_no_hook_twice() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("ran");
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_contributing(
        &mngr,
        sample_config(),
        WireContribution {
            lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                hook: boxes::wire::primitives::WireLifecycleHook {
                    on_destroy: Some(boxes::wire::primitives::WireHookScript::Inline {
                        body: format!("sleep 2; echo ran >> {}", marker.display()),
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: boxes::wire::primitives::WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        },
    )
    .await;

    let first = {
        let mngr = mngr.clone();
        crate::traced::spawn(async move { mngr.delete_box(id).await })
    };
    // Once the first destroy holds the box.
    until_claimed(&mngr, id).await;

    let second = mngr.delete_box(id).await;
    assert!(
        matches!(&second, Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy),
        "a second destroy during the teardown should be refused, got {second:?}"
    );
    assert!(
        mngr.get_box(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "a session being torn down should resolve to nothing"
    );
    assert!(
        mngr.list().await.unwrap().iter().all(|s| s.id != id),
        "a session being torn down should not be listed"
    );
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "a session being torn down should have no record to read"
    );

    first.await.unwrap().unwrap();
    let ran = std::fs::read_to_string(&marker).unwrap_or_default();
    assert_eq!(ran.lines().count(), 1, "the destroy hook ran {ran:?}");
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the record should be gone after destroy"
    );
}

/// A create whose name is held by a box still being torn down says
/// so, rather than reporting a plain collision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_during_a_teardown_names_the_destroy() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_contributing(
        &mngr,
        sample_config(),
        WireContribution {
            lifecycle_hooks: vec![boxes::wire::primitives::WireProvenancedHook {
                hook: boxes::wire::primitives::WireLifecycleHook {
                    on_destroy: Some(boxes::wire::primitives::WireHookScript::Inline {
                        body: "sleep 2".to_string(),
                        timeout_secs: 60,
                    }),
                    ..Default::default()
                },
                source: boxes::wire::primitives::WireSource::UserLoadout {
                    name: "test".to_string(),
                },
            }],
            ..Default::default()
        },
    )
    .await;
    let destroying = {
        let mngr = mngr.clone();
        crate::traced::spawn(async move { mngr.delete_box(id).await })
    };
    until_claimed(&mngr, id).await;

    let err = mngr
        .create_session(sample_config(), None)
        .await
        .expect_err("the name is still held by the session being destroyed");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert!(
        err.to_string().contains("still being destroyed"),
        "the error should name the destroy: {err}"
    );
    destroying.await.unwrap().unwrap();
}

/// Waits until a destroy has claimed `id`: from that moment the
/// listing no longer shows it (a box in the tearing-down set is
/// gone to it), so a test can act on the teardown window itself rather
/// than on a guess at how long reaching it takes.
async fn until_claimed(mngr: &BoxManagerHandle, id: BoxId) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while mngr.list().await.unwrap().iter().any(|s| s.id == id) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the destroy never claimed the session");
}

/// A cleanup destroy (`only_if_unfinalized`) keeps a box that
/// finished activating and destroys one that did not (inbox#690).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cleanup_destroy_keeps_a_finished_box() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;
    let kept = mngr.delete_box_if_unfinalized(id).await.unwrap();
    assert!(kept.is_none(), "an Active session should be kept");
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_some(),
        "a kept session keeps its record"
    );
    assert_eq!(mngr.list().await.unwrap().len(), 1, "and is listed");

    let (_state, _cache, pending_mngr, pending, _response) = create_pending_box().await;
    let destroyed = pending_mngr
        .delete_box_if_unfinalized(pending)
        .await
        .unwrap();
    assert!(
        destroyed.is_some(),
        "an unfinished session should be destroyed"
    );
    assert!(
        pending_mngr
            .get_record(BoxKeyPredicate::Id(pending))
            .await
            .unwrap()
            .is_none(),
        "the destroyed session's record should be gone"
    );
}

/// The race inbox#690 is about, pinned: a cleanup destroy queued in the
/// box's mailbox behind a finalize that is still running waits for
/// it, and keeps the box it finished. While the cleanup is in
/// flight the box is in the tearing-down set: a second destroy is
/// refused, and a listing skips it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cleanup_destroy_queued_behind_a_running_finalize_keeps_the_box() {
    let (_state, _cache, mngr) = manager().await;
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    let handle = box_handle(&mngr, id).await;
    assert!(
        handle
            .configure_loadout(WireContribution::default())
            .await
            .expect("an empty loadout configures")
            .is_none(),
        "an empty loadout needs no verdict"
    );

    // The actor is held, so the finalize and then the cleanup queue in
    // its mailbox in that order: the finalize is the one "still running".
    let release = handle.hold_for_test().await;
    let finalize = crate::traced::spawn({
        let handle = handle.clone();
        async move { handle.finalize().await }
    });
    handle.until_queued(1).await;
    let cleanup = crate::traced::spawn({
        let mngr = mngr.clone();
        async move { mngr.delete_box_if_unfinalized(id).await }
    });
    handle.until_queued(2).await;

    let second = mngr
        .delete_box(id)
        .await
        .expect_err("a second destroy while the cleanup is in flight is refused");
    assert_eq!(second.kind(), ErrorKind::ResourceBusy);
    assert!(
        mngr.list().await.unwrap().is_empty(),
        "a session a cleanup is in flight for is not listed"
    );

    release.send(()).expect("the actor is held");
    finalize
        .await
        .unwrap()
        .expect("the finalize ahead of the cleanup succeeds");
    let kept = cleanup.await.unwrap().unwrap();
    assert!(
        kept.is_none(),
        "the cleanup keeps the session the finalize finished"
    );
    let listed = mngr.list().await.unwrap();
    assert_eq!(listed.len(), 1, "the kept session is listed again");
    assert_eq!(listed[0].status, boxes::BoxState::Active);
}

/// A cleanup destroy that does destroy — the box never finished —
/// leaves a listing whole: the box is skipped while its actor
/// deletes the record, and gone after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_survives_a_cleanup_destroy_of_an_unfinished_box() {
    let (_state, _cache, mngr, id, _response) = create_pending_box().await;
    let handle = box_handle(&mngr, id).await;
    let release = handle.hold_for_test().await;
    let cleanup = crate::traced::spawn({
        let mngr = mngr.clone();
        async move { mngr.delete_box_if_unfinalized(id).await }
    });
    handle.until_queued(1).await;
    assert!(mngr.list().await.unwrap().is_empty());
    release.send(()).expect("the actor is held");
    let destroyed = cleanup.await.unwrap().unwrap();
    assert!(destroyed.is_some(), "an unfinished session is destroyed");
    assert!(mngr.list().await.unwrap().is_empty());
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none()
    );
}

/// A listing must not wait on a box actor: its attrs come from the host the
/// actor last published, not from the actor's mailbox. With an actor parked
/// (a clone inside `ConfigureLoadout`, an inline attach), `list` answered
/// only after `HOST_PROBE_TIMEOUT` for that box: 2 s per `min ls` through
/// the whole of a stalled activation (710d).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_does_not_wait_on_a_parked_actor() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("session should resolve");

    // Returns once the actor is inside the park: every earlier message, and
    // its post-message publish, is done.
    handle.park_for(std::time::Duration::from_secs(3)).await;
    let started = std::time::Instant::now();
    let listed = tokio::time::timeout(std::time::Duration::from_millis(500), mngr.list())
        .await
        .expect("`list` waited on the parked actor")
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].attrs.is_none(), "no host, so no attrs");
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "the listing took {:?}",
        started.elapsed()
    );
    drop(handle);
}

/// The slot path with a live host, the 710d case itself: an actor parked in
/// a long message still has its host's attrs listed, at once, read through
/// the slot and not the actor's mailbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_actors_live_host_is_still_listed() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("session should resolve");

    handle.park_for(std::time::Duration::from_secs(3)).await;
    // Published while the actor is parked (park_for returns once it is), as
    // a host it had before would be: nothing overwrites it until the park ends.
    handle.put_host_for_test(crate::box_runtime::HostHandle::answering_attrs());
    let listed = tokio::time::timeout(std::time::Duration::from_millis(500), mngr.list())
        .await
        .expect("`list` waited on the parked actor")
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(
        listed[0].attrs.is_some(),
        "the live host's attrs come through the slot while the actor is parked"
    );
    drop(handle);
}

/// The slot is emptied when the actor ends, so a handle that outlives it
/// reads no host, and holds no sender to one. The destroy's message ends the
/// actor with a `break`, after which nothing is published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_actors_slot_is_emptied() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("session should resolve");
    // The actor rewrites the slot after every message it handles, and it
    // replies to a message before that rewrite, so a host put right after a
    // reply can still be overwritten by the publish that follows it. Put
    // until the put survives: once the mailbox is empty nothing rewrites
    // the slot, and the host stays.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            handle.put_host_for_test(crate::box_runtime::HostHandle::answering_attrs());
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            if handle.get_attrs().await.is_some() {
                break;
            }
        }
    })
    .await
    .expect("no put of a host survived the actor's publishes");
    mngr.delete_box(id).await.unwrap();
    // The destroy replies just before the actor's loop ends.
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while handle.get_attrs().await.is_some() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the ended actor's slot still served a host");
}

/// Destroying an unknown ID is a `NotFound` error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroy_unknown_id_errors() {
    let (_state, _cache, mngr) = manager().await;
    let err = mngr
        .delete_box(BoxId::nil())
        .await
        .expect_err("deleting an unknown id should error");
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

/// A non-empty `WireContribution` from the client is accepted:
/// the composer produces a non-empty
/// [`Composition`](boxes::core::compose::Composition), the
/// create flow holds it on the live [`BoxActor`] actor, and the
/// record persists as `Active`.
///
/// Replaces an earlier test that asserted the opposite while
/// no apply layer existed to consume the composition; that
/// silent-data-loss guard is gone now that the actor keeps
/// its composition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_session_accepts_non_empty_client_contribution() {
    use boxes::core::source::Source;
    use boxes::wire::primitives::{WireResolvedVar, WireSessionVar, WireSource};

    let (_state, _cache, mngr) = manager().await;
    let mut contribution = WireContribution::default();
    contribution.vars.push(WireSessionVar {
        var: WireResolvedVar {
            name: "EDITOR".into(),
            value: "hx".into(),
            carries_user_data: true,
        },
        source: WireSource::from(Source::UserLoadout {
            name: "test".into(),
        }),
    });

    let id = mngr.create_session(sample_config(), None).await.unwrap();
    let response = box_handle(&mngr, id)
        .await
        .configure_loadout(contribution)
        .await
        .expect("a non-empty client contribution should compose");
    assert!(
        response.is_none(),
        "an already-gated client contribution needs no verdict, so the \
         loadout should finalize in one shot",
    );
    // Compose returned `Materialized` — the record status is
    // `Materializing`, not `Active`. Attach requires an
    // explicit `FinalizeSession` after any attachments have
    // uploaded; this fixture doesn't drive that step.
    assert_eq!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the record should survive")
            .status,
        boxes::BoxState::Materializing,
    );
}

/// An unknown id resolves to no session at all — the `NotFound`
/// (abort/rename) and `Fault::UnknownSessionId` (verdict) wire
/// mappings all hang off this `None`, in the RPC handlers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_box_unknown_id_resolves_to_none() {
    let (_state, _cache, mngr) = manager().await;
    assert!(
        mngr.get_box(BoxKeyPredicate::Id(BoxId::nil()))
            .await
            .expect("get_session succeeds")
            .is_none(),
    );
}

/// Abort refuses `Active` sessions — abort is for `Pending`
/// only; `DeleteBox` handles `Active`. Guards against a
/// client accidentally tearing down a running session via the
/// wrong RPC.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abort_refuses_active_box() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("session resolves");
    let err = handle
        .abort()
        .await
        .expect_err("aborting an Active session should error");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    // Record is untouched.
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_some(),
        "the Active record should survive a refused abort"
    );
}

/// The full Pending → verdict → Active flow through the session
/// actor's state machine: a project `[defaults.session.env_vars]` entry pends
/// the loadout, `get_box` resolves the live Draft actor, an
/// approving verdict promotes the on-disk record to `Active`,
/// and the finalized composition (carrying the gated var) stays
/// on the actor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_box_activates_on_approving_verdict() {
    let (_state, _cache, mngr, id, response) = create_pending_box().await;
    assert_eq!(response.vars.len(), 1, "the project var should pend");
    assert_eq!(
        response.session_id, id,
        "the response should carry the allocated id, not the composer's \
         placeholder",
    );
    assert_eq!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the Pending record should exist")
            .status,
        boxes::BoxState::Pending,
    );

    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .expect("get_session succeeds")
        .expect("a Pending session's live actor should resolve");
    let step = handle
        .submit_verdict(approve_all(id, &response))
        .await
        .expect("the verdict should be accepted");
    assert_eq!(step, BoxStep::Materialized { id });

    // SubmitVerdict promotes Pending → Materializing, not
    // Pending → Active. The client still has to upload
    // attachments (there are none for this fixture) and call
    // FinalizeSession before the record advances to Active.
    assert_eq!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the record should survive promotion")
            .status,
        boxes::BoxState::Materializing,
    );
    let comp = handle
        .peek_composition()
        .await
        .expect("the promoted actor should hold the composition");
    assert!(
        comp.vars().iter().any(|v| v.var().name() == "RUST_LOG"),
        "the gated var should reach the composition",
    );
}

/// A verdict against an `Active` session is answered by the
/// actor's state machine with a structured `WrongState` fault —
/// not an error, and not silent acceptance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submit_verdict_on_active_box_returns_wrong_state() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("session resolves");
    let step = handle
        .submit_verdict(ContributionVerdict {
            session_id: id,
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![],
        })
        .await
        .expect("actor reply should succeed");
    match step {
        BoxStep::Fault {
            error: boxes::wire::errors::WireError::WrongState { what },
        } => assert!(what.contains("expected Pending"), "got: {what}"),
        other => panic!("expected Fault::WrongState, got {other:?}"),
    }
}

/// Aborting a Draft box through its handle deletes the
/// record and stops the actor; the box no longer resolves
/// (the actor evicted itself from the manager's running map, and
/// the record is gone).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abort_via_handle_deletes_pending_box() {
    let (_state, _cache, mngr, id, _response) = create_pending_box().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the Draft actor should resolve");
    handle.abort().await.expect("abort should succeed");

    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the record should be deleted by the abort",
    );
    assert!(
        mngr.get_box(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the aborted session should no longer resolve",
    );
}

/// A verdict the composer can't apply (a denied project item)
/// faults, but isn't terminal: the session stays `Pending` and
/// resumable, so the client can correct the verdict and re-submit
/// rather than lose the box to a mis-gated item.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denying_verdict_faults_and_leaves_box_resumable() {
    let (_state, _cache, mngr, id, response) = create_pending_box().await;
    let handle = box_handle(&mngr, id).await;
    let verdict = ContributionVerdict {
        session_id: id,
        vars: response
            .vars
            .iter()
            .map(|pv| boxes::wire::policy::WireVarVerdict::Denied {
                id: pv.id,
                name: pv.name.clone(),
            })
            .collect(),
        attachments: vec![],
        lifecycle_hooks: vec![],
    };
    let step = handle
        .submit_verdict(verdict)
        .await
        .expect("actor reply should succeed");
    assert!(
        matches!(step, BoxStep::Fault { .. }),
        "a denied item should fault the resume, got {step:?}",
    );
    assert_eq!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the record should survive a faulted resume")
            .status,
        boxes::BoxState::Pending,
    );

    // The compose state survived the fault: a corrected verdict still
    // finalizes the same box.
    let step = handle
        .submit_verdict(approve_all(id, &response))
        .await
        .expect("the corrected verdict should be accepted");
    assert_eq!(step, BoxStep::Materialized { id });
}

/// Renaming a box that owns no PTask hostname route (NoNet here)
/// must not touch the registry: it is keyed by name alone, so an
/// ungated deregister would withdraw an unrelated routable box's
/// route that shares the same *derived* name (both unnamed, projects
/// with the same basename).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_of_unroutable_box_leaves_other_routes_alone() {
    let (state, _cache, mngr) = manager().await;

    // The NoNet box derives "app" from its project's basename, and
    // another box's "app" route stands in the registry. A requested name
    // never takes a kept box's name (BOX-007), so the route is registered
    // here as a store written before that rule could leave it.
    let unroutable_project = TempDir::new().unwrap();
    let unroutable_dir = unroutable_project.path().join("app");
    std::fs::create_dir_all(&unroutable_dir).unwrap();

    let mut config = sample_config();
    config.name = None;
    config.network = boxes::NetworkMode::NoNet;
    config.project_path = HostAbsPath::try_new(unroutable_dir.to_str().unwrap()).unwrap();
    let unroutable_id = create_active_box_with(&mngr, config).await;
    set_record_state(
        state.path(),
        unroutable_id,
        boxes::core::record::RecordState::Stopped(boxes::core::record::StopEnding::AtDaemonStart),
    )
    .await;
    assert_eq!(
        record_name(&mngr, unroutable_id).await.as_deref(),
        Some("app")
    );
    mngr.hostnames()
        .write()
        .expect("registry lock")
        .register_host_net(BoxId::mint(), "app");
    let handle = box_handle(&mngr, unroutable_id).await;

    handle
        .rename("renamed".to_string())
        .await
        .expect("rename should succeed");

    // The routable box's route survived the other box's rename.
    assert!(
        mngr.hostnames()
            .write()
            .expect("registry lock")
            .deregister("app")
            .is_some(),
        "the HostNet session's route must survive a NoNet rename \
         under the same derived name",
    );
}

/// A handle to a self-terminated actor answers `paths`/`record`/
/// `context` with errors, not panics — callers (SFTP, exec, uploads)
/// race actor death.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dead_actor_handle_reads_error_instead_of_panicking() {
    let (_state, _cache, mngr, id, _response) = create_pending_box().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the Draft actor should resolve");
    handle.abort().await.expect("abort should succeed");

    let err = handle
        .paths()
        .await
        .expect_err("paths on a dead actor should error");
    assert_eq!(err.kind(), ErrorKind::NotConnected);
    let err = handle
        .record()
        .await
        .expect_err("record on a dead actor should error");
    assert_eq!(err.kind(), ErrorKind::NotConnected);
    assert!(
        handle
            .context()
            .await
            .expect_err("context on a dead actor should error")
            .contains("gone"),
    );
}

/// A Draft box refuses context creation — there is no
/// workspace-rooted context to build until composition
/// finalizes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn draft_box_refuses_context_creation() {
    let (_state, _cache, mngr, id, _response) = create_pending_box().await;
    let handle = mngr
        .get_box(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the Draft actor should resolve");
    let err = handle
        .context()
        .await
        .expect_err("a Draft session should refuse context creation");
    assert!(err.contains("pending"), "got: {err}");
}

/// An idle `Active` session (created, never attached) does not
/// block an unforced shutdown — every created session now has a
/// live actor, so mere existence can't be the guard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_box_does_not_block_unforced_shutdown() {
    let (_state, _cache, mngr) = manager().await;
    let _id = create_active_box(&mngr).await;
    mngr.shutdown(false)
        .await
        .expect("an idle session should not block unforced shutdown");
}

/// A Draft box (mid create flow, awaiting its verdict) is
/// busy: it blocks an unforced shutdown until the client
/// finalizes or aborts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn draft_box_blocks_unforced_shutdown() {
    let (_state, _cache, mngr, _id, _response) = create_pending_box().await;
    mngr.shutdown(false)
        .await
        .expect_err("a Draft session should block unforced shutdown");
}

/// `CreateSession` against a `project_path` that has a real
/// `minimal.toml` shouldn't error out — the mfile parse
/// succeeds and graph resolution is attempted; both feed
/// nowhere (yet), and the box persists `Active` on the
/// empty-contribution fast path.
///
/// The bare `minimal.toml` fixture must resolve to a graph:
/// a graph-resolution error now fails `configure_loadout`, so
/// `CreateSession` returning `Ready` here also proves the
/// fixture's graph resolves.
/// Guards against a regression where the mfile parse or graph
/// pipeline breaks creation for real projects. Once composition
/// consumes the parsed mfile + graph, this test evolves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configure_loadout_with_real_project_mfile_succeeds() {
    let (_state, _cache, _mngr, _id, response) =
        create_and_configure("[stack]\nuse = \"empty\"\n").await;
    assert!(
        response.is_none(),
        "a stack-only mfile gates nothing, so the loadout should finalize"
    );
}

/// Configuring a loadout against a workspace with no `minimal.toml`
/// scaffolds a default one *before* composing, so the packages that
/// default declares land in the composition — and from there in the
/// launcher's package set, which is its baseline unioned with the
/// composition's packages and nothing else. Scaffolding after the
/// compose (as `build_context` alone used to) left a box running
/// without the packages its own workspace mfile declared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configure_loadout_scaffolds_missing_mfile_into_composition() {
    let (_state, _cache, mngr) = manager().await;
    // No `seed_workspace_mfile`: the workspace stays empty, mirroring
    // an activation against a directory with no `minimal.toml`.
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    let response = box_handle(&mngr, id)
        .await
        .configure_loadout(WireContribution::default())
        .await
        .expect("configuring against a missing mfile should still succeed");
    assert!(response.is_none(), "the scaffolded default gates nothing");

    let comp = peek_composition(&mngr, id).await;
    let package_names: std::collections::BTreeSet<&str> =
        comp.packages().iter().map(|p| p.package()).collect();
    assert!(
        package_names.contains("vim"),
        "the scaffolded mfile's packages should reach the composition, \
         got {package_names:?}"
    );
}

/// The default `minimal.toml` the daemon scaffolds into an empty
/// workspace writes its packages under `[defaults.session]`, not the
/// legacy `[session]` table, so the session's own file prints no hint
/// and still loads its packages.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_scaffold_writes_entry_tables() {
    let (_state, _cache, mngr) = manager().await;
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    box_handle(&mngr, id)
        .await
        .configure_loadout(WireContribution::default())
        .await
        .expect("configuring against a missing mfile should still succeed");

    let paths = box_handle(&mngr, id).await.paths().await.unwrap();
    let src = tokio::fs::read_to_string(paths.working.as_utf8_path().join(mfile::MFILE_NAME))
        .await
        .expect("the scaffold wrote a minimal.toml");
    let headers: Vec<&str> = src
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('['))
        .collect();
    assert_eq!(headers, ["[defaults.session]"], "{src}");
    let file = mfile::File::from_toml_bytes(src.as_bytes()).expect("the scaffold loads");
    assert_eq!(
        file.session.expect("[defaults.session] reads").packages,
        ["base", "vim"]
    );
}

/// A `[session]` block that contributes a package is picked up
/// by [`ProjectComposable`] and lands in the composition. With
/// the non-empty-composition guard gone, the record now
/// persists as `Active` and the composition stays on the live
/// [`BoxActor`] actor.
///
/// Uses a package contribution rather than a var so no
/// env-resolution (or graph presence) is needed — the test
/// stays a pure-parse exercise regardless of stdlib config.
///
/// [`ProjectComposable`]: mfile::ProjectComposable
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_composable_contribution_reaches_composer() {
    let (_state, _cache, mngr, id, response) =
        create_and_configure("[defaults.session]\npackages = [\"rustc\"]\n").await;
    assert!(
        response.is_none(),
        "a project package needs no client gate, so the loadout finalizes"
    );
    // Compose advances the record to `Materializing`, not
    // `Active` — see the note on
    // `create_session_accepts_non_empty_client_contribution`.
    assert_eq!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the record should survive")
            .status,
        boxes::BoxState::Materializing,
    );
}

/// A finalized loadout leaves the box's actor live and holding its
/// composition — the actor `get_box` resolves is the same one the
/// create flow spawned, composition intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn created_box_actor_holds_its_composition() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;
    assert!(
        box_handle(&mngr, id)
            .await
            .peek_composition()
            .await
            .is_some(),
        "the create-flow actor should still hold its composition",
    );
}

/// Writes `pkg` as a package of the box's own workspace layer, so its
/// graph resolves the name with no upstream layer (and no network) in play.
async fn seed_workspace_package(mngr: &BoxManagerHandle, id: BoxId, pkg: &str) {
    let paths = box_handle(mngr, id).await.paths().await.unwrap();
    let dir = paths.working.as_utf8_path().join("packages").join(pkg);
    tokio::fs::create_dir_all(&dir).await.unwrap();
    tokio::fs::write(
        dir.join("build.ncl"),
        format!(
            r#"let {{ BuildSpec, .. }} = import "minimal.ncl" in
{{
  name = "{pkg}",
  build_deps = [],
  runtime_deps = [],
  outputs = {{}},
}} | BuildSpec
"#
        ),
    )
    .await
    .unwrap();
}

/// Brings up an `Active` session called `name` whose workspace declares
/// local package `pkg` in its `[session]` block — a session that needs
/// exactly one package, and a different one per call.
pub(crate) async fn active_box_needing(mngr: &BoxManagerHandle, name: &str, pkg: &str) -> BoxId {
    let config = minimald_rpc::BoxConfig {
        name: Some(name.to_string()),
        ..sample_config()
    };
    let id = mngr.create_session(config, None).await.unwrap();
    seed_workspace_package(mngr, id, pkg).await;
    seed_workspace_mfile(
        mngr,
        id,
        &format!("[defaults.session]\npackages = [\"{pkg}\"]\n"),
    )
    .await;

    let handle = box_handle(mngr, id).await;
    handle
        .configure_loadout(WireContribution::default())
        .await
        .expect("a project-only loadout gates nothing");
    // The composition carries packages but no attachments, so finalize skips
    // the attachments marker and the record lands `Active`.
    handle.finalize().await.expect("finalize should succeed");
    id
}

/// The manager's answer is the union of what each box answered, and
/// each box resolved its own package against its own workspace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn needed_packages_unions_across_boxes() {
    let (_state, _cache, mngr) = manager().await;
    let a = active_box_needing(&mngr, "sess-a", "pkg-a").await;
    let b = active_box_needing(&mngr, "sess-b", "pkg-b").await;

    let from_a = box_handle(&mngr, a).await.needed_packages().await.unwrap();
    let from_b = box_handle(&mngr, b).await.needed_packages().await.unwrap();
    assert_eq!(from_a.len(), 1, "session a needs exactly its own package");
    assert_eq!(from_b.len(), 1, "session b needs exactly its own package");
    assert_ne!(from_a, from_b, "different packages hash differently");

    let want: HashSet<SpecHash> = from_a.union(&from_b).cloned().collect();
    assert_eq!(mngr.needed_packages().await.unwrap(), want);
}

/// A box that hasn't composed yet has no workspace context to resolve,
/// so it is skipped rather than faulting the whole union.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn needed_packages_skips_boxes_that_arent_active() {
    let (_state, _cache, mngr) = manager().await;
    // Created but never configured: the record stays `Pending`.
    let _pending = mngr.create_session(sample_config(), None).await.unwrap();

    assert!(mngr.needed_packages().await.unwrap().is_empty());
}

/// Creates a session over a workspace declaring local package `pkg` in
/// its `[session]` block plus `extra` as further session packages,
/// configures it with `contribution`, and finalizes it with the package
/// check on, bounded by `deadline`. Returns the manager, the id, and
/// the finalize's outcome.
async fn finalize_with_package_check(
    extra: &[&str],
    contribution: WireContribution,
    deadline: std::time::Duration,
) -> (
    TempDir,
    TempDir,
    BoxManagerHandle,
    BoxId,
    Result<minimald_rpc::FinalizeSessionResponse, std::io::Error>,
) {
    let (state, cache, mngr, id, handle) =
        configure_with_package_check(extra, contribution, deadline).await;
    let outcome = handle.finalize().await;
    (state, cache, mngr, id, outcome)
}

/// [`finalize_with_package_check`] up to, not including, the finalize:
/// returns the configured box's handle so a test can change the
/// workspace or the actor between compose and finalize.
async fn configure_with_package_check(
    extra: &[&str],
    contribution: WireContribution,
    deadline: std::time::Duration,
) -> (TempDir, TempDir, BoxManagerHandle, BoxId, BoxHandle) {
    let (state, cache, mngr) = manager().await;
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    seed_workspace_package(&mngr, id, "pkg-ok").await;
    let packages: Vec<String> = std::iter::once("pkg-ok")
        .chain(extra.iter().copied())
        .map(|p| format!("\"{p}\""))
        .collect();
    seed_workspace_mfile(
        &mngr,
        id,
        &format!("[defaults.session]\npackages = [{}]\n", packages.join(", ")),
    )
    .await;
    let handle = box_handle(&mngr, id).await;
    let response = handle
        .configure_loadout(contribution)
        .await
        .expect("packages gate nothing at compose");
    assert!(response.is_none(), "nothing in the composition is gated");
    handle.check_packages_at_finalize(deadline).await;
    (state, cache, mngr, id, handle)
}

/// Removes local package `pkg` from the box's workspace, so a graph
/// evaluated after this no longer declares it.
async fn remove_workspace_package(mngr: &BoxManagerHandle, id: BoxId, pkg: &str) {
    let paths = box_handle(mngr, id).await.paths().await.unwrap();
    tokio::fs::remove_dir_all(paths.working.as_utf8_path().join("packages").join(pkg))
        .await
        .unwrap();
}

/// Finalize judges the names the compose-time graph declared and does
/// not evaluate the graph again: a package removed from the workspace
/// after compose still counts as declared, so the box activates
/// with a verdict. The control is the next test, where the same removal
/// is seen by an actor that must evaluate the graph itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalize_judges_the_compose_time_graph() {
    let (_state, _cache, mngr, id, handle) =
        configure_with_package_check(&[], WireContribution::default(), PACKAGE_CHECK_DEADLINE)
            .await;
    remove_workspace_package(&mngr, id, "pkg-ok").await;
    let response = handle
        .finalize()
        .await
        .expect("the compose-time graph declared pkg-ok");
    assert!(
        !response.package_check_skipped,
        "a check judged against captured names reaches a verdict"
    );
    assert_eq!(status_of(&mngr, id).await, boxes::BoxState::Active);
}

/// Without compose-time names (an actor restored from disk), finalize
/// evaluates the graph itself and still refuses: both the unknown
/// package and one removed from the workspace after compose are named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalize_without_compose_time_names_evaluates_the_graph() {
    let (_state, _cache, mngr, id, handle) = configure_with_package_check(
        &["no-such-pkg-rr"],
        WireContribution::default(),
        PACKAGE_CHECK_DEADLINE,
    )
    .await;
    handle.forget_composed_graph_names().await;
    remove_workspace_package(&mngr, id, "pkg-ok").await;
    let err = handle
        .finalize()
        .await
        .expect_err("the fallback check must still refuse an unknown package");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let msg = err.to_string();
    assert!(
        msg.contains("no such package: no-such-pkg-rr") && msg.contains("no such package: pkg-ok"),
        "the fallback judges a freshly evaluated graph, got {msg:?}"
    );
    assert_ne!(status_of(&mngr, id).await, boxes::BoxState::Active);
}

/// A local git repo holding an empty upstream layer, committed once.
/// Returns the repo dir and the full commit, for an `[upstream]` pin
/// that resolves offline.
fn local_upstream_repo() -> (TempDir, String) {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join(mfile::MFILE_NAME), "").unwrap();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "upstream"]);
    let commit = git(&["rev-parse", "HEAD"]).trim().to_owned();
    (dir, commit)
}

/// A refusal for a package the pinned upstream does not declare keeps
/// its old text and adds one note naming the `[upstream]` repo, the
/// short `locked_commit` and `min update` — on the fast path (names
/// captured at compose) and on the fallback that evaluates the graph.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalize_refusal_names_the_upstream_pin() {
    let (upstream, commit) = local_upstream_repo();
    let repo = upstream.path().to_str().unwrap().to_owned();
    for fallback in [false, true] {
        let (_state, _cache, mngr) = manager_following_local_links().await;
        let id = mngr.create_session(sample_config(), None).await.unwrap();
        seed_workspace_package(&mngr, id, "pkg-ok").await;
        seed_workspace_mfile(
            &mngr,
            id,
            &format!(
                "[upstream]\nrepo = \"{repo}\"\nlocked_commit = \"{commit}\"\n\n\
                 [defaults.session]\npackages = [\"pkg-ok\", \"no-such-pkg-up\"]\n"
            ),
        )
        .await;
        let handle = box_handle(&mngr, id).await;
        handle
            .configure_loadout(WireContribution::default())
            .await
            .expect("packages gate nothing at compose");
        handle
            .check_packages_at_finalize(PACKAGE_CHECK_DEADLINE)
            .await;
        if fallback {
            handle.forget_composed_graph_names().await;
        }
        let err = handle
            .finalize()
            .await
            .expect_err("a package absent at the pin must not activate");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let msg = err.to_string();
        assert!(
            msg.contains("no such package: no-such-pkg-up (declared by project")
                && msg.contains("; the session was not activated"),
            "the old refusal text stays (fallback: {fallback}), got {msg:?}"
        );
        assert!(
            msg.contains(&repo) && msg.contains(&commit[..7]) && !msg.contains(&commit),
            "the note names the repo and the short pin (fallback: {fallback}), got {msg:?}"
        );
        assert_eq!(
            msg.matches("min update").count(),
            1,
            "the note appears once (fallback: {fallback}), got {msg:?}"
        );
        assert_ne!(status_of(&mngr, id).await, boxes::BoxState::Active);
    }
}

/// inbox#1258: a box whose `[upstream]` names a repository on this
/// machine is refused at compose, before anything clones it, and the
/// refusal says why; nothing is cloned into the daemon's checkouts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compose_refuses_an_upstream_repository_on_this_machine() {
    let (upstream, commit) = local_upstream_repo();
    let repo = upstream.path().to_str().unwrap().to_owned();
    let (state, cache, mngr) = manager().await;
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    seed_workspace_package(&mngr, id, "pkg-ok").await;
    seed_workspace_mfile(
        &mngr,
        id,
        &format!(
            "[upstream]\nrepo = \"{repo}\"\nlocked_commit = \"{commit}\"\n\n\
             [defaults.session]\npackages = [\"pkg-ok\"]\n"
        ),
    )
    .await;
    let handle = box_handle(&mngr, id).await;

    let Err(err) = handle.configure_loadout(WireContribution::default()).await else {
        panic!("a repository on this machine must not be cloned for a box");
    };

    let msg = err.to_string();
    assert!(
        msg.contains(&repo) && msg.contains("only from an https, http, ssh or git URL"),
        "the refusal names the link and why, got {msg:?}"
    );
    // The daemon's checkouts live under its state or cache directory.
    let mut names = walk_names(state.path());
    names.extend(walk_names(cache.path()));
    assert!(
        !names.iter().any(|n| n == "HEAD"),
        "nothing was cloned for the box: {names:?}"
    );
}

/// A `minimal.toml` the confined read refuses is not scaffolded over: a
/// link to nothing and a link out of the workspace are each left as they
/// are, no default file is written, and the compose fails with the refusal,
/// naming the file and nothing of what a link leads to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compose_refuses_a_minimal_toml_the_read_refuses_and_scaffolds_nothing() {
    let outside_dir = TempDir::new().unwrap();
    let outside = outside_dir.path().join("outside.toml");
    std::fs::write(&outside, "outside-secret = = 1\n").unwrap();
    for target in [std::path::PathBuf::from("missing.toml"), outside.clone()] {
        let (_state, _cache, mngr) = manager().await;
        let id = mngr.create_session(sample_config(), None).await.unwrap();
        let handle = box_handle(&mngr, id).await;
        let ws = handle.paths().await.unwrap().working;
        let ws = ws.as_utf8_path().as_std_path().to_path_buf();
        let link = ws.join(mfile::MFILE_NAME);
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let Err(err) = handle.configure_loadout(WireContribution::default()).await else {
            panic!("a refused minimal.toml ({target:?}) must fail the compose");
        };

        let msg = err.to_string();
        assert!(msg.contains(mfile::MFILE_NAME), "{target:?}: {msg}");
        assert!(!msg.contains("outside-secret"), "{target:?}: {msg}");
        assert_eq!(
            std::fs::read_link(&link).expect("the link is left as it was"),
            target
        );
        assert!(
            !ws.join(".minimal").exists() && !ws.join("missing.toml").exists(),
            "{target:?}: nothing was scaffolded"
        );
    }
    assert_eq!(
        std::fs::read_to_string(&outside).unwrap(),
        "outside-secret = = 1\n"
    );
}

/// Every file and directory name under `dir`, recursively.
fn walk_names(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            out.push(entry.file_name().to_string_lossy().into_owned());
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                out.extend(walk_names(&entry.path()));
            }
        }
    }
    out
}

async fn status_of(mngr: &BoxManagerHandle, id: BoxId) -> boxes::BoxState {
    mngr.get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the record should survive the finalize")
        .status
}

/// A `[session]` package the graph does not declare is refused at
/// finalize, naming the package and the project that declared it, and
/// the record is not promoted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalize_refuses_an_unknown_session_package() {
    let (_state, _cache, mngr, id, outcome) = finalize_with_package_check(
        &["no-such-pkg-zz"],
        WireContribution::default(),
        PACKAGE_CHECK_DEADLINE,
    )
    .await;
    let err = outcome.expect_err("an unknown package must not activate");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let msg = err.to_string();
    assert!(
        msg.contains("no such package: no-such-pkg-zz") && msg.contains("project"),
        "the error should name the package and its declarer, got {msg:?}"
    );
    assert!(
        !msg.contains("pkg-ok"),
        "a package that resolves is not reported, got {msg:?}"
    );
    assert_ne!(status_of(&mngr, id).await, boxes::BoxState::Active);
}

/// The same refusal for a package that arrives through a loadout: the
/// project resolves, the loadout's package does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalize_refuses_an_unknown_loadout_package() {
    use boxes::wire::primitives::{WirePackageRef, WireSource};

    let mut contribution = WireContribution::default();
    contribution.requested_packages.push(WirePackageRef {
        name: "no-such-pkg-qq".into(),
        source: WireSource::UserLoadout {
            name: "editor".into(),
        },
    });
    let (_state, _cache, mngr, id, outcome) =
        finalize_with_package_check(&[], contribution, PACKAGE_CHECK_DEADLINE).await;
    let err = outcome.expect_err("an unknown loadout package must not activate");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    let msg = err.to_string();
    assert!(
        msg.contains("no such package: no-such-pkg-qq") && msg.contains("loadout `editor`"),
        "the error should name the package and its loadout, got {msg:?}"
    );
    assert_ne!(status_of(&mngr, id).await, boxes::BoxState::Active);
}

/// A composition whose every package resolves still finalizes to
/// `Active` with the check on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalize_with_resolvable_packages_still_activates() {
    let (_state, _cache, mngr, id, outcome) =
        finalize_with_package_check(&[], WireContribution::default(), PACKAGE_CHECK_DEADLINE).await;
    let response = outcome.expect("a session whose packages resolve should finalize");
    assert!(
        !response.package_check_skipped,
        "a check that ran to a verdict is not skipped"
    );
    assert_eq!(status_of(&mngr, id).await, boxes::BoxState::Active);
}

/// A check that cannot resolve the graph within its deadline steps
/// aside instead of failing the finalize: the box activates with
/// its unknown name unresolved, which the launch reports at first
/// exec, exactly as before the check existed. This is the daemon-side
/// bound on the work the check adds to the `FinalizeSession`
/// round-trip — a cold-cache upstream clone can outlast the client's
/// own deadline, and a client that expires does not cancel the
/// daemon-side finalize, so the check must not hold the record's
/// promotion hostage to work the client has stopped waiting for.
///
/// A zero deadline pins the expiry path without a slow graph to wait
/// out: the check measures its budget before any judging, and an
/// already-lapsed deadline steps aside at that first measurement —
/// deterministically, because tokio polls the check once before its
/// timer, so the zero-duration timer alone cannot be relied on to
/// fire first against judging this cheap. The composition names an
/// unknown package so a check that ignored its deadline would refuse
/// instead of activate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalize_with_an_expired_package_check_still_activates() {
    let (_state, _cache, mngr, id, outcome) = finalize_with_package_check(
        &["no-such-pkg-exp"],
        WireContribution::default(),
        std::time::Duration::ZERO,
    )
    .await;
    let response = outcome.expect("an expired check steps aside; the session still activates");
    assert!(
        response.package_check_skipped,
        "an expired check reports the skip so the client can warn"
    );
    assert_eq!(status_of(&mngr, id).await, boxes::BoxState::Active);
}

/// The held [`Composition`] actually carries the project
/// composable's packages — not just an entry-shaped placeholder.
/// Guards against a `run_composer` refactor that would produce
/// a well-shaped-but-empty composition and silently pass the
/// existing lifecycle tests.
///
/// [`Composition`]: boxes::core::compose::Composition
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn created_box_composition_carries_project_packages() {
    let (_state, _cache, mngr, id, _response) =
        create_and_configure("[defaults.session]\npackages = [\"ripgrep\", \"jq\"]\n").await;

    let comp = peek_composition(&mngr, id).await;
    let package_names: std::collections::BTreeSet<&str> =
        comp.packages().iter().map(|p| p.package()).collect();
    assert!(
        package_names.contains("ripgrep"),
        "ripgrep should be in composition packages, got {package_names:?}"
    );
    assert!(
        package_names.contains("jq"),
        "jq should be in composition packages, got {package_names:?}"
    );
}

/// `[stack] build_packages` and `runtime_packages` land in the
/// composition alongside any `[session] packages`, so a project
/// declaring stack extras (or having no `[session]` block at
/// all) still gets those packages into its sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn created_box_composition_includes_stack_packages() {
    let (_state, _cache, mngr, id, _response) = create_and_configure(
        "[stack]\n\
         use = \"shell\"\n\
         build_packages = [\"cmake\"]\n\
         runtime_packages = [\"postgres\"]\n",
    )
    .await;

    let comp = peek_composition(&mngr, id).await;
    let package_names: std::collections::BTreeSet<&str> =
        comp.packages().iter().map(|p| p.package()).collect();
    assert!(
        package_names.contains("cmake"),
        "stack build_packages should reach the composition, got {package_names:?}"
    );
    assert!(
        package_names.contains("postgres"),
        "stack runtime_packages should reach the composition, got {package_names:?}"
    );
}

/// [`build_composables`] with a [`ProjectResolution::NoMFile`]
/// yields no composables regardless of the wire contribution.
/// The wire contribution isn't discarded by the composer — it
/// still lands via `SessionComposer::new(contribution)`; this
/// helper is only responsible for daemon-side additions.
#[test]
fn build_composables_no_mfile_yields_nothing() {
    use boxes::wire::primitives::{WirePackageRef, WireSource};

    let path = DaemonAbsPath::try_new("/proj").unwrap();
    let mut contribution = WireContribution::default();
    contribution.requested_packages.push(WirePackageRef {
        name: "helix".into(),
        source: WireSource::UserLoadout {
            name: "test".into(),
        },
    });
    let (project, packages) = build_composables(
        &path,
        &declared_path(),
        &ProjectResolution::NoMFile,
        &contribution,
        true,
    )
    .unwrap();
    assert!(project.is_none(), "NoMFile → no ProjectComposable");
    assert!(packages.is_empty(), "NoMFile → no PackageComposables");
}

/// [`build_composables`] on a resolved project stamps every
/// project-contributed package with `Source::Project` naming the
/// *declared* project path, not the per-session workspace the
/// mfile was read out of. The hooks policy matches projects by
/// this path and every error message quotes it, so a per-session
/// value would be unmatchable and unrecognizable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn build_composables_project_provenance_names_declared_path() {
    use std::io::Write;

    let project = TempDir::new().unwrap();
    let mfile_path = project.path().join(mfile::MFILE_NAME);
    let mut f = std::fs::File::create(&mfile_path).unwrap();
    writeln!(f, "[defaults.session]\npackages = [\"cargo\"]").unwrap();
    drop(f);

    let cache = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let mctx_config = mctx::ConfigBuilder::new()
        .with_cache_dir(cache.path())
        .with_state_dir(state.path())
        .with_daemon_id("test".to_string())
        .build()
        .unwrap();
    let daemon = std::sync::Arc::new(mctx::DaemonContext::init(mctx_config).unwrap());

    let path = DaemonAbsPath::try_new(project.path().to_str().unwrap()).unwrap();
    let resolution = resolve_project_ctx_and_graph(&daemon, &path)
        .expect("a stdlib-only mfile resolves offline");
    assert!(
        matches!(resolution, ProjectResolution::Full(..)),
        "an mfile on disk with a resolvable graph → Full",
    );
    let (project_composable, _packages) = build_composables(
        &path,
        &declared_path(),
        &resolution,
        &WireContribution::default(),
        true,
    )
    .unwrap();

    use boxes::core::compose::Composable as _;
    let contribution = project_composable
        .expect("[session] block → ProjectComposable present")
        .contribute(&|_| Err(std::env::VarError::NotPresent))
        .expect("the fixture's [session] block contributes cleanly");
    let sources: Vec<_> = contribution
        .packages()
        .iter()
        .map(boxes::core::source::Provenanced::source)
        .collect();
    assert!(!sources.is_empty(), "fixture should contribute a package");
    for source in sources {
        let boxes::core::source::Source::Project { path } = source else {
            panic!("project material should carry Source::Project, got {source:?}");
        };
        assert_eq!(
            path.as_utf8_path().as_str(),
            declared_path().as_utf8_path().as_str(),
            "provenance should name the declared project path, not the workspace",
        );
    }
}

/// A project whose `minimal.toml` demands a newer standard
/// library than the daemon ships fails graph resolution, and
/// [`run_compose`] surfaces that as an `InvalidInput` error
/// rather than silently dropping every package contribution.
/// Regression guard for the `MFileOnly` fallback, which let
/// `min session activate` succeed (exit 0) while the session
/// came up missing all package material.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_compose_returns_invalid_input_when_graph_resolution_fails() {
    use std::io::Write;

    let project = TempDir::new().unwrap();
    let mfile_path = project.path().join(mfile::MFILE_NAME);
    let mut f = std::fs::File::create(&mfile_path).unwrap();
    writeln!(
        f,
        "[stdlib]\nminimum_version = \"999.0.0\"\n\n[defaults.session]\npackages = [\"cargo\"]"
    )
    .unwrap();
    drop(f);

    let cache = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let mctx_config = mctx::ConfigBuilder::new()
        .with_cache_dir(cache.path())
        .with_state_dir(state.path())
        .with_daemon_id("test".to_string())
        .build()
        .unwrap();
    let daemon = std::sync::Arc::new(mctx::DaemonContext::init(mctx_config).unwrap());

    let path = DaemonAbsPath::try_new(project.path().to_str().unwrap()).unwrap();
    let err = run_compose(
        &daemon,
        &path,
        &declared_path(),
        WireContribution::default(),
        true,
    )
    .expect_err("an outdated stdlib must fail the compose, not degrade");
    assert_eq!(
        err.kind(),
        ErrorKind::InvalidInput,
        "graph-resolution failure should surface as InvalidInput, got {err:?}",
    );
    assert!(
        err.to_string()
            .contains("newer version of the standard library needed"),
        "the error should carry the graph's own diagnostic, got {err}",
    );
}

/// [`run_composer`] with an empty client contribution and no
/// daemon-side composables produces a Ready outcome with an
/// empty [`Composition`]. Baseline for the composer wiring.
#[test]
fn run_composer_empty_inputs_yield_ready_empty() {
    let outcome = run_composer(WireContribution::default(), None, Vec::new()).expect("no failures");
    match outcome {
        ComposeOutcome::Ready(composition) => {
            assert!(composition.packages().is_empty());
            assert!(composition.vars().is_empty());
            assert!(composition.attachments().is_empty());
            assert!(composition.lifecycle_hooks().is_empty());
        }
        other => panic!("expected Ready, got {other:?}"),
    }
}

/// `min check` runs as a session side-op, so the stream contract the
/// renderer in `env::run_check` depends on has to hold: the actor accepts
/// a `StartCheck`, results flow, and the channel closes after exactly one
/// terminal outcome. This workspace holds no `packages/`, `profiles/`, or
/// `stacks/` dirs, so there is nothing to check and the run completes
/// clean — the terminal update is the whole point here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_check_closes_with_exactly_one_terminal_outcome() {
    use crate::box_ops::{CheckOpts, CheckOutcome, CheckUpdate};

    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;
    // `start_check` builds a fresh workspace-rooted context per call, so
    // the workspace needs an mfile for it to resolve at all.
    seed_workspace_mfile(&mngr, id, "").await;

    let mut updates = box_handle(&mngr, id)
        .await
        .start_check(CheckOpts {
            packages: true,
            stacks: true,
            fix: false,
            filter_names: vec![],
            skip_checkers: vec![],
        })
        .await
        .expect("starting a check on an Active session should succeed");

    let mut outcomes = Vec::new();
    while let Some(update) = updates.recv().await {
        match update {
            CheckUpdate::Checked { object, .. } => {
                panic!("nothing to check in an empty workspace, got {object}")
            }
            CheckUpdate::Finished(o) => outcomes.push(o),
        }
    }

    assert!(
        matches!(
            outcomes.as_slice(),
            [CheckOutcome::Completed { failed: false }]
        ),
        "expected exactly one clean terminal outcome, got {outcomes:?}",
    );
}

/// The output is resolved before the side-op spawns, so an unknown name is
/// a plain error rather than a terminal update on a channel the caller
/// would first have to be handed and drain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_materialize_rejects_an_unknown_output_by_name() {
    use crate::box_ops::MaterializeOpts;

    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box(&mngr).await;
    // Builds a fresh workspace-rooted context, so an mfile must exist.
    seed_workspace_mfile(&mngr, id, "").await;

    let err = box_handle(&mngr, id)
        .await
        .start_materialize(MaterializeOpts {
            output_name: "no-such-output".to_string(),
            arch: None,
        })
        .await
        .expect_err("an output the minimal file does not declare must be refused");

    assert_eq!(
        err.kind(),
        std::io::ErrorKind::NotFound,
        "an undeclared output is a NotFound, got {err:?}"
    );
    assert!(
        err.to_string().contains("no-such-output"),
        "the error must name the output that was asked for, got {err}"
    );
}

/// The manager's holder of live boxes keeps them in the time order of
/// their box ids, which is the order they were created in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn creation_order_holder_follows_box_id_time_order() {
    let (_state, _cache, mngr) = manager().await;

    let mut created = Vec::new();
    for n in 0..4 {
        let mut config = sample_config();
        config.name = Some(format!("box-{n}"));
        created.push(mngr.create_session(config, None).await.unwrap());
        // A clock tick between creates, so each id's timestamp is its own.
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    let (send, recv) = Responder::channel();
    let _ = mngr.sender.send(ManagerMessage::RunningIds(send)).await;
    let held = recv.await.unwrap().unwrap();
    assert_eq!(held, created, "the holder keeps creation order");

    let stamps: Vec<_> = held
        .iter()
        .map(|id| {
            let uuid: &uuid::Uuid = id.as_ref();
            assert_eq!(uuid.get_version_num(), 7, "every box id is a UUIDv7");
            uuid.get_timestamp()
                .expect("a UUIDv7 carries its mint time")
                .to_unix()
        })
        .collect();
    assert!(
        stamps.windows(2).all(|w| w[0] <= w[1]),
        "the holder's order is the ids' time order: {stamps:?}"
    );
    for id in &created {
        let record = mngr
            .get_record(BoxKeyPredicate::Id(*id))
            .await
            .unwrap()
            .expect("each created box has a record");
        assert_eq!(record.id, *id, "the record is keyed by the box id");
    }
}

/// BEP-007: the sealed values a create request carries ride the box's
/// stored record, and a host launch takes them from it, so every launch,
/// after a daemon restart included, places them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sealed_deliveries_ride_the_record_to_the_host_params() {
    let (_state, _cache, mngr) = manager().await;
    let deliveries = vec![
        boxes::SealedDelivery {
            variable: "GH_TOKEN".to_string(),
            sealed: "v1.sealed-one".to_string(),
        },
        boxes::SealedDelivery {
            variable: "GITHUB_TOKEN".to_string(),
            sealed: "v1.sealed-two".to_string(),
        },
    ];
    let config = minimald_rpc::BoxConfig {
        sealed_deliveries: deliveries.clone(),
        ..sample_config()
    };
    let id = mngr.create_session(config, None).await.unwrap();
    let record = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the created box has a record");
    assert_eq!(record.sealed_deliveries, deliveries);
    assert_eq!(crate::box_runtime::launch_deliveries(&record), deliveries);

    // The `GetSessionRecord` reply for the grant box carries no sealed
    // value, on the wire or in the record, while the store keeps them.
    let reply = crate::rpc::session_record_response(Some(record.clone()));
    let replied = reply.record.as_ref().expect("the reply carries the record");
    assert!(replied.sealed_deliveries.is_empty(), "{replied:?}");
    assert_eq!(replied.id, record.id);
    let wire = serde_json_lenient::to_string(&reply).unwrap();
    assert!(
        !wire.contains("v1.sealed-one") && !wire.contains("sealed_deliveries"),
        "{wire}"
    );
    let stored = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the store still has the record");
    assert_eq!(stored.sealed_deliveries, deliveries);

    // A box with no grant carries none.
    let id = mngr
        .create_session(
            minimald_rpc::BoxConfig {
                name: Some("no-grant".to_string()),
                ..sample_config()
            },
            None,
        )
        .await
        .unwrap();
    let record = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the created box has a record");
    assert!(crate::box_runtime::launch_deliveries(&record).is_empty());

    // A grant whose name is not a variable name is refused, and no record
    // is stored for it.
    let err = mngr
        .create_session(
            minimald_rpc::BoxConfig {
                name: Some("bad-grant".to_string()),
                sealed_deliveries: vec![boxes::SealedDelivery {
                    variable: "X=1; touch /tmp/owned #".to_string(),
                    sealed: "v1.sealed-three".to_string(),
                }],
                ..sample_config()
            },
            None,
        )
        .await
        .expect_err("a grant name that is not a variable name is refused");
    assert!(
        err.to_string()
            .contains("not a valid environment variable name"),
        "{err}"
    );
    assert!(
        mngr.get_record(BoxKeyPredicate::Name("bad-grant".to_string()))
            .await
            .unwrap()
            .is_none()
    );
}

/// The spec stored beside the box `id`, as JSON.
async fn stored_spec_json(mngr: &BoxManagerHandle, id: BoxId) -> serde_json_lenient::Value {
    let spec_path = mngr.box_events(id).await.unwrap().object.spec_path();
    let bytes = std::fs::read(spec_path.as_utf8_path()).expect("the spec is stored");
    serde_json_lenient::from_slice(&bytes).expect("the stored spec is JSON")
}

/// BEP-011: the proxy's root a create request carries joins the stored
/// spec's `infrastructure_cas`, in canonical PEM, when the box declares a
/// credentialed upstream, its steering is not `off`, and the root passed
/// the published-root check. Every launch reads it from there, so the
/// record keeps no copy. A create with no spec keeps the anchor on the
/// record instead. Any other box gets no anchor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stored_spec_carries_the_interception_anchor() {
    use crate::trust_store::tests::{ROOT_FIXTURE, ROOT_FIXTURE_MIXED};
    use boxes::core::bep::{BepSettings, Steering};
    let (state, _cache, mngr) = manager().await;
    let grant_policy = |steering: Steering| boxes::BoxPolicy {
        credentialed_upstream: Some(boxes::CredentialedUpstream {
            bep: BepSettings {
                steering: Some(steering),
                ..BepSettings::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    let created = |policy: boxes::BoxPolicy, root: Option<&str>| minimald_rpc::BoxConfig {
        policy,
        root_certificate: root.map(str::to_owned),
        ..unnamed_config()
    };
    // The root in another line layout is stored in canonical PEM.
    let wrapped = ROOT_FIXTURE.replace('\n', "\r\n");

    let id = mngr
        .create_box_with_spec(
            created(grant_policy(Steering::ProxyEnv), Some(wrapped.as_str())),
            Some(task_spec("grant", None)),
            None,
            None,
        )
        .await
        .unwrap();
    let stored = stored_spec_json(&mngr, id).await;
    assert_eq!(
        stored["infrastructure_cas"],
        serde_json_lenient::json!([{ "pem": ROOT_FIXTURE }]),
        "{stored}"
    );
    assert!(stored.get("trusted_cas").is_none(), "{stored}");
    let spec: mfile::spec::BoxSpec = serde_json_lenient::from_value(stored).unwrap();
    let record = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the created box has a record");
    assert_eq!(
        crate::box_runtime::launch_trust_cas(&record, Some(&spec)),
        [ROOT_FIXTURE]
    );
    assert!(
        crate::box_runtime::launch_system_cas(&record).is_empty(),
        "the anchor never joins the VM's own store"
    );
    let wire = serde_json_lenient::to_string(&record).unwrap();
    assert!(!wire.contains("root_certificate"), "{wire}");
    assert!(!wire.contains("BEGIN CERTIFICATE"), "{wire}");

    // A create with no spec, such as an interactive `min task run`, keeps
    // the anchor on the record, and its launches read it from there.
    let id = mngr
        .create_box_with_spec(
            created(grant_policy(Steering::ProxyEnv), Some(ROOT_FIXTURE)),
            None,
            None,
            None,
        )
        .await
        .unwrap();
    let record = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the created box has a record");
    assert_eq!(record.infrastructure_cas, [ROOT_FIXTURE]);
    assert_eq!(
        crate::box_runtime::launch_trust_cas(&record, None),
        [ROOT_FIXTURE]
    );

    // Steering `off`, a box with no grant, and a create with no root get
    // no anchor.
    for (entry, config) in [
        (
            "off",
            created(grant_policy(Steering::Off), Some(ROOT_FIXTURE)),
        ),
        ("no-grant", created(Default::default(), Some(ROOT_FIXTURE))),
        ("no-root", created(grant_policy(Steering::ProxyEnv), None)),
    ] {
        let id = mngr
            .create_box_with_spec(config, Some(task_spec(entry, None)), None, None)
            .await
            .unwrap();
        let stored = stored_spec_json(&mngr, id).await;
        assert!(
            stored.get("infrastructure_cas").is_none(),
            "{entry}: {stored}"
        );
    }

    // A root that is not the published one passed no check: no anchor.
    publish_root(state.path(), ROOT_FIXTURE_MIXED);
    let id = mngr
        .create_box_with_spec(
            created(grant_policy(Steering::ProxyEnv), Some(ROOT_FIXTURE)),
            Some(task_spec("foreign", None)),
            None,
            None,
        )
        .await
        .unwrap();
    let stored = stored_spec_json(&mngr, id).await;
    assert!(stored.get("infrastructure_cas").is_none(), "{stored}");
}

/// A client never sets `infrastructure_cas`, and a `trusted_cas` item must
/// be one CA certificate in canonical PEM: the create is refused with exit
/// 3 before any record exists. A spec whose `trusted_cas` passes is stored
/// with it, and the box's launches read it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_refuses_client_cas_the_daemon_does_not_take() {
    use crate::trust_store::tests::ROOT_FIXTURE;
    let (_state, _cache, mngr) = manager().await;
    let with = |entry: &str, key: &str, value: serde_json_lenient::Value| {
        let mut spec = task_spec(entry, None);
        spec.as_object_mut()
            .expect("a spec is an object")
            .insert(key.to_owned(), value);
        spec
    };
    let cases = [
        (
            with(
                "infra",
                "infrastructure_cas",
                serde_json_lenient::json!([{ "pem": ROOT_FIXTURE }]),
            ),
            "The box spec carries `infrastructure_cas`.",
        ),
        (
            with(
                "garbage",
                "trusted_cas",
                serde_json_lenient::json!([{ "pem": ROOT_FIXTURE }, { "pem": "garbage" }]),
            ),
            "Item 2 of the box spec's `trusted_cas` is not a CA the box can trust",
        ),
        (
            with(
                "two-keys",
                "trusted_cas",
                serde_json_lenient::json!([{ "pem": ROOT_FIXTURE, "file": "ca.pem" }]),
            ),
            "Item 1 of the box spec's `trusted_cas` is not a CA the box can trust: \
             it is not a table with one `pem` string.",
        ),
        (
            with(
                "not-canonical",
                "trusted_cas",
                serde_json_lenient::json!([{ "pem": ROOT_FIXTURE.replace('\n', "\r\n") }]),
            ),
            "it is not one certificate in canonical PEM",
        ),
        (
            with("not-a-list", "trusted_cas", serde_json_lenient::json!("x")),
            "The box spec's `trusted_cas` is not a list.",
        ),
    ];
    for (spec, words) in cases {
        let before = mngr.list_boxes(None).await.unwrap().len();
        let err = mngr
            .create_box_with_spec(unnamed_config(), Some(spec), None, None)
            .await
            .expect_err("the create is refused");
        assert_eq!(
            crate::box_manager::admission_refusal(&err),
            Some(3),
            "{err}"
        );
        let text = err.to_string();
        assert!(text.starts_with("No box was created."), "{text}");
        assert!(text.contains(words), "{text}");
        assert_eq!(
            mngr.list_boxes(None).await.unwrap().len(),
            before,
            "a refused create files no record"
        );
    }

    let trusted = with(
        "trusted",
        "trusted_cas",
        serde_json_lenient::json!([{ "pem": ROOT_FIXTURE }]),
    );
    let id = mngr
        .create_box_with_spec(unnamed_config(), Some(trusted.clone()), None, None)
        .await
        .expect("a spec with a valid trusted CA creates its box");
    let stored = stored_spec_json(&mngr, id).await;
    assert_eq!(stored, trusted);
    let spec: mfile::spec::BoxSpec = serde_json_lenient::from_value(stored).unwrap();
    let record = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the created box has a record");
    assert_eq!(
        crate::box_runtime::launch_trust_cas(&record, Some(&spec)),
        [ROOT_FIXTURE]
    );
    // A CA that only the spec names, which a project or a loadout can add,
    // stays in the box: the VM's own store takes only the create's
    // `host_trusted_cas`, the client configuration's CAs.
    assert!(crate::box_runtime::launch_system_cas(&record).is_empty());
    let hosted = minimald_rpc::BoxConfig {
        host_trusted_cas: vec![ROOT_FIXTURE.to_owned()],
        ..unnamed_config()
    };
    let id = mngr
        .create_box_with_spec(hosted, Some(task_spec("hosted", None)), None, None)
        .await
        .expect("a valid host CA creates its box");
    let record = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the created box has a record");
    assert_eq!(
        crate::box_runtime::launch_system_cas(&record),
        [ROOT_FIXTURE]
    );

    // A host CA that is not one CA certificate in canonical PEM is refused
    // like a spec's.
    let before = mngr.list_boxes(None).await.unwrap().len();
    let bad = minimald_rpc::BoxConfig {
        host_trusted_cas: vec![ROOT_FIXTURE.replace('\n', "\r\n")],
        ..unnamed_config()
    };
    let err = mngr
        .create_box_with_spec(bad, Some(task_spec("bad-host", None)), None, None)
        .await
        .expect_err("the create is refused");
    assert_eq!(
        crate::box_manager::admission_refusal(&err),
        Some(3),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("the CAs from the client configuration"),
        "{err}"
    );
    assert_eq!(mngr.list_boxes(None).await.unwrap().len(), before);
}

/// BOX-012: a restart reaps the pending record and keeps the running one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_keeps_running_records_and_reaps_pending_ones() {
    let (state, cache, mngr, pending, _response) = create_pending_box().await;
    let mut config = sample_config();
    config.name = Some("still-running".to_string());
    let running = create_active_box_with(&mngr, config).await;
    assert_eq!(status_of(&mngr, pending).await, boxes::BoxState::Pending);

    let restarted = manager_over(state.path(), cache.path()).await;

    assert_eq!(
        restarted
            .get_record(BoxKeyPredicate::Id(pending))
            .await
            .unwrap(),
        None,
        "the restart reaps a pending record"
    );
    assert!(
        restarted
            .get_record(BoxKeyPredicate::Id(running))
            .await
            .unwrap()
            .is_some(),
        "the restart keeps a running record"
    );
}

/// Milliseconds since the Unix epoch, the unit of an event's `ts`.
fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// The directories a box sees: every one of them is mounted into it.
async fn box_visible_dirs(mngr: &BoxManagerHandle, id: BoxId) -> Vec<DaemonAbsPath> {
    let paths = box_handle(mngr, id).await.paths().await.unwrap();
    vec![
        paths.working,
        paths.cache,
        paths.home,
        paths.attachments,
        paths.hooks,
    ]
}

/// BOX-040: creating a box writes its `created` event, naming the box,
/// its parent and when, into a file beside the record in the daemon's
/// state directory, outside every directory the box sees.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_written_outside_box_filesystem_with_box_parent_ts_type() {
    let (state, _cache, mngr) = manager().await;
    let before = now_ms();
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    let after = now_ms();

    let mut reader = mngr.box_events(id).await.unwrap();
    let events = reader.read_new().unwrap();
    assert_eq!(events.len(), 1, "one event per transition: {events:?}");
    let created = &events[0];
    assert_eq!(created.kind, BoxEventType::Created);
    assert_eq!(created.box_id, id);
    assert_eq!(
        created.parent, None,
        "a box created outside any box has no parent"
    );
    assert!(
        (before..=after).contains(&created.ts),
        "{before} <= {} <= {after}",
        created.ts
    );

    let events_path = reader.object.events_path();
    let events_path = events_path.as_utf8_path();
    let sessions = camino::Utf8Path::from_path(state.path())
        .unwrap()
        .join("sessions");
    assert!(events_path.starts_with(&sessions));
    assert!(
        events_path.parent().unwrap().join("record.json").exists(),
        "the events file sits beside the record"
    );
    for seen in box_visible_dirs(&mngr, id).await {
        assert!(
            !events_path.starts_with(seen.as_utf8_path()),
            "{events_path} is inside {seen}, which the box sees"
        );
    }
}

/// BOX-041, placement only: the box's events file is outside every
/// directory the box can see. An events file written into those
/// directories, whatever it claims, is not the box's events. The read
/// returns only what the daemon wrote. No process runs inside a box here.
/// The proof that uid 0 inside a real sandbox cannot append is the
/// `_root_integration` test that #2661 owns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_box_root_cannot_append_events() {
    let (_state, _cache, mngr) = manager().await;
    let id = mngr.create_session(sample_config(), None).await.unwrap();

    let forged = BoxEvent {
        box_id: id,
        parent: None,
        ts: now_ms(),
        kind: BoxEventType::Exited,
        data: EventData::new(),
    };
    let line = forged.to_line().unwrap();
    for seen in box_visible_dirs(&mngr, id).await {
        let dir = seen.as_utf8_path();
        std::fs::create_dir_all(dir).unwrap();
        for name in [boxes::events::EVENTS_FILE, "record.json"] {
            std::fs::write(dir.join(name), &line).unwrap();
        }
    }

    let mut reader = mngr.box_events(id).await.unwrap();
    let events = reader.read_new().unwrap();
    assert_eq!(
        events.iter().map(|e| e.kind).collect::<Vec<_>>(),
        [BoxEventType::Created],
        "no event written inside the box reaches its stream"
    );
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(reader.object.events_path().as_utf8_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "only the daemon's user can open it");
    }
}

/// BOX-162: a complete line of the events file that is not an event
/// makes the read fail with `InvalidData`, naming the line's byte offset.
/// The read cannot return every retained event, so it does not end as
/// complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_read_fails_on_a_refused_line() {
    use std::io::Write as _;

    let (_state, _cache, mngr) = manager().await;
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    let mut reader = mngr.box_events(id).await.unwrap();
    let path = reader.object.events_path();
    let bad_at = std::fs::metadata(path.as_utf8_path()).unwrap().len();
    std::fs::OpenOptions::new()
        .append(true)
        .open(path.as_utf8_path())
        .unwrap()
        .write_all(b"not an event\n")
        .unwrap();

    let err = reader.read_new().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    assert!(
        err.to_string().contains(&format!("byte {bad_at}")),
        "the error names the offset: {err}"
    );
}

/// BOX-040: the event a writer passes `data` to carries it, and reads back
/// with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn written_event_carries_its_data() {
    let (_state, _cache, mngr) = manager().await;
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    let mut reader = mngr.box_events(id).await.unwrap();
    let created = reader.read_new().unwrap();
    assert!(created[0].data.is_empty(), "created carries an empty data");

    let data: EventData = [("reason".to_string(), "stopped".into())]
        .into_iter()
        .collect();
    let written = write_box_event(&reader.object, BoxEventType::Exited, data.clone()).unwrap();
    assert_eq!(written.data, data);
    assert_eq!(reader.read_new().unwrap(), [written]);
}

/// Drives the `ReadEvents` subsystem: writes the request and half-closes,
/// and returns the response lines as they arrive.
async fn open_events_read(
    client: &mut crate::test_harness::TestClient,
    id: BoxId,
    follow: bool,
) -> tokio::io::Lines<tokio::io::BufReader<russh::ChannelStream<russh::client::Msg>>> {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    let channel = client
        .open_subsystem(minimald_rpc::READ_EVENTS_SUBSYSTEM, &[])
        .await;
    let mut stream = channel.into_stream();
    let req = minimald_rpc::ReadEventsRequest { id, follow };
    stream
        .write_all(&serde_json_lenient::to_vec(&req).unwrap())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    tokio::io::BufReader::new(stream).lines()
}

/// The next update line, or `None` at the end of the stream.
async fn next_update(
    lines: &mut tokio::io::Lines<tokio::io::BufReader<russh::ChannelStream<russh::client::Msg>>>,
) -> Option<minimald_rpc::ReadEventsUpdate> {
    tokio::time::timeout(std::time::Duration::from_secs(30), lines.next_line())
        .await
        .expect("the read answers in time")
        .unwrap()
        .map(|line| serde_json_lenient::from_str(&line).expect("each line is an update"))
}

/// BOX-162: a read of a box's events returns every retained event, in
/// the order the daemon wrote them, then `Done`. A read of a box no
/// record names returns no event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_read_returns_full_retained_stream_in_order() {
    use minimald_rpc::ReadEventsUpdate;

    let server = crate::test_harness::TestServer::new().await;
    let mut client = server.connect().await;
    let id = crate::test_harness::create_configured_box(&mut client, "evts", "/tmp").await;
    let mngr = server.state.box_manager().await;
    let reader = mngr.box_events(id).await.unwrap();
    let mut written = reader.object.read_events_from(0).unwrap().events;
    assert_eq!(written[0].kind, BoxEventType::Created);
    for kind in [
        BoxEventType::Started,
        BoxEventType::ExecStarted,
        BoxEventType::ExecExited,
        BoxEventType::Detached,
        BoxEventType::Resumed,
        BoxEventType::Renamed,
        BoxEventType::OomKilled,
        BoxEventType::Exited,
    ] {
        written.push(write_box_event(&reader.object, kind, EventData::new()).unwrap());
    }

    let mut lines = open_events_read(&mut client, id, false).await;
    let mut read = Vec::new();
    while let Some(update) = next_update(&mut lines).await {
        read.push(update);
    }
    let mut expected: Vec<ReadEventsUpdate> = written
        .into_iter()
        .map(|event| ReadEventsUpdate::Event { event })
        .collect();
    expected.push(ReadEventsUpdate::Done);
    assert_eq!(read, expected);

    let mut lines = open_events_read(&mut client, BoxId::mint(), false).await;
    assert_eq!(
        next_update(&mut lines).await,
        None,
        "an unknown box has no events"
    );
}

/// BOX-162: a followed read returns every retained event, then each new
/// one as it is written, and ends with `Reaped` once the box is reaped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_follow_replays_then_tails_until_reaped() {
    use minimald_rpc::ReadEventsUpdate;

    let server = crate::test_harness::TestServer::new().await;
    let mut client = server.connect().await;
    let id = crate::test_harness::create_configured_box(&mut client, "tail", "/tmp").await;
    let mngr = server.state.box_manager().await;
    let reader = mngr.box_events(id).await.unwrap();
    let mut retained = reader.object.read_events_from(0).unwrap().events;
    retained
        .push(write_box_event(&reader.object, BoxEventType::Started, EventData::new()).unwrap());

    let mut lines = open_events_read(&mut client, id, true).await;
    for event in retained {
        assert_eq!(
            next_update(&mut lines).await,
            Some(ReadEventsUpdate::Event { event })
        );
    }

    for kind in [BoxEventType::Detached, BoxEventType::Resumed] {
        let event = write_box_event(&reader.object, kind, EventData::new()).unwrap();
        assert_eq!(
            next_update(&mut lines).await,
            Some(ReadEventsUpdate::Event { event }),
            "a new event reaches the follower"
        );
    }

    mngr.delete_box(id).await.unwrap();
    assert_eq!(
        next_update(&mut lines).await,
        Some(ReadEventsUpdate::Reaped)
    );
    assert_eq!(
        next_update(&mut lines).await,
        None,
        "the stream ends at the reap"
    );
}

/// BOX-154: a daemon that starts and finds a `running` record with no
/// process left in the box sets it to `stopped`, with no exit code and no
/// signal, and records an `exited` event with that reason and no signal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_sets_orphaned_running_record_stopped_without_signal() {
    use boxes::core::record::{RecordState, StopEnding};

    let (state, cache, mngr) = manager().await;
    let mut config = sample_config();
    config.name = Some("orphaned".to_string());
    let orphaned = create_active_box_with(&mngr, config).await;
    let run_owned = create_active_box_with(&mngr, run_owned_config()).await;
    drop(mngr);

    // The restart: a fresh manager over the same state, and no process of
    // the earlier daemon's boxes left. Its start sets the record stopped.
    let restarted = manager_over(state.path(), cache.path()).await;

    let record = restarted
        .get_record(BoxKeyPredicate::Id(orphaned))
        .await
        .unwrap()
        .expect("the restart keeps the record");
    assert_eq!(
        record.state().unwrap(),
        RecordState::Stopped(StopEnding::AtDaemonStart)
    );
    assert_eq!(record.status, boxes::BoxState::Stopped);
    assert_eq!(record.exit_code, None);
    assert_eq!(record.signal, None);

    let mut reader = restarted.box_events(orphaned).await.unwrap();
    let events = reader.read_new().unwrap();
    let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, [BoxEventType::Created, BoxEventType::Exited]);
    let exited = &events[1];
    assert_eq!(exited.box_id, orphaned);
    assert_eq!(exited.data["reason"], "stopped");
    assert!(!exited.data.contains_key("signal"), "{:?}", exited.data);
    assert!(!exited.data.contains_key("exit_code"), "{:?}", exited.data);

    // The run's box is the resume's to destroy (NET-131), not this flip's.
    let run_record = restarted
        .get_record(BoxKeyPredicate::Id(run_owned))
        .await
        .unwrap()
        .expect("the flip leaves a run's box alone");
    assert_eq!(run_record.status, boxes::BoxState::Active);
}

/// BOX-018: a stopped box keeps its spec, exit code, ending signal, events
/// and parent readable until it is reaped, and the reap removes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_box_record_readable_until_reaped() {
    use boxes::core::record::{RecordState, StopEnding};

    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, sample_config()).await;
    // A spec beside the record, as a create that carries one writes it
    // (BOX-068). A launch reads it, so it must be a spec the daemon reads.
    let spec = serde_json_lenient::to_vec(&mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    ))
    .expect("a spec serializes");
    mngr.box_events(id)
        .await
        .unwrap()
        .object
        .store_spec(&spec)
        .unwrap();
    box_handle(&mngr, id)
        .await
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");

    let ending = mngr
        .stop_box_with_grace(id, false, std::time::Duration::from_secs(5))
        .await
        .expect("the stop succeeds");
    assert_eq!(
        ending,
        StopEnding::Signalled {
            signal: libc::SIGTERM
        }
    );

    // A second stop is refused: the box is not running.
    let again = mngr
        .stop_box_with_grace(id, false, std::time::Duration::from_secs(5))
        .await
        .expect_err("a stopped box cannot be stopped again");
    assert_eq!(again.kind(), ErrorKind::InvalidInput);

    // Read twice, so the record stays readable and unchanged.
    for _ in 0..2 {
        let record = mngr
            .get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("a stopped box keeps its record");
        assert_eq!(record.state().unwrap(), RecordState::Stopped(ending));
        assert_eq!(record.signal, Some(libc::SIGTERM));
        assert_eq!(record.exit_code, None);
        assert_eq!(record.parent, None, "a box created outside any box");

        let reader = mngr.box_events(id).await.unwrap();
        assert_eq!(reader.object.load_spec().unwrap(), Some(spec.clone()));
        let mut reader = reader;
        let events = reader.read_new().unwrap();
        let exited = events
            .iter()
            .find(|e| e.kind == BoxEventType::Exited)
            .expect("the stop's exited event is kept");
        assert_eq!(exited.data["reason"], "stopped");
        assert_eq!(exited.data["signal"], libc::SIGTERM);
        assert_eq!(exited.parent, None);
    }

    // The reap removes the record and its events.
    mngr.delete_box(id).await.unwrap();
    assert_eq!(
        mngr.get_record(BoxKeyPredicate::Id(id)).await.unwrap(),
        None
    );
    assert_eq!(
        mngr.box_events(id).await.unwrap_err().kind(),
        ErrorKind::NotFound
    );
}

/// Sets a retained record to `state` through a store over `state_dir`, as
/// the box's own stop or exit would have left it.
async fn set_record_state(
    state_dir: &std::path::Path,
    id: BoxId,
    state: boxes::core::record::RecordState,
) {
    let store = crate::store::Store::init(daemon_abs(state_dir))
        .await
        .unwrap();
    let handle = store
        .find(RecordPredicate::Id(id))
        .await
        .unwrap()
        .expect("the record is retained");
    let mut record = handle.record().await.unwrap();
    record.set_state(state);
    handle.write(record).await.unwrap();
}

/// A config named `name` whose project root is `root`, built from a
/// working path that is the same for every box.
fn rooted_config(name: &str, root: &str) -> minimald_rpc::BoxConfig {
    let mut config = sample_config();
    config.name = Some(name.to_string());
    config.project_path = HostAbsPath::try_new("/home/dev/proj").unwrap();
    config.project_root = Some(HostAbsPath::try_new(root).unwrap());
    config
}

/// BOX-158: the listing holds every retained record, in any state, with
/// its id, name, type, parent, project root and state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_returns_every_retained_record_with_state() {
    use boxes::core::record::{ExitEnding, RecordState, StopEnding};

    let (state, cache, mngr) = manager().await;
    let stopped = create_active_box_with(&mngr, rooted_config("stopped", "/home/dev/proj")).await;
    let exited = create_active_box_with(&mngr, rooted_config("exited", "/home/dev/proj")).await;
    drop(mngr);
    set_record_state(
        state.path(),
        stopped,
        RecordState::Stopped(StopEnding::Signalled {
            signal: libc::SIGTERM,
        }),
    )
    .await;
    set_record_state(state.path(), exited, RecordState::Exited(ExitEnding::Oom)).await;

    let mngr = manager_over(state.path(), cache.path()).await;
    let running = create_active_box_with(&mngr, rooted_config("running", "/home/dev/proj")).await;
    let pending = mngr
        .create_session(rooted_config("pending", "/home/dev/proj"), None)
        .await
        .unwrap();

    let listing = mngr.list_boxes(None).await.unwrap();
    let ids: Vec<_> = listing.iter().map(|entry| entry.box_id).collect();
    let mut expected = vec![stopped, exited, running, pending];
    expected.sort();
    assert_eq!(ids, expected, "every retained record, in box id order");

    let entry = |id| listing.iter().find(|entry| entry.box_id == id).unwrap();
    let root = Some(HostAbsPath::try_new("/home/dev/proj").unwrap());
    for (id, name, state) in [
        (stopped, "stopped", "stopped"),
        (exited, "exited", "exited"),
        (running, "running", "running"),
        (pending, "pending", "pending"),
    ] {
        let entry = entry(id);
        assert_eq!(entry.name.as_deref(), Some(name));
        assert_eq!(entry.state, state, "{entry:?}");
        assert_eq!(entry.box_type.as_deref(), Some(boxes::SESSION_BOX_TYPE));
        assert_eq!(entry.parent, None, "a box created outside any box");
        assert_eq!(entry.project_root, root);
    }
    assert_eq!(entry(stopped).reason.as_deref(), Some("stopped"));
    assert_eq!(entry(stopped).signal, Some(libc::SIGTERM));
    assert_eq!(entry(stopped).exit_code, None);
    assert_eq!(entry(exited).reason.as_deref(), Some("oom"));
    assert_eq!(entry(exited).exit_code, Some(137));
    assert_eq!(entry(running).reason, None);
}

/// BOX-158: a listing scoped to a project holds only the records whose
/// recorded project root is that project's, whatever their working path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_scoped_to_project_reads_project_root() {
    let (_state, _cache, mngr) = manager().await;
    let inside = mngr
        .create_session(rooted_config("inside", "/home/dev/proj"), None)
        .await
        .unwrap();
    // Built from the same working path, under another project's root.
    let _outside = mngr
        .create_session(rooted_config("outside", "/home/dev"), None)
        .await
        .unwrap();

    let root = HostAbsPath::try_new("/home/dev/proj").unwrap();
    let scoped = mngr.list_boxes(Some(&root)).await.unwrap();
    let ids: Vec<_> = scoped.iter().map(|entry| entry.box_id).collect();
    assert_eq!(ids, [inside]);

    let elsewhere = HostAbsPath::try_new("/home/dev/elsewhere").unwrap();
    assert!(mngr.list_boxes(Some(&elsewhere)).await.unwrap().is_empty());
    assert_eq!(mngr.list_boxes(None).await.unwrap().len(), 2);
}

/// BOX-159: a read returns the record with its state and ending, the
/// identity the box runs under, and its live execs. An unknown id reads
/// as none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn show_returns_record_state_identity_and_live_execs() {
    use boxes::core::record::{RecordState, StopEnding};

    let (state, cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, rooted_config("shown", "/home/dev/proj")).await;

    let running = mngr
        .show_box(id)
        .await
        .unwrap()
        .expect("the box is retained");
    assert_eq!(running.record.state, "running");
    assert_eq!(running.identity, minimald_rpc::BoxIdentity::None);
    // No exec runs in the box.
    assert!(running.live_execs.is_empty(), "{:?}", running.live_execs);

    // A detached and a tty exec run in it: each is listed with its id, argv
    // and PTY flag, in id order, and an ended one leaves the list.
    let start = |exec_id: &str, mode, argv: &[&str]| {
        let entry = std::sync::Arc::new(crate::exec::ExecEntry::new(
            minimald_rpc::exec::ExecId::parse(exec_id).unwrap(),
            id,
            mode,
            argv.iter().map(|word| (*word).to_owned()).collect(),
            camino::Utf8PathBuf::from("/nonexistent/execs").join(exec_id),
            None,
        ));
        crate::exec::register_exec(std::sync::Arc::clone(&entry));
        entry
    };
    let detached = start(
        "01928a3b-4c5d-7e6f-8a9b-0c1d2e3f4a5b",
        minimald_rpc::exec::ExecMode::Detached,
        &["sleep", "60"],
    );
    let tty = start(
        "01928a3b-4c5d-7e6f-8a9b-0c1d2e3f4a5c",
        minimald_rpc::exec::ExecMode::Tty,
        &["bash"],
    );
    let live = |rows: &[minimald_rpc::LiveExec]| -> Vec<(String, Vec<String>, minimald_rpc::exec::ExecMode)> {
        rows.iter()
            .map(|exec| (exec.id.clone(), exec.argv.clone(), exec.mode))
            .collect()
    };
    let shown = mngr.show_box(id).await.unwrap().expect("retained");
    assert_eq!(
        live(&shown.live_execs),
        vec![
            (
                "01928a3b-4c5d-7e6f-8a9b-0c1d2e3f4a5b".to_owned(),
                vec!["sleep".to_owned(), "60".to_owned()],
                minimald_rpc::exec::ExecMode::Detached
            ),
            (
                "01928a3b-4c5d-7e6f-8a9b-0c1d2e3f4a5c".to_owned(),
                vec!["bash".to_owned()],
                minimald_rpc::exec::ExecMode::Tty
            ),
        ]
    );
    detached.finish(crate::exec::ExecExit {
        code: Some(0),
        reason: crate::exec::ExecExitReason::Exited,
    });
    let shown = mngr.show_box(id).await.unwrap().expect("retained");
    assert_eq!(
        live(&shown.live_execs),
        vec![(
            "01928a3b-4c5d-7e6f-8a9b-0c1d2e3f4a5c".to_owned(),
            vec!["bash".to_owned()],
            minimald_rpc::exec::ExecMode::Tty
        )],
        "the ended exec left the list"
    );
    // A stop ends every exec in the box (BOX-013).
    tty.finish(crate::exec::ExecExit {
        code: None,
        reason: crate::exec::ExecExitReason::Exited,
    });
    drop(mngr);

    set_record_state(
        state.path(),
        id,
        RecordState::Stopped(StopEnding::ExitedFirst { exit_code: 3 }),
    )
    .await;
    let mngr = manager_over(state.path(), cache.path()).await;
    let shown = mngr
        .show_box(id)
        .await
        .unwrap()
        .expect("the box is retained");
    assert_eq!(
        shown.record,
        minimald_rpc::BoxListingEntry {
            type_root: Some(boxes::SESSION_BOX_TYPE.to_string()),
            title: None,
            last_activity: None,
            network: None,
            host_ip_enforcement: None,
            box_id: id,
            name: Some("shown".to_string()),
            box_type: Some(boxes::SESSION_BOX_TYPE.to_string()),
            parent: None,
            project_root: Some(HostAbsPath::try_new("/home/dev/proj").unwrap()),
            state: "stopped".to_string(),
            reason: Some("stopped".to_string()),
            exit_code: Some(3),
            signal: None,
            // A session filed with no spec has a terminal.
            pty_enabled: true,
            lifetime: None,
            build_boxes: Vec::new(),
            // The project name the root gives, and no entry: no spec.
            project_name: Some("proj".to_string()),
            entry: None,
            name_origin: boxes::NameOrigin::Written,
        }
    );
    assert_eq!(shown.identity, minimald_rpc::BoxIdentity::None);
    assert!(shown.live_execs.is_empty());
    assert_eq!(
        mngr.running_count().await,
        0,
        "a read starts no actor for the box"
    );

    assert_eq!(mngr.show_box(BoxId::mint()).await.unwrap(), None);
}

/// BOX-158, BOX-159: the id a listing prints reads back through show,
/// also for a record whose `box_id` differs from its `id`, as on a VM
/// guest. The record `id` still reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn show_box_finds_a_box_by_the_id_list_prints() {
    let (state, cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, rooted_config("guest", "/home/dev/proj")).await;
    drop(mngr);

    let box_id = BoxId::mint();
    assert_ne!(box_id, id);
    let store = crate::store::Store::init(daemon_abs(state.path()))
        .await
        .unwrap();
    let handle = store
        .find(RecordPredicate::Id(id))
        .await
        .unwrap()
        .expect("the record is retained");
    let mut record = handle.record().await.unwrap();
    record.box_id = Some(box_id);
    handle.write(record).await.unwrap();
    drop(store);

    let mngr = manager_over(state.path(), cache.path()).await;
    let listing = mngr.list_boxes(None).await.unwrap();
    let listed: Vec<_> = listing.iter().map(|entry| entry.box_id).collect();
    assert_eq!(listed, [box_id], "the listing prints the box_id");

    let shown = mngr
        .show_box(box_id)
        .await
        .unwrap()
        .expect("the id the listing prints finds the box");
    assert_eq!(shown.record, listing[0]);
    let by_record_id = mngr
        .show_box(id)
        .await
        .unwrap()
        .expect("the record id still finds the box");
    assert_eq!(by_record_id.record.box_id, box_id);

    // gominimal/minimal#3937: the listed id resolves to the record id that
    // the registry and the live attributes are keyed by, so `ListBoxes` and
    // `ShowBox` fill a VM guest's network fields. The record id resolves to
    // itself, and an id no record names stays as it is.
    let stranger = BoxId::mint();
    assert_eq!(
        mngr.record_ids(&[box_id, id, stranger]).await.unwrap(),
        [id, id, stranger]
    );
}

/// BCLI-068: the listing and the read carry whether the box's stored spec
/// sets `io.pty_enabled`. A spec that sets it is a terminal box, one that
/// clears it is not, and a session filed with no spec has a terminal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_listing_and_show_carry_pty_enabled() {
    let (_state, _cache, mngr) = manager().await;
    let spec = |pty: bool| serde_json_lenient::json!({"v": 1, "io": {"pty_enabled": pty}});
    let terminal = mngr
        .create_box_with_spec(
            rooted_config("terminal", "/home/dev/proj"),
            Some(spec(true)),
            None,
            None,
        )
        .await
        .unwrap();
    let headless = mngr
        .create_box_with_spec(
            rooted_config("headless", "/home/dev/proj"),
            Some(spec(false)),
            None,
            None,
        )
        .await
        .unwrap();
    let unspecced = mngr
        .create_session(rooted_config("unspecced", "/home/dev/proj"), None)
        .await
        .unwrap();
    // A session whose stored spec cannot be read: a directory stands where
    // the file goes. It lists on its Box Type, so with a terminal.
    let unreadable = mngr
        .create_session(rooted_config("unreadable", "/home/dev/proj"), None)
        .await
        .unwrap();
    let spec_path = mngr
        .box_events(unreadable)
        .await
        .unwrap()
        .object
        .spec_path();
    std::fs::create_dir(spec_path.as_utf8_path()).unwrap();

    let listing = mngr.list_boxes(None).await.unwrap();
    for (id, pty) in [
        (terminal, true),
        (headless, false),
        (unspecced, true),
        (unreadable, true),
    ] {
        let listed = listing
            .iter()
            .find(|entry| entry.box_id == id)
            .unwrap_or_else(|| panic!("the listing holds {id}"));
        assert_eq!(listed.pty_enabled, pty, "listing: {listed:?}");
        let shown = mngr
            .show_box(id)
            .await
            .unwrap()
            .expect("the box is retained");
        assert_eq!(shown.record.pty_enabled, pty, "read: {:?}", shown.record);
        assert_eq!(&shown.record, listed, "the read and the listing agree");
    }
}

/// BCLI-009: the listing and the read carry the `lifetime` the box's
/// stored spec sets, so a client can choose its hint by it. A spec that
/// sets no lifetime, and a box filed with no spec, carry none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn show_and_list_replies_carry_lifetime() {
    let (_state, _cache, mngr) = manager().await;
    let spec = |lifetime: Option<&str>| {
        let pty = lifetime == Some("until_stopped");
        match lifetime {
            Some(lifetime) => serde_json_lenient::json!({
                "v": 1,
                "io": {"pty_enabled": pty},
                "box": {"lifetime": lifetime},
            }),
            None => serde_json_lenient::json!({"v": 1, "io": {"pty_enabled": pty}}),
        }
    };
    let mut boxes = Vec::new();
    for (name, lifetime) in [
        ("agent", Some("until_stopped")),
        ("job", Some("until_exit")),
        ("plain", None),
    ] {
        let config = rooted_config(name, "/home/dev/proj");
        let id = mngr
            .create_box_with_spec(config, Some(spec(lifetime)), None, None)
            .await
            .unwrap();
        boxes.push((id, lifetime));
    }
    let unspecced = mngr
        .create_session(rooted_config("unspecced", "/home/dev/proj"), None)
        .await
        .unwrap();
    boxes.push((unspecced, None));

    let listing = mngr.list_boxes(None).await.unwrap();
    for (id, lifetime) in boxes {
        let listed = listing
            .iter()
            .find(|entry| entry.box_id == id)
            .unwrap_or_else(|| panic!("the listing holds {id}"));
        assert_eq!(listed.lifetime.as_deref(), lifetime, "listing: {listed:?}");
        let shown = mngr
            .show_box(id)
            .await
            .unwrap()
            .expect("the box is retained");
        assert_eq!(&shown.record, listed, "the read and the listing agree");
    }
}

/// Creates an `Active` box through the whole create flow a client drives,
/// with `spec` as the expanded spec the create sends (BOX-068).
#[cfg(target_os = "linux")]
async fn create_box_over_rpc(
    client: &mut crate::test_harness::TestClient,
    name: &str,
    spec: Option<serde_json_lenient::Value>,
) -> BoxId {
    use crate::test_harness::{create_session_req, unwrap_ready};
    use minimald_rpc::{
        ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, Errorable, FinalizeSession,
        FinalizeSessionRequest,
    };

    let mut req = create_session_req(name, "/uwu");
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

/// Attaches to `id`, sends a line and waits for the shell to echo it.
/// Panics with what the channel carried when it closes first.
#[cfg(target_os = "linux")]
async fn attach_until_echo(client: &mut crate::test_harness::TestClient, id: BoxId) {
    use russh::ChannelMsg;

    let mut channel = client.open_shell(id).await;
    let _ = channel.data_bytes(b"hello\n".to_vec()).await;
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(30), channel.wait()).await {
            Ok(Some(ChannelMsg::Data { data })) => {
                out.extend_from_slice(&data);
                if String::from_utf8_lossy(&out).contains("got:hello") {
                    return;
                }
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => panic!(
                "the attach to {id} closed before its shell answered: {:?}",
                String::from_utf8_lossy(&out)
            ),
        }
    }
}

/// The listing entry for `id` in a `ListBoxes` reply over the socket.
#[cfg(target_os = "linux")]
async fn listed(
    client: &mut crate::test_harness::TestClient,
    id: BoxId,
) -> minimald_rpc::BoxListingEntry {
    use minimald_rpc::{Errorable, ListBoxes, ListBoxesRequest};

    match client.call::<ListBoxes>(&ListBoxesRequest::default()).await {
        Errorable::Ok(listing) => listing
            .boxes
            .into_iter()
            .find(|entry| entry.box_id == id)
            .unwrap_or_else(|| panic!("the listing holds {id}")),
        Errorable::Err { error } => panic!("ListBoxes failed: {error}"),
    }
}

/// The first slice, end to end over the daemon socket (BOX-001, BOX-003,
/// BOX-011, BOX-013, BOX-154, BOX-158, BOX-159, BOX-068, BOX-025). A
/// session box is stopped and retained, and a box created with no spec is
/// left running.
/// After a daemon restart, the listing holds both, with their types, no
/// parent, and the `stopped` state. The daemon log
/// names the record the restart set stopped. A read returns the stopped
/// box's ending. An attach resumes it from its stored spec under the same
/// id, and the listing then reads it `running`.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retained_box_survives_restart_then_lists_reads_and_resumes() {
    use crate::test_harness::TestServer;
    use minimald_rpc::{Errorable, ShowBox, ShowBoxRequest, StopBox, StopBoxRequest};

    let log = crate::test_harness::captured_log();
    let server = TestServer::new().await;
    let mut client = server.connect().await;

    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.pty_enabled = true;
    let spec = serde_json_lenient::to_value(&spec).expect("a spec serializes");
    let kept = create_box_over_rpc(&mut client, "kept-session", Some(spec.clone())).await;
    let left = create_box_over_rpc(&mut client, "left-box", None).await;

    // Before the restart, both boxes run under ids the daemon minted.
    assert_ne!(kept, left);
    assert_eq!(listed(&mut client, kept).await.state, "running");
    assert_eq!(listed(&mut client, left).await.state, "running");

    // The session box runs a shell, then a stop ends it and keeps its
    // record (BOX-013, BOX-018).
    attach_until_echo(&mut client, kept).await;
    match client
        .call::<StopBox>(&StopBoxRequest {
            id: kept,
            force: true,
        })
        .await
    {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("StopBox failed: {error}"),
    }
    let stopped = listed(&mut client, kept).await;
    assert_eq!(stopped.state, "stopped", "{stopped:?}");
    assert_eq!(stopped.reason.as_deref(), Some("stopped"));

    // The restart: every process of the first daemon's boxes is gone.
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

    // The listing holds both records, with the spec's type, or `session`
    // for the box created with no spec, no parent and the `stopped` state
    // (BOX-158, BOX-001, BOX-011).
    let kept_entry = listed(&mut client, kept).await;
    assert_eq!(kept_entry.name.as_deref(), Some("kept-session"));
    assert_eq!(
        kept_entry.box_type.as_deref(),
        Some(boxes::SESSION_BOX_TYPE)
    );
    assert_eq!(kept_entry.parent, None, "a box created outside any box");
    assert_eq!(kept_entry.state, "stopped", "{kept_entry:?}");
    assert_eq!(kept_entry.reason.as_deref(), Some("stopped"));

    let left_entry = listed(&mut client, left).await;
    assert_eq!(left_entry.name.as_deref(), Some("left-box"));
    assert_eq!(
        left_entry.box_type.as_deref(),
        Some(boxes::SESSION_BOX_TYPE)
    );
    assert_eq!(left_entry.parent, None);
    // BOX-154: the restart set the running box stopped, with no signal.
    assert_eq!(left_entry.state, "stopped", "{left_entry:?}");
    assert_eq!(left_entry.reason.as_deref(), Some("stopped"));
    assert_eq!((left_entry.exit_code, left_entry.signal), (None, None));
    let logged = log.contents();
    assert!(
        logged.lines().any(|line| line.contains(&left.to_string())
            && line.contains("restart: set a running record with no process left to stopped")),
        "the daemon log names the record the restart set stopped:\n{logged}"
    );

    // A read returns the same record, its identity and its live execs
    // (BOX-159).
    let shown = match client.call::<ShowBox>(&ShowBoxRequest { id: kept }).await {
        Errorable::Ok(shown) => shown,
        Errorable::Err { error } => panic!("ShowBox failed: {error}"),
    };
    assert_eq!(shown.record, kept_entry);
    assert_eq!(shown.identity, minimald_rpc::BoxIdentity::None);
    assert!(shown.live_execs.is_empty(), "{:?}", shown.live_execs);

    // The record kept the spec its create sent (BOX-068).
    let reader = server
        .state
        .box_manager()
        .await
        .box_events(kept)
        .await
        .unwrap();
    let stored: serde_json_lenient::Value =
        serde_json_lenient::from_slice(&reader.object.load_spec().unwrap().expect("a stored spec"))
            .unwrap();
    assert_eq!(stored, spec);

    // An attach resumes the stopped box from that spec, under the same id
    // (BOX-025). The other box stays stopped.
    attach_until_echo(&mut client, kept).await;
    let resumed = listed(&mut client, kept).await;
    assert_eq!(resumed.state, "running", "{resumed:?}");
    assert_eq!(resumed.name.as_deref(), Some("kept-session"));
    assert_eq!(listed(&mut client, left).await.state, "stopped");
}

/// A create request with no name of its own, as a client that names its
/// box through the spec sends it.
fn unnamed_config() -> minimald_rpc::BoxConfig {
    let mut config = sample_config();
    config.name = None;
    config
}

/// A create request that asks for `name` (BOX-211).
fn named_config(name: &str) -> minimald_rpc::BoxConfig {
    let mut config = unnamed_config();
    config.name = Some(name.to_string());
    config
}

/// The JSON spec of a `[tasks.<entry>]` box, with `name` as its
/// `[box] name` when set.
fn task_spec(entry: &str, name: Option<&str>) -> serde_json_lenient::Value {
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.box_type = boxes::TASK_BOX_TYPE.to_string();
    spec.pty_enabled = false;
    spec.entrypoint = mfile::spec::Entrypoint::Exec(vec![
        "min".to_string(),
        "task".to_string(),
        "run".to_string(),
        entry.to_string(),
    ]);
    spec.entry = entry.to_string();
    spec.name = name.map(str::to_string);
    serde_json_lenient::to_value(&spec).expect("a spec serializes")
}

/// BOX-076: a spec with sections the daemon does not enforce is stored
/// whole, the box is created, and the daemon log warns once for each such
/// section, naming it. A spec with none of them warns nothing.
/// `[[file_exports]]` is stored and warns nothing, since the client
/// copies it (BOX-185).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unenforced_sections_warn_once_each_naming_section() {
    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;

    let mut spec = task_spec("lint", None);
    let object = spec.as_object_mut().expect("a spec is an object");
    for key in ["file_imports", "file_exports", "github_imports"] {
        object.insert(
            key.to_string(),
            serde_json_lenient::json!([{ "src": "a", "dst": "/a" }]),
        );
    }
    object.insert(
        "otel".to_string(),
        serde_json_lenient::json!({ "endpoint": "http://localhost:4317" }),
    );
    object["network"]
        .as_object_mut()
        .expect("a spec has a network table")
        .insert(
            "vpn_network_names".to_string(),
            serde_json_lenient::json!(["corp"]),
        );
    let id = mngr
        .create_box_with_spec(unnamed_config(), Some(spec.clone()), None, None)
        .await
        .expect("a spec with unenforced sections creates its box");

    let spec_path = mngr.box_events(id).await.unwrap().object.spec_path();
    let bytes = std::fs::read(spec_path.as_utf8_path()).expect("the spec is stored");
    let stored: serde_json_lenient::Value =
        serde_json_lenient::from_slice(&bytes).expect("the stored spec is JSON");
    assert_eq!(stored, spec, "the stored spec carries every section");

    let plain = mngr
        .create_box_with_spec(unnamed_config(), Some(task_spec("fmt", None)), None, None)
        .await
        .expect("a plain spec creates its box");

    let logged = log.contents();
    let warnings = |id: BoxId| -> Vec<String> {
        logged
            .lines()
            .filter(|line| {
                line.contains("WARN")
                    && line.contains("a section this daemon does not enforce")
                    && line.contains(&id.to_string())
            })
            .map(str::to_string)
            .collect()
    };
    let warned = warnings(id);
    for section in [
        "[[file_imports]]",
        "[[github_imports]]",
        "[otel]",
        "[network] vpn_network_names",
    ] {
        let naming = warned
            .iter()
            .filter(|line| line.contains(&format!("section=\"{section}\"")))
            .count();
        assert_eq!(naming, 1, "one warning names {section}:\n{logged}");
    }
    assert!(
        !warned.iter().any(|line| line.contains("[[file_exports]]")),
        "the client copies [[file_exports]], so no warning names it:\n{logged}"
    );
    assert_eq!(warned.len(), 4, "one warning per section:\n{logged}");
    assert!(
        warnings(plain).is_empty(),
        "a spec with no unenforced section warns nothing:\n{logged}"
    );
}

/// The name the record of box `id` carries.
async fn record_name(mngr: &BoxManagerHandle, id: BoxId) -> Option<String> {
    mngr.get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the created record is filed")
        .name
}

/// BOX-211: a box takes the request's name exactly as written, else the
/// name derived from its project and entry, for a spec with or without
/// `[box] name`. The spec's `[box] name` never names the box. A spec that
/// does not parse as a v0 spec, or no spec, still gives the derived name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_names_box_written_exactly_else_derived() {
    let (_state, _cache, mngr) = manager().await;

    let with_box_name = mngr
        .create_box_with_spec(
            unnamed_config(),
            Some(task_spec("lint", Some("dev"))),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        record_name(&mngr, with_box_name).await.as_deref(),
        Some("proj-lint"),
        "a `[box] name` in the spec does not name the box"
    );

    let without_box_name = mngr
        .create_box_with_spec(unnamed_config(), Some(task_spec("check", None)), None, None)
        .await
        .unwrap();
    assert_eq!(
        record_name(&mngr, without_box_name).await.as_deref(),
        Some("proj-check")
    );

    // The request's name comes first, as written.
    let mut config = unnamed_config();
    config.name = Some("given".to_string());
    let over = mngr
        .create_box_with_spec(config, Some(task_spec("other", Some("web"))), None, None)
        .await
        .unwrap();
    assert_eq!(record_name(&mngr, over).await.as_deref(), Some("given"));

    let mut config = unnamed_config();
    config.name = Some("legacy".to_string());
    let legacy = mngr
        .create_box_with_spec(config, None, None, None)
        .await
        .unwrap();
    assert_eq!(record_name(&mngr, legacy).await.as_deref(), Some("legacy"));

    // No spec and no name: the default entry's derived name.
    let bare = mngr
        .create_box_with_spec(unnamed_config(), None, None, None)
        .await
        .unwrap();
    assert_eq!(record_name(&mngr, bare).await.as_deref(), Some("proj"));
}

/// BOX-211, BOX-213: the derived name is the project name for the default
/// entry, else `<project>-<entry>`, from the project root when the request
/// carries one. A spec that is not a v0 spec gives its `entry`.
#[test]
fn derived_name_is_project_for_default_else_project_dash_entry() {
    let spec = |entry: &str| serde_json_lenient::json!({ "entry": entry });
    assert_eq!(
        boxes::box_name::DEFAULT_ENTRY,
        mfile::spec::DEFAULT_SESSION_ENTRY,
        "the shared derivation knows the spec's default entry"
    );
    let config = unnamed_config();
    assert_eq!(
        creation_name(&config, Some(&spec(mfile::spec::DEFAULT_SESSION_ENTRY))),
        ("proj".to_string(), NameSource::Derived)
    );
    assert_eq!(
        creation_name(&config, Some(&spec("Build_All"))),
        ("proj-build-all".to_string(), NameSource::Derived)
    );
    assert_eq!(
        creation_name(&config, Some(&serde_json_lenient::json!({ "v": "bad" }))),
        ("proj".to_string(), NameSource::Derived),
        "a spec with no readable entry takes the default entry"
    );

    let mut rooted = unnamed_config();
    rooted.project_path = HostAbsPath::try_new("/home/me/Web.App/sub").unwrap();
    rooted.project_root = Some(HostAbsPath::try_new("/home/me/Web.App").unwrap());
    assert_eq!(
        creation_name(&rooted, Some(&spec("lint"))).0,
        "web-app-lint",
        "the project root names the project, not the subdirectory"
    );

    let mut named = unnamed_config();
    named.name = Some("Exact".to_string());
    assert_eq!(
        creation_name(&named, Some(&spec("lint"))),
        ("Exact".to_string(), NameSource::Request)
    );
}

/// BOX-214, BOX-211: a sent project name names the project, whatever the
/// root or the path. A request with none takes the root directory's name.
#[test]
fn derived_name_takes_sent_project_name_over_root() {
    let spec = serde_json_lenient::json!({ "entry": "lint", "box": { "name": "api" } });
    let mut config = unnamed_config();
    config.project_root = Some(HostAbsPath::try_new("/home/me/checkout").unwrap());
    config.project_name = Some("web".to_string());
    assert_eq!(
        creation_name(&config, Some(&spec)),
        ("web-lint".to_string(), NameSource::Derived)
    );
    config.project_name = None;
    assert_eq!(creation_name(&config, Some(&spec)).0, "checkout-lint");
}

/// BOX-216: a create whose project name is not a DNS label is refused with
/// exit 3 before any name is derived. The message names `[project] name`
/// and quotes the value, the name is never converted, and nothing is filed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_refuses_project_name_not_dns_label_exit3() {
    let (_state, _cache, mngr) = manager().await;
    for bad in ["my_app", "-web", "", "caf\u{e9}"] {
        let mut config = unnamed_config();
        config.project_name = Some(bad.to_string());
        let error = mngr
            .create_box_with_spec(config, Some(task_spec("lint", None)), None, None)
            .await
            .expect_err("a project name that is not a DNS label is refused");
        assert_eq!(
            crate::box_manager::admission_refusal(&error),
            Some(3),
            "{error}"
        );
        let message = error.to_string();
        assert!(message.contains("[project] name"), "{message}");
        assert!(message.contains(&format!("{bad:?}")), "{message}");
        assert!(
            message.contains("1 to 63 ASCII letters, digits and `-`, with no `-` at either end"),
            "{message}"
        );
    }
    assert!(
        mngr.list_boxes(None).await.unwrap().is_empty(),
        "a refused create files no record"
    );

    // A requested name does not lift the check.
    let mut config = named_config("given");
    config.project_name = Some("my_app".to_string());
    assert!(
        mngr.create_box_with_spec(config, None, None, None)
            .await
            .is_err()
    );

    let mut config = unnamed_config();
    config.project_name = Some("web".to_string());
    let id = mngr
        .create_box_with_spec(config, Some(task_spec("lint", None)), None, None)
        .await
        .unwrap();
    assert_eq!(record_name(&mngr, id).await.as_deref(), Some("web-lint"));
}

/// BOX-211: the box name is the record's alone. A spec's `[box] name` is
/// never read to name the box, and a rename changes the record and leaves
/// the stored spec as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_name_never_read_from_stored_spec_rename_changes_record_only() {
    let (_state, _cache, mngr) = manager().await;
    let spec = task_spec("lint", Some("api"));
    let mut config = unnamed_config();
    config.project_name = Some("web".to_string());
    let id = mngr
        .create_box_with_spec(config, Some(spec.clone()), None, None)
        .await
        .unwrap();
    assert_eq!(
        record_name(&mngr, id).await.as_deref(),
        Some("web-lint"),
        "a `[box] name` in the stored spec does not name the box"
    );

    let stored = |bytes: Vec<u8>| -> serde_json_lenient::Value {
        serde_json_lenient::from_slice(&bytes).expect("the stored spec is JSON")
    };
    let spec_path = mngr.box_events(id).await.unwrap().object.spec_path();
    let before = std::fs::read(spec_path.as_utf8_path()).expect("the spec is stored");
    assert_eq!(stored(before.clone()), spec);

    rename_box(&mngr, id, "renamed").await;
    assert_eq!(record_name(&mngr, id).await.as_deref(), Some("renamed"));
    let after = std::fs::read(spec_path.as_utf8_path()).expect("the spec is still stored");
    assert_eq!(after, before, "a rename leaves the stored spec as it was");
    assert_eq!(
        boxes::box_name::spec_box_name(Some(&stored(after))),
        Some("api"),
        "the stored spec keeps what it was sent"
    );
}

/// BOX-007, BOX-163: a create that asks for no fresh instance, under a
/// name another box has, is refused with exit 2, naming the holder, and
/// files nothing. A stopped holder keeps its name, so it refuses the
/// create too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_with_name_held_by_running_box_refused_exit2_names_holder() {
    let log = crate::test_harness::captured_log();
    let (state, _cache, mngr) = manager().await;
    let holder = mngr
        .create_box_with_spec(
            named_config("dev"),
            Some(task_spec("dev", None)),
            None,
            None,
        )
        .await
        .unwrap();

    for asked in ["dev", "DEV"] {
        let err = mngr
            .create_box_with_spec(
                named_config(asked),
                Some(task_spec("lint", None)),
                None,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");
        let refusal = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<HeldNameRefusal>())
            .unwrap_or_else(|| panic!("the refusal names the holder: {err}"));
        assert_eq!(
            refusal,
            &HeldNameRefusal {
                name: asked.to_string(),
                holder,
                holder_name: "dev".to_string(),
                state: refusal.state,
                creator: crate::box_manager::HolderCreator::NoCreator,
            }
        );
        assert!(
            boxes::box_name::holds_name(
                mngr.get_record(BoxKeyPredicate::Id(holder))
                    .await
                    .unwrap()
                    .expect("the holder is retained")
                    .status
            ),
            "the holder is starting or running"
        );
        assert!(["pending", "materializing", "running"].contains(&refusal.state));
        assert_eq!(refusal.exit_code(), 2);
        let text = err.to_string();
        assert!(text.contains(&holder.to_string()), "{text}");
        assert!(text.contains("`dev`"), "{text}");
        assert!(
            text.contains(&format!("min box rename {holder} <new-name>")),
            "the refusal names the next step: {text}"
        );
    }
    let listed = mngr.list_boxes(None).await.unwrap();
    assert_eq!(
        listed.len(),
        1,
        "a refused create files nothing: {listed:?}"
    );
    let logged = log.contents();
    assert!(
        logged.lines().any(
            |line| line.contains("refused a create: another box has its name")
                && line.contains(&holder.to_string())
                && line.contains("exit_code=2")
        ),
        "the daemon log names the holder and the exit code:\n{logged}"
    );

    // A stopped box keeps its name, so the create is still refused.
    set_record_state(
        state.path(),
        holder,
        boxes::core::record::RecordState::Stopped(boxes::core::record::StopEnding::AtDaemonStart),
    )
    .await;
    let err = mngr
        .create_box_with_spec(
            named_config("dev"),
            Some(task_spec("dev", None)),
            None,
            None,
        )
        .await
        .expect_err("a stopped holder keeps its name");
    let refusal = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<HeldNameRefusal>())
        .unwrap_or_else(|| panic!("the refusal names the holder: {err}"));
    assert_eq!(refusal.holder, holder);
    assert_eq!(refusal.state, "stopped");
    assert_eq!(refusal.exit_code(), 2);
    assert_eq!(mngr.list_boxes(None).await.unwrap().len(), 1);
}

/// BOX-007: a requested name that is not one DNS label, is reserved, or
/// has the form of a box id refuses the create with exit 2, before any
/// name is assigned, and files nothing. A fresh instance of a name that
/// is not one DNS label is refused the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_refuses_a_bad_requested_name_with_exit_3() {
    let (_state, _cache, mngr) = manager().await;
    for bad in [
        "self",
        "SELF",
        "localhost",
        "a b",
        "-dev",
        "0192f3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b",
    ] {
        let not_dns_label = !boxes::box_name::is_dns_label(bad);
        for fresh in [false, true]
            .into_iter()
            .filter(|fresh| !fresh || not_dns_label)
        {
            let created = if fresh {
                mngr.create_fresh_box_with_spec(
                    named_config(bad),
                    Some(task_spec("lint", None)),
                    None,
                    None,
                )
                .await
            } else {
                mngr.create_box_with_spec(
                    named_config(bad),
                    Some(task_spec("lint", None)),
                    None,
                    None,
                )
                .await
            };
            let err = created.expect_err(bad);
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{bad}: {err}");
            assert!(
                err.get_ref()
                    .and_then(|e| e.downcast_ref::<boxes::box_name::NameRuleRefusal>())
                    .is_some(),
                "{bad}: {err}"
            );
            assert_eq!(
                crate::box_manager::admission_refusal(&err),
                Some(2),
                "{bad}: the reply carries exit 2"
            );
        }
    }
    assert!(
        mngr.list_boxes(None).await.unwrap().is_empty(),
        "a refused name files nothing"
    );
}

/// BOX-007, BOX-163: a fresh instance's name is `<base>-<n>`, which
/// nobody wrote, so a reserved or box-id-form base takes a number, as
/// `min task run` of an interactive task named `local` needs. A base that
/// is not one DNS label is still refused with exit 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_instance_numbers_a_reserved_base_and_refuses_a_bad_label() {
    let (_state, _cache, mngr) = manager().await;
    for (base, numbered) in [
        ("local", "local-1"),
        ("SELF", "SELF-1"),
        (
            "0192f3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b",
            "0192f3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b-1",
        ),
    ] {
        let id = mngr
            .create_fresh_box_with_spec(
                named_config(base),
                Some(task_spec("lint", None)),
                None,
                None,
            )
            .await
            .unwrap_or_else(|err| panic!("{base}: {err}"));
        assert_eq!(record_name(&mngr, id).await.unwrap(), numbered);
    }

    let err = mngr
        .create_fresh_box_with_spec(
            named_config("a b"),
            Some(task_spec("lint", None)),
            None,
            None,
        )
        .await
        .expect_err("a fresh instance of a name that is not one DNS label");
    assert!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<boxes::box_name::NameRuleRefusal>())
            .is_some_and(|refusal| refusal.rule == boxes::box_name::NameRule::NotDnsLabel),
        "{err}"
    );
    assert_eq!(crate::box_manager::admission_refusal(&err), Some(2));
    assert_eq!(mngr.list_boxes(None).await.unwrap().len(), 3);
}

/// BOX-007, BOX-163: a create refusal names the box that has the name,
/// with its state, only to a caller who may read that box: the caller
/// created it. Any other caller reads only that the name is taken, and
/// every caller exits 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_refusal_names_the_holder_only_to_its_reader() {
    let (state, _cache, mngr) = manager().await;
    let holder = mngr
        .create_box_with_spec(
            named_config("dev"),
            Some(task_spec("dev", None)),
            Some("ann".to_string()),
            None,
        )
        .await
        .unwrap();
    set_record_state(
        state.path(),
        holder,
        boxes::core::record::RecordState::Stopped(boxes::core::record::StopEnding::AtDaemonStart),
    )
    .await;
    let err = mngr
        .create_box_with_spec(
            named_config("Dev"),
            Some(task_spec("lint", None)),
            Some("bob".to_string()),
            None,
        )
        .await
        .expect_err("a stopped box of another user keeps its name");
    assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");

    let shown = crate::rpc::held_name_refusal(&err, Some("ann")).expect("a held-name refusal");
    assert_eq!(
        shown,
        minimald_rpc::HeldNameRefusal {
            name: "Dev".to_string(),
            holder: Some(holder),
            holder_name: Some("dev".to_string()),
            state: Some("stopped".to_string()),
        }
    );
    let text = shown.to_string();
    assert!(text.contains(&holder.to_string()), "{text}");
    assert!(text.contains("stopped"), "{text}");
    assert_eq!(
        minimald_rpc::HeldNameRefusal::from_error(&text),
        Some(shown)
    );

    for caller in [Some("bob"), None] {
        let hidden = crate::rpc::held_name_refusal(&err, caller).expect("a held-name refusal");
        assert_eq!(
            hidden,
            minimald_rpc::HeldNameRefusal {
                name: "Dev".to_string(),
                holder: None,
                holder_name: None,
                state: None,
            }
        );
        let text = hidden.to_string();
        assert_eq!(
            text,
            "Cannot create a session named `Dev`: the name is taken. Choose another name."
        );
        assert!(!text.contains(&holder.to_string()), "{text}");
        assert!(!text.contains("stopped"), "{text}");
        assert_eq!(
            minimald_rpc::HeldNameRefusal::from_error(&text),
            Some(hidden)
        );
    }
    assert_eq!(minimald_rpc::HeldNameRefusal::EXIT_CODE, 2);
    assert_eq!(mngr.list_boxes(None).await.unwrap().len(), 1);
}

/// BOX-007, BOX-010: a rename to the name of a stopped box of another
/// user is refused with exit 2, and the reply says only that the name is
/// taken. The creator of that box reads the holder and its state. A
/// rename to a name that breaks a naming rule is refused with exit 2
/// before any other box is read. The renamed box keeps its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rename_to_a_name_a_stopped_box_has_is_refused() {
    let (state, _cache, mngr) = manager().await;
    let kept = mngr
        .create_box_with_spec(
            named_config("api"),
            Some(task_spec("api", None)),
            Some("ann".to_string()),
            None,
        )
        .await
        .unwrap();
    set_record_state(
        state.path(),
        kept,
        boxes::core::record::RecordState::Stopped(boxes::core::record::StopEnding::AtDaemonStart),
    )
    .await;
    let renamed = mngr
        .create_box_with_spec(
            named_config("web"),
            Some(task_spec("web", None)),
            Some("bob".to_string()),
            None,
        )
        .await
        .unwrap();

    let err = box_handle(&mngr, renamed)
        .await
        .rename("API".to_string())
        .await
        .expect_err("a stopped box keeps its name");
    assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");
    let refusal = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<boxes::box_name::RenameRefusal>())
        .unwrap_or_else(|| panic!("the refusal is typed: {err}"));
    assert_eq!(
        refusal,
        &boxes::box_name::RenameRefusal::Held {
            name: "API".to_string(),
            holder: kept,
            holder_name: "api".to_string(),
            state: "stopped",
        }
    );

    let hidden = crate::rpc::rename_error_text(&mngr, &err, Some("bob")).await;
    assert_eq!(hidden, "The name `API` is taken. Choose another name.");
    assert_eq!(minimald_rpc::rename_refusal_exit_code(&hidden), Some(2));
    let shown = crate::rpc::rename_error_text(&mngr, &err, Some("ann")).await;
    assert!(shown.contains(&kept.to_string()), "{shown}");
    assert!(shown.contains("stopped"), "{shown}");
    assert_eq!(minimald_rpc::rename_refusal_exit_code(&shown), Some(2));

    for bad in ["self", "a b", "0192f3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b"] {
        let err = box_handle(&mngr, renamed)
            .await
            .rename(bad.to_string())
            .await
            .expect_err(bad);
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{bad}: {err}");
        let text = crate::rpc::rename_error_text(&mngr, &err, Some("bob")).await;
        assert_eq!(
            minimald_rpc::rename_refusal_exit_code(&text),
            Some(2),
            "{bad}: {text}"
        );
    }
    assert_eq!(record_name(&mngr, renamed).await.as_deref(), Some("web"));
    assert_eq!(record_name(&mngr, kept).await.as_deref(), Some("api"));
}

/// BOX-211: only the derived name is cleaned into a label. A requested
/// name is taken unchanged, so an invalid one is refused, not rewritten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_name_is_refused_unchanged_and_entry_is_cleaned() {
    let (_state, _cache, mngr) = manager().await;
    let refused = mngr
        .create_box_with_spec(
            named_config("My_Box"),
            Some(task_spec("lint", None)),
            None,
            None,
        )
        .await
        .expect_err("an invalid requested name is refused");
    let text = format!("{refused:#}");
    assert!(
        text.starts_with("Cannot name a box `My_Box`") && text.contains("ASCII letters"),
        "the refusal says the name is invalid: {text}"
    );
    assert!(
        mngr.list_boxes(None).await.unwrap().is_empty(),
        "a refused name files nothing, and no `my-box` exists"
    );

    let id = mngr
        .create_box_with_spec(
            unnamed_config(),
            Some(task_spec("build_all", None)),
            None,
            None,
        )
        .await
        .expect("an entry name is cleaned into a label");
    assert_eq!(
        record_name(&mngr, id).await.as_deref(),
        Some("proj-build-all")
    );
}

/// BOX-163, BOX-211: a fresh instance takes the derived name and `-<n>`,
/// with the smallest `n` no retained record on the host uses, whether or
/// not a running box holds the derived name. A stopped record keeps its suffix used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_instance_creation_named_smallest_unused_suffix() {
    let log = crate::test_harness::captured_log();
    let (state, _cache, mngr) = manager().await;
    let fresh = |entry: &'static str| {
        let mngr = mngr.clone();
        async move {
            let id = mngr
                .create_fresh_box_with_spec(
                    unnamed_config(),
                    Some(task_spec(entry, None)),
                    None,
                    None,
                )
                .await
                .unwrap();
            record_name(&mngr, id).await.unwrap()
        }
    };

    // A running `proj-dev` holds the name: a fresh run is not refused.
    let dev = mngr
        .create_box_with_spec(unnamed_config(), Some(task_spec("dev", None)), None, None)
        .await
        .unwrap();
    assert_eq!(fresh("dev").await, "proj-dev-1");
    assert_eq!(fresh("dev").await, "proj-dev-2");

    // A gap is filled first, and a stopped record still uses its suffix.
    let three = mngr
        .create_box_with_spec(
            named_config("Proj-Dev-4"),
            Some(task_spec("lint", None)),
            None,
            None,
        )
        .await
        .unwrap();
    set_record_state(
        state.path(),
        three,
        boxes::core::record::RecordState::Stopped(boxes::core::record::StopEnding::AtDaemonStart),
    )
    .await;
    assert_eq!(fresh("dev").await, "proj-dev-3");
    assert_eq!(
        fresh("dev").await,
        "proj-dev-5",
        "a stopped `Proj-Dev-4` keeps 4 used"
    );

    // With no box of the name at all, a fresh run still takes a suffix.
    assert_eq!(fresh("web").await, "proj-web-1");
    assert_eq!(record_name(&mngr, dev).await.as_deref(), Some("proj-dev"));

    let logged = log.contents();
    assert!(
        logged.lines().any(|line| line.contains("named a fresh box")
            && line.contains("proj-dev-5")
            && line.contains("suffix=5")),
        "the daemon log names the suffix:\n{logged}"
    );
}

/// The id of the record that answers to `name`, if any (BOX-005).
async fn answers_to(mngr: &BoxManagerHandle, name: &str) -> Option<BoxId> {
    mngr.get_record(BoxKeyPredicate::Name(name.to_string()))
        .await
        .unwrap()
        .map(|record| record.id)
}

/// The state of the retained record of box `id`.
async fn state_of(mngr: &BoxManagerHandle, id: BoxId) -> boxes::core::record::RecordState {
    mngr.get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the record is retained")
        .state()
        .expect("the record's state is readable")
}

/// Renames box `id` the way the rename RPC does: through its actor.
async fn rename_box(mngr: &BoxManagerHandle, id: BoxId, new_name: &str) {
    box_handle(mngr, id)
        .await
        .rename(new_name.to_string())
        .await
        .unwrap_or_else(|e| panic!("rename of {id} to `{new_name}`: {e}"));
}

/// BOX-004, BOX-005, BOX-007, BOX-010: a stopped `dev` keeps its name and
/// id, so a new `dev` is refused. Once the stopped one is renamed, a new
/// `dev` starts with an id of its own, and a rename of either moves only
/// that box's name. Through each step the name resolves to the
/// running box, and the daemon log names the id of each box it renames.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopped_dev_and_new_dev_keep_ids_through_rename() {
    use boxes::core::record::{RecordState, StopEnding};

    let log = crate::test_harness::captured_log();
    let (state, _cache, mngr) = manager().await;

    // Stop a box named `dev`.
    let old = mngr
        .create_box_with_spec(
            named_config("dev"),
            Some(task_spec("dev", None)),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(answers_to(&mngr, "dev").await, Some(old));
    let stopped = RecordState::Stopped(StopEnding::AtDaemonStart);
    set_record_state(state.path(), old, stopped).await;
    assert_eq!(
        answers_to(&mngr, "dev").await,
        Some(old),
        "a stopped `dev` still answers while no other `dev` exists"
    );

    // A new `dev` is refused: the stopped one keeps the name (BOX-007).
    let err = mngr
        .create_box_with_spec(
            named_config("dev"),
            Some(task_spec("dev", None)),
            None,
            None,
        )
        .await
        .expect_err("a stopped `dev` keeps the name");
    assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");

    // Rename the stopped one: it keeps its id and its state, and the name
    // `dev` is free.
    rename_box(&mngr, old, "old").await;
    assert_eq!(record_name(&mngr, old).await.as_deref(), Some("old"));
    assert_eq!(
        state_of(&mngr, old).await,
        stopped,
        "a rename starts nothing"
    );
    assert_eq!(answers_to(&mngr, "old").await, Some(old));
    assert_eq!(answers_to(&mngr, "dev").await, None);

    // Start a new `dev`.
    let new = mngr
        .create_box_with_spec(
            named_config("dev"),
            Some(task_spec("dev", None)),
            None,
            None,
        )
        .await
        .expect("a renamed box leaves the name free");
    assert_ne!(new, old, "the new `dev` has an id of its own");
    assert_eq!(record_name(&mngr, new).await.as_deref(), Some("dev"));
    assert_eq!(answers_to(&mngr, "dev").await, Some(new));

    // Rename the running one: it keeps its id, and its name moves with it.
    rename_box(&mngr, new, "web").await;
    assert_eq!(record_name(&mngr, new).await.as_deref(), Some("web"));
    assert_eq!(answers_to(&mngr, "web").await, Some(new));
    assert_eq!(answers_to(&mngr, "old").await, Some(old));
    assert_eq!(
        answers_to(&mngr, "dev").await,
        None,
        "no box answers to `dev` once both are renamed"
    );

    // The listing holds the same two ids, each under its new name.
    let mut listed: Vec<(BoxId, Option<String>)> = mngr
        .list_boxes(None)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| (entry.box_id, entry.name))
        .collect();
    listed.sort();
    let mut expected = vec![
        (old, Some("old".to_string())),
        (new, Some("web".to_string())),
    ];
    expected.sort();
    assert_eq!(listed, expected);

    let logged = log.contents();
    for (id, name) in [(old, "old"), (new, "web")] {
        // Match the `new_name` field itself: a bare `old` also matches the
        // `old_name` key on every rename line.
        let new_name_field = format!("new_name={name:?}");
        assert!(
            logged.lines().any(|line| line.contains("renamed a box")
                && line.contains(&id.to_string())
                && line.contains(&new_name_field)),
            "the daemon log names box {id} and its new name `{name}`:\n{logged}"
        );
    }
}

/// The suffix rule alone (BOX-163): ASCII case is folded, and only the
/// plain spelling of `n` uses it.
#[test]
fn fresh_instance_name_skips_used_suffixes() {
    assert_eq!(fresh_instance_name("dev", []), ("dev-1".to_string(), 1));
    assert_eq!(
        fresh_instance_name(
            "dev",
            ["dev", "DEV-1", "dev-2", "dev-04", "dev-x", "devs-3"]
        ),
        ("dev-3".to_string(), 3)
    );
}

/// A stand-in for the VM host daemon's report door at `door`: it answers
/// each mint ask with the next reply in `replies` and hands the ask it read
/// to the returned receiver.
fn mint_door(
    door: &std::path::Path,
    replies: Vec<minimald_rpc::BoxControlReply>,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>,
) {
    mint_door_dropping(door, replies.into_iter().map(Some).collect())
}

/// The mint ask `ask` carries: a create's token is fresh each time, so a
/// test reads the ask's fields, never the whole ask.
fn mint_ask(ask: minimald_rpc::BoxControlRequest) -> minimald_rpc::MintBoxIdRequest {
    match ask {
        minimald_rpc::BoxControlRequest::MintBoxId(request) => {
            assert!(request.create_token.is_some(), "every create sends a token");
            request
        }
        other => panic!("expected a mint ask, got {other:?}"),
    }
}

/// [`mint_door`], where a `None` reply reads the ask and closes the
/// connection without an answer: a reply lost on its way to the guest.
fn mint_door_dropping(
    door: &std::path::Path,
    replies: Vec<Option<minimald_rpc::BoxControlReply>>,
) -> (
    tokio::task::JoinHandle<()>,
    tokio::sync::mpsc::UnboundedReceiver<minimald_rpc::BoxControlRequest>,
) {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::UnixListener::bind(door).expect("bind the report door stand-in");
    let (asks_tx, asks) = tokio::sync::mpsc::unbounded_channel();
    let task = crate::traced::spawn(async move {
        for reply in replies {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (read, mut write) = stream.into_split();
            let mut line = String::new();
            tokio::io::BufReader::new(read)
                .read_line(&mut line)
                .await
                .expect("read the ask");
            let ask = serde_json_lenient::from_str(line.trim()).expect("the ask parses");
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the test may drop its receiver once it has its answer"
            )]
            let _ = asks_tx.send(ask);
            let Some(reply) = reply else {
                continue;
            };
            let mut out = serde_json_lenient::to_string(&reply).unwrap();
            out.push('\n');
            write
                .write_all(out.as_bytes())
                .await
                .expect("write the reply");
        }
    });
    (task, asks)
}

/// The control socket of the switch [`manager_over`] hands its manager:
/// the key a stand-in report door is seeded under.
fn manager_switch_control(state: &std::path::Path) -> std::path::PathBuf {
    crate::net::SwitchClient::new("/nonexistent/gvproxy", state.join("gvproxy")).control_socket()
}

/// BOX-002: on a VM guest a create files the box under the id the VM host
/// daemon mints, and never under the id the request carries. A box with a
/// row asks for its row's id by the switch address its registration
/// handed. A mint the VM host daemon refuses refuses the create and leaves
/// no record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_create_ignores_a_client_supplied_box_id() {
    let (state, _cache, mngr) = manager().await;
    let control = manager_switch_control(state.path());
    let door = state.path().join("vm-host-door.sock");
    let rowless = BoxId::mint();
    let rowed = BoxId::mint();
    let (door_task, mut asks) = mint_door(
        &door,
        vec![
            minimald_rpc::BoxControlReply::BoxIdMinted {
                minted_box_id: rowless,
            },
            minimald_rpc::BoxControlReply::BoxIdMinted {
                minted_box_id: rowed,
            },
            minimald_rpc::BoxControlReply::Error {
                error: "no box is registered at 100.64.0.9".to_string(),
            },
        ],
    );
    crate::net::listeners::seed_vm_report_door_for_tests(&control, &door);

    // A box with no row: the VM host daemon mints a fresh id.
    let client = BoxId::mint();
    let mut config = sample_config();
    config.box_id = Some(client);
    let id = mngr.create_session(config, None).await.unwrap();
    assert_eq!(id, rowless, "the box takes the VM host daemon's id");
    assert_eq!(mint_ask(asks.recv().await.unwrap()).switch_address, None);
    let shown = mngr.show_box(id).await.unwrap().expect("the box is filed");
    assert_eq!(shown.record.box_id, rowless);
    assert!(
        mngr.show_box(client).await.unwrap().is_none(),
        "no box is filed under the request's id"
    );

    // A box with a row: the ask names its switch address, and the record
    // names the row's id as its own id and as its row id.
    let switch_address = std::net::Ipv4Addr::new(100, 64, 0, 8);
    let mut config = sample_config();
    config.name = Some("rowed".to_string());
    config.box_id = Some(client);
    config.box_addresses = Some(boxes::BoxAddresses {
        switch_address,
        loopback_address: std::net::Ipv4Addr::LOCALHOST,
    });
    let id = mngr.create_session(config, None).await.unwrap();
    assert_eq!(id, rowed);
    assert_eq!(
        mint_ask(asks.recv().await.unwrap()).switch_address,
        Some(switch_address)
    );
    let handle = box_handle(&mngr, id).await;
    let record = handle.record().await.unwrap();
    assert_eq!((record.id, record.box_id), (rowed, Some(rowed)));

    // A refused mint refuses the create.
    let mut config = sample_config();
    config.name = Some("refused".to_string());
    config.box_id = Some(client);
    config.box_addresses = Some(boxes::BoxAddresses {
        switch_address: std::net::Ipv4Addr::new(100, 64, 0, 9),
        loopback_address: std::net::Ipv4Addr::LOCALHOST,
    });
    let err = mngr.create_session(config, None).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "No session was created. The VM gave the new session no id: no box is registered \
         at 100.64.0.9. Run the command again."
    );
    assert_eq!(mngr.list_boxes(None).await.unwrap().len(), 2);

    crate::net::listeners::clear_vm_report_door_for_tests(&control);
    door_task.abort();
}

/// BEP-082: a fresh-instance `host_ip` grant box registered under a
/// creation key, and this daemon names it `<base>-<n>` only after. The
/// mint asks by the key the config carries, never by the `<base>-<n>`
/// name, so it finds the registration. Two fresh instances of one entry
/// ask by their own keys and take their own ids.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_instance_mint_finds_its_registration_after_the_rename() {
    let (state, _cache, mngr) = manager().await;
    let control = manager_switch_control(state.path());
    let door = state.path().join("vm-host-door.sock");
    let first = BoxId::mint();
    let second = BoxId::mint();
    let (door_task, mut asks) = mint_door(
        &door,
        vec![
            minimald_rpc::BoxControlReply::BoxIdMinted {
                minted_box_id: first,
            },
            minimald_rpc::BoxControlReply::BoxIdMinted {
                minted_box_id: second,
            },
        ],
    );
    crate::net::listeners::seed_vm_report_door_for_tests(&control, &door);

    let grant_config = |key: &str| {
        let mut config = unnamed_config();
        config.network = boxes::NetworkMode::HostNet;
        config.policy.credentialed_upstream = Some(boxes::CredentialedUpstream::default());
        config.host_ip_registration = Some(key.to_string());
        config
    };
    let mut created = Vec::new();
    for key in [
        "proj-dev~00112233445566778899aabbccddeeff",
        "proj-dev~ffeeddccbbaa99887766554433221100",
    ] {
        let id = mngr
            .create_fresh_box_with_spec(grant_config(key), Some(task_spec("dev", None)), None, None)
            .await
            .unwrap();
        let ask = mint_ask(asks.recv().await.unwrap());
        assert_eq!(
            ask.host_ip_name.as_deref(),
            Some(key),
            "the mint asks by the key"
        );
        assert_eq!(ask.switch_address, None);
        created.push((id, record_name(&mngr, id).await));
    }
    assert_eq!(
        created,
        vec![
            (first, Some("proj-dev-1".to_string())),
            (second, Some("proj-dev-2".to_string())),
        ],
        "each fresh instance takes its own id under its `<base>-<n>` name"
    );

    crate::net::listeners::clear_vm_report_door_for_tests(&control);
    door_task.abort();
}

/// BEP-082, BOX-163: a derived-name `host_ip` grant box registered under
/// a creation key, because the store can give it `<name>-<n>` after the
/// mint. Two such creates of one project ask by their own keys, and both
/// are created, as `web` and `web-1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taken_derived_name_gets_smallest_free_number_for_a_grant_box() {
    let (state, _cache, mngr) = manager().await;
    let control = manager_switch_control(state.path());
    let door = state.path().join("vm-host-door.sock");
    let first = BoxId::mint();
    let second = BoxId::mint();
    let (door_task, mut asks) = mint_door(
        &door,
        vec![
            minimald_rpc::BoxControlReply::BoxIdMinted {
                minted_box_id: first,
            },
            minimald_rpc::BoxControlReply::BoxIdMinted {
                minted_box_id: second,
            },
        ],
    );
    crate::net::listeners::seed_vm_report_door_for_tests(&control, &door);

    let mut created = Vec::new();
    for key in [
        "web~00112233445566778899aabbccddeeff",
        "web~ffeeddccbbaa99887766554433221100",
    ] {
        let mut config = unnamed_config();
        config.project_name = Some("web".to_string());
        config.network = boxes::NetworkMode::HostNet;
        config.policy.credentialed_upstream = Some(boxes::CredentialedUpstream::default());
        config.host_ip_registration = Some(key.to_string());
        let (id, _fact, name) = mngr
            .create_box_reporting_fact(config, Some(task_spec("default", None)), false, None, None)
            .await
            .expect("a derived-name grant box is never refused");
        let ask = mint_ask(asks.recv().await.unwrap());
        assert_eq!(
            ask.host_ip_name.as_deref(),
            Some(key),
            "the mint asks by the key"
        );
        created.push((id, name.name));
    }
    assert_eq!(
        created,
        vec![
            (first, Some("web".to_string())),
            (second, Some("web-1".to_string())),
        ],
        "each derived-name grant box takes its own id and name"
    );

    crate::net::listeners::clear_vm_report_door_for_tests(&control);
    door_task.abort();
}

/// BOX-002: a create whose mint reply is lost asks again with the same
/// token, so the VM host daemon can give the retry the id it already
/// gave that create.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_create_ignores_a_client_supplied_box_id_and_retries_with_one_token() {
    let (state, _cache, mngr) = manager().await;
    let control = manager_switch_control(state.path());
    let door = state.path().join("vm-host-door.sock");
    let minted = BoxId::mint();
    let (door_task, mut asks) = mint_door_dropping(
        &door,
        vec![
            None,
            Some(minimald_rpc::BoxControlReply::BoxIdMinted {
                minted_box_id: minted,
            }),
        ],
    );
    crate::net::listeners::seed_vm_report_door_for_tests(&control, &door);

    let switch_address = std::net::Ipv4Addr::new(100, 64, 0, 8);
    let mut config = sample_config();
    config.name = Some("retried".to_string());
    config.box_id = Some(BoxId::mint());
    config.box_addresses = Some(boxes::BoxAddresses {
        switch_address,
        loopback_address: std::net::Ipv4Addr::LOCALHOST,
    });
    let id = mngr.create_session(config, None).await.unwrap();
    assert_eq!(id, minted, "the retry takes the minted id");
    let first = mint_ask(asks.recv().await.unwrap());
    let retry = mint_ask(asks.recv().await.unwrap());
    assert_eq!(first.switch_address, Some(switch_address));
    assert_eq!(retry, first, "a retry of one create sends the same token");

    // The next create sends another token.
    let (door_task_2, mut asks_2) = {
        crate::net::listeners::clear_vm_report_door_for_tests(&control);
        door_task.abort();
        let door = state.path().join("vm-host-door-2.sock");
        let served = mint_door(
            &door,
            vec![minimald_rpc::BoxControlReply::BoxIdMinted {
                minted_box_id: BoxId::mint(),
            }],
        );
        crate::net::listeners::seed_vm_report_door_for_tests(&control, &door);
        served
    };
    let mut config = sample_config();
    config.name = Some("next".to_string());
    mngr.create_session(config, None).await.unwrap();
    let next = mint_ask(asks_2.recv().await.unwrap());
    assert_ne!(
        next.create_token, first.create_token,
        "each create has its own token"
    );

    crate::net::listeners::clear_vm_report_door_for_tests(&control);
    door_task_2.abort();
}

/// BOX-001: on a native host the store mints the id, and the id the
/// request carries names nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_create_ignores_a_client_supplied_box_id() {
    let (_state, _cache, mngr) = manager().await;
    let client = BoxId::mint();
    let mut config = sample_config();
    config.box_id = Some(client);
    let id = mngr.create_session(config, None).await.unwrap();
    assert_ne!(id, client);
    let record = box_handle(&mngr, id).await.record().await.unwrap();
    assert_eq!(record.box_id, None, "a native box has no row id");
    assert!(mngr.show_box(client).await.unwrap().is_none());
}

/// The switch control socket of `server`'s daemon, whose state dir is
/// `state`: the key a stand-in report door is seeded under for a create
/// that comes in over the socket.
async fn server_switch_control(
    server: &crate::test_harness::TestServer,
    state: &std::path::Path,
) -> std::path::PathBuf {
    let daemon_id = server.state.daemon_id().await;
    crate::net::SwitchClient::new(
        "/nonexistent/gvproxy",
        state.join("gvproxy").join(daemon_id),
    )
    .control_socket()
}

/// BOX-002: a create over the socket on a VM guest whose report door
/// serves the mint gets a reply that names the minted id, and never the
/// id the request carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_create_ignores_a_client_supplied_box_id_and_replies_with_the_minted_id() {
    use minimald_rpc::{CreateSession, CreateSessionReply};
    let temp = TempDir::new().unwrap();
    let state = temp.path().to_path_buf();
    let server = crate::test_harness::TestServer::new_in(temp).await;
    let control = server_switch_control(&server, &state).await;
    let door = state.join("vm-host-door.sock");
    let minted = BoxId::mint();
    let (door_task, mut asks) = mint_door(
        &door,
        vec![minimald_rpc::BoxControlReply::BoxIdMinted {
            minted_box_id: minted,
        }],
    );
    crate::net::listeners::seed_vm_report_door_for_tests(&control, &door);

    let mut client = server.connect().await;
    let mut request = crate::test_harness::create_session_req("served", "/uwu");
    request.config.box_id = Some(BoxId::mint());
    let reply = client.call::<CreateSession>(&request).await;
    crate::net::listeners::clear_vm_report_door_for_tests(&control);
    door_task.abort();
    match reply {
        CreateSessionReply::Ok(created) => {
            assert_eq!(created.id, minted, "the box takes the minted id")
        }
        CreateSessionReply::Err { error, .. } => panic!("the create was refused: {error}"),
    }
    assert!(matches!(
        asks.recv().await,
        Some(minimald_rpc::BoxControlRequest::MintBoxId(_))
    ));
}

/// BOX-002: a create over the socket on a VM guest whose report door is
/// absent (a bare `minvmd boot` binds none) gets a refusal as its reply,
/// never a closed channel, and leaves no box behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_create_ignores_a_client_supplied_box_id_and_replies_when_no_door_answers() {
    use minimald_rpc::{CreateSession, CreateSessionReply};
    let temp = TempDir::new().unwrap();
    let state = temp.path().to_path_buf();
    let server = crate::test_harness::TestServer::new_in(temp).await;
    let control = server_switch_control(&server, &state).await;
    let door = state.join("no-door-here.sock");
    crate::net::listeners::seed_vm_report_door_for_tests(&control, &door);

    let mut client = server.connect().await;
    let mut request = crate::test_harness::create_session_req("doorless", "/uwu");
    request.config.box_id = Some(BoxId::mint());
    let reply = client.call::<CreateSession>(&request).await;
    crate::net::listeners::clear_vm_report_door_for_tests(&control);
    match reply {
        CreateSessionReply::Err { error, .. } => assert_eq!(
            error,
            "No session was created. The VM gave the new session no id: it did not answer \
             in time."
        ),
        CreateSessionReply::Ok(created) => {
            panic!("a create with no minted id was filed as {}", created.id)
        }
    }
    let manager = server.state.box_manager().await;
    assert!(manager.list_boxes(None).await.unwrap().is_empty());
}

/// Writes the retained record of box `id` through a store over
/// `state_dir`, after `change` edits it.
async fn edit_record(
    state_dir: &std::path::Path,
    id: BoxId,
    change: impl FnOnce(&mut boxes::Record),
) {
    let store = crate::store::Store::init(daemon_abs(state_dir))
        .await
        .unwrap();
    let handle = store
        .find(RecordPredicate::Id(id))
        .await
        .unwrap()
        .expect("the record is retained");
    let mut record = handle.record().await.unwrap();
    change(&mut record);
    handle.write(record).await.unwrap();
}

/// Appends an `exited` event stamped `at` to the events of box `id`,
/// through a store over `state_dir`.
async fn write_exited_event(state_dir: &std::path::Path, id: BoxId, at: std::time::SystemTime) {
    use boxes::store::BoxObject as _;

    let store = crate::store::Store::init(daemon_abs(state_dir))
        .await
        .unwrap();
    let handle = store
        .find(RecordPredicate::Id(id))
        .await
        .unwrap()
        .expect("the record is retained");
    let object = handle.object().await.unwrap();
    let mut event =
        boxes::events::BoxEvent::for_record(object.record(), boxes::events::BoxEventType::Exited);
    event.ts = u64::try_from(
        at.duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    object.append_event(&event).unwrap();
}

/// Every path of box `id` that a reap deletes: the events file beside
/// the record, and each directory the box sees.
async fn reaped_paths(mngr: &BoxManagerHandle, id: BoxId) -> Vec<DaemonAbsPath> {
    use boxes::store::BoxObject as _;
    let object = mngr.box_events(id).await.unwrap().object;
    vec![
        object.events_path(),
        object.workspace_path(),
        object.cache_path(),
        object.home_path(),
        object.attachments_path(),
        object.hooks_path(),
    ]
}

/// BOX-019: a reap of a stopped box deletes its record and its
/// filesystem, and the daemon log names the box it reaped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rm_deletes_record_and_filesystem() {
    use boxes::core::record::{RecordState, StopEnding};

    let log = crate::test_harness::captured_log();
    let (state, _cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, rooted_config("doomed", "/home/dev/proj")).await;
    let paths = reaped_paths(&mngr, id).await;
    // A file in the box's tree, so the reap has work to delete.
    std::fs::create_dir_all(paths[1].as_str()).unwrap();
    std::fs::write(format!("{}/work.txt", paths[1].as_str()), b"work").unwrap();
    set_record_state(
        state.path(),
        id,
        RecordState::Stopped(StopEnding::AtDaemonStart),
    )
    .await;
    for path in &paths[..2] {
        assert!(
            std::path::Path::new(path.as_str()).exists(),
            "{path} exists before the reap"
        );
    }

    let reply = mngr
        .reap_box(id, false)
        .await
        .expect("a stopped box is reaped");
    assert_eq!(reply.reaped.box_id, id);
    assert_eq!(reply.reaped.name.as_deref(), Some("doomed"));
    assert_eq!(reply.reaped.state, "stopped");

    assert_eq!(
        mngr.get_record(BoxKeyPredicate::Id(id)).await.unwrap(),
        None
    );
    assert!(mngr.list_boxes(None).await.unwrap().is_empty());
    for path in &paths {
        assert!(
            !std::path::Path::new(path.as_str()).exists(),
            "the reap deletes {path}"
        );
    }
    // A second reap finds no record.
    assert_eq!(
        mngr.reap_box(id, false).await.unwrap_err().kind(),
        ErrorKind::NotFound
    );
    let logged = log.contents();
    assert!(
        logged
            .lines()
            .any(|line| line.contains("reaped a box") && line.contains(&id.to_string())),
        "the daemon log names the reaped box {id}:\n{logged}"
    );
}

/// BOX-019: a reap of a running box that is not forced is refused, and
/// the box keeps running with its record. A box still being created is
/// refused too. The daemon log names each refused box.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reap_running_box_unforced_refuses() {
    use boxes::core::record::RecordState;

    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, sample_config()).await;
    box_handle(&mngr, id)
        .await
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");

    let refused = mngr
        .reap_box(id, false)
        .await
        .expect_err("a running box is not reaped");
    assert_eq!(refused.kind(), ErrorKind::InvalidInput);
    assert_eq!(
        refused.to_string(),
        format!(
            "Box `{}` is running, so it was not removed. \
             A forced removal stops the box first and then removes it.",
            id.as_ref()
        )
    );
    assert_eq!(state_of(&mngr, id).await, RecordState::Running);
    assert!(
        box_handle(&mngr, id).await.is_busy().await,
        "the box's host still runs after the refusal"
    );

    let pending = mngr.create_session(unnamed_config(), None).await.unwrap();
    let refused = mngr
        .reap_box(pending, false)
        .await
        .expect_err("a box still being created is not reaped");
    assert_eq!(refused.kind(), ErrorKind::InvalidInput);
    assert_eq!(state_of(&mngr, pending).await, RecordState::Pending);

    let logged = log.contents();
    for refused in [id, pending] {
        assert!(
            logged
                .lines()
                .any(|line| line.contains("reap: the box was not reaped")
                    && line.contains("outcome=\"refused\"")
                    && line.contains(&refused.to_string())),
            "the daemon log names the refused box {refused}:\n{logged}"
        );
    }
}

/// BOX-019: a forced reap of a running box stops it at once, as a forced
/// stop does, and then deletes its record and its filesystem.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forced_reap_stops_then_deletes() {
    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, sample_config()).await;
    box_handle(&mngr, id)
        .await
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
    let paths = reaped_paths(&mngr, id).await;

    let reply = mngr
        .reap_box(id, true)
        .await
        .expect("a forced reap succeeds");
    assert_eq!(reply.reaped.box_id, id);
    assert_eq!(
        reply.reaped.state, "stopped",
        "the forced stop ends the box before the reap"
    );
    assert_eq!(reply.reaped.signal, Some(libc::SIGKILL));

    assert_eq!(
        mngr.get_record(BoxKeyPredicate::Id(id)).await.unwrap(),
        None
    );
    for path in &paths {
        assert!(
            !std::path::Path::new(path.as_str()).exists(),
            "the reap deletes {path}"
        );
    }
    let logged = log.contents();
    assert!(
        logged.contains("reap: the forced stop ended the box"),
        "the daemon log shows the stop before the reap:\n{logged}"
    );
}

/// BOX-045: a box's events survive its stop, and the reap deletes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_survive_stop_deleted_on_rm() {
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, sample_config()).await;
    box_handle(&mngr, id)
        .await
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
    mngr.stop_box_with_grace(id, false, std::time::Duration::from_secs(5))
        .await
        .expect("the stop succeeds");

    let mut reader = mngr.box_events(id).await.unwrap();
    let events_path = reader.object.events_path();
    let kinds: Vec<_> = reader
        .read_new()
        .unwrap()
        .into_iter()
        .map(|event| event.kind)
        .collect();
    assert!(kinds.contains(&BoxEventType::Created), "{kinds:?}");
    assert!(kinds.contains(&BoxEventType::Exited), "{kinds:?}");

    mngr.reap_box(id, false)
        .await
        .expect("the stopped box is reaped");
    assert!(!std::path::Path::new(events_path.as_str()).exists());
    assert_eq!(
        mngr.box_events(id).await.unwrap_err().kind(),
        ErrorKind::NotFound
    );
}

/// BOX-021: a prune reaps the stopped and exited boxes that match every
/// selector given, never a box in any other state, and answers with each
/// box it reaped. The daemon log names each one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_selectors_reap_and_print() {
    use boxes::core::record::{ExitEnding, RecordState, StopEnding};

    let log = crate::test_harness::captured_log();
    let (state, _cache, mngr) = manager().await;
    let running = create_active_box_with(&mngr, rooted_config("running", "/p")).await;
    let child_stopped = create_active_box_with(&mngr, rooted_config("child-a", "/p")).await;
    let child_exited = create_active_box_with(&mngr, rooted_config("child-b", "/p")).await;
    let orphan = create_active_box_with(&mngr, rooted_config("orphan", "/p")).await;
    let running_child = create_active_box_with(&mngr, rooted_config("child-c", "/p")).await;
    let pending = mngr
        .create_session(rooted_config("pending", "/p"), None)
        .await
        .unwrap();
    for id in [child_stopped, child_exited, running_child, pending] {
        edit_record(state.path(), id, |record| record.parent = Some(running)).await;
    }
    let stopped = RecordState::Stopped(StopEnding::AtDaemonStart);
    set_record_state(state.path(), child_stopped, stopped).await;
    set_record_state(
        state.path(),
        child_exited,
        RecordState::Exited(ExitEnding::Oom),
    )
    .await;
    set_record_state(state.path(), orphan, stopped).await;
    let recent_exit = create_active_box_with(&mngr, rooted_config("recent", "/p")).await;
    let no_exit = create_active_box_with(&mngr, rooted_config("no-exit", "/p")).await;
    set_record_state(state.path(), recent_exit, stopped).await;
    set_record_state(state.path(), no_exit, stopped).await;

    let day = std::time::Duration::from_secs(24 * 60 * 60);
    let now = std::time::SystemTime::now();
    // The age counts from the last `exited` event, not from the id. The
    // orphan ended now. `recent_exit` ended a day and a half on, so two
    // days on its id is older than a day but its exit is not. `no_exit`
    // has no `exited` event.
    write_exited_event(state.path(), orphan, now - day).await;
    write_exited_event(state.path(), orphan, now).await;
    write_exited_event(state.path(), recent_exit, now + day + day / 2).await;

    // No box ended a day ago.
    let reply = mngr
        .prune_boxes_at(Some(day), None, true, now)
        .await
        .unwrap();
    assert_eq!(reply, minimald_rpc::PruneBoxesResponse::default());

    // Only the ended children of `running`.
    let reply = mngr
        .prune_boxes_at(None, Some(running), true, now)
        .await
        .unwrap();
    let mut expected = vec![child_stopped, child_exited];
    expected.sort();
    let reaped: Vec<_> = reply.reaped.iter().map(|entry| entry.box_id).collect();
    assert_eq!(
        reaped, expected,
        "the ended boxes whose parent is `running`"
    );
    assert!(reply.failed.is_empty(), "{:?}", reply.failed);
    let state_of_reaped = |id| {
        reply
            .reaped
            .iter()
            .find(|entry| entry.box_id == id)
            .map(|entry| (entry.state.clone(), entry.name.clone()))
    };
    assert_eq!(
        state_of_reaped(child_stopped),
        Some(("stopped".to_string(), Some("child-a".to_string())))
    );
    assert_eq!(
        state_of_reaped(child_exited),
        Some(("exited".to_string(), Some("child-b".to_string())))
    );

    // Two days on, the orphan's last exit is older than a day and it goes
    // too. `recent_exit` exited half a day before, so it stays, though its
    // id is two days old. `no_exit` has no exit to count from, so it stays.
    // The boxes that are running or still being created stay, however old.
    let later = now + 2 * day;
    let reply = mngr
        .prune_boxes_at(Some(day), None, true, later)
        .await
        .unwrap();
    let reaped: Vec<_> = reply.reaped.iter().map(|entry| entry.box_id).collect();
    assert_eq!(reaped, vec![orphan]);
    assert!(reply.failed.is_empty(), "{:?}", reply.failed);

    let mut left: Vec<_> = mngr
        .list_boxes(None)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.box_id)
        .collect();
    left.sort();
    let mut expected = vec![running, running_child, pending, recent_exit, no_exit];
    expected.sort();
    assert_eq!(
        left, expected,
        "a prune reaps no running or pending box, and no box that exited too recently"
    );

    let logged = log.contents();
    assert!(
        logged.lines().any(|line| line
            .contains("prune: the box has no exited event; the age selector skips it")
            && line.contains(&no_exit.to_string())),
        "the daemon log names the box the age selector skips:\n{logged}"
    );
    for id in [child_stopped, child_exited, orphan] {
        assert!(
            logged
                .lines()
                .any(|line| line.contains("reaped a box") && line.contains(&id.to_string())),
            "the daemon log names the pruned box {id}:\n{logged}"
        );
    }
    assert!(logged.contains("pruned the stopped and exited boxes"));
}

/// BOX-019, BOX-025: a reap of a stopped box whose resume is in flight
/// is refused with its own text, not the running text. A forced reap
/// waits for the resume to end and then reaps the box.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reap_resuming_box_refuses_and_forced_waits() {
    use boxes::core::record::{RecordState, StopEnding};

    let (state, _cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, rooted_config("resuming", "/p")).await;
    set_record_state(
        state.path(),
        id,
        RecordState::Stopped(StopEnding::AtDaemonStart),
    )
    .await;
    // The claim a resume makes before it writes `running`.
    assert!(
        mngr.running_name_holder(id, "resuming".to_string())
            .await
            .unwrap()
            .is_none()
    );

    let refused = mngr
        .reap_box(id, false)
        .await
        .expect_err("a box whose resume is in flight is not reaped");
    assert_eq!(refused.kind(), ErrorKind::InvalidInput);
    assert_eq!(
        refused.to_string(),
        format!(
            "Box `{}` is resuming, so it was not removed. \
             Remove it again after the resume ends.",
            id.as_ref()
        )
    );
    assert!(matches!(state_of(&mngr, id).await, RecordState::Stopped(_)));

    // The resume ends while the forced reap waits.
    let releaser = mngr.clone();
    let release = crate::traced::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        releaser.release_name_claim(id).await;
    });
    let reply = mngr
        .reap_box(id, true)
        .await
        .expect("a forced reap waits for the resume to end");
    release.await.unwrap();
    assert_eq!(reply.reaped.box_id, id);
    assert_eq!(reply.reaped.state, "stopped");
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the record is gone"
    );
}

/// BOX-024: no daemon reaps a stopped or exited box on its own. Both
/// survive a restart, a wait and a second restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_automatic_reaper_runs() {
    use boxes::core::record::{ExitEnding, RecordState, StopEnding};

    let (state, cache, mngr) = manager().await;
    let stopped = create_active_box_with(&mngr, rooted_config("stopped", "/p")).await;
    let exited = create_active_box_with(&mngr, rooted_config("exited", "/p")).await;
    drop(mngr);
    let stopped_state = RecordState::Stopped(StopEnding::AtDaemonStart);
    let exited_state = RecordState::Exited(ExitEnding::Oom);
    set_record_state(state.path(), stopped, stopped_state).await;
    set_record_state(state.path(), exited, exited_state).await;

    for _ in 0..2 {
        let mngr = manager_over(state.path(), cache.path()).await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(state_of(&mngr, stopped).await, stopped_state);
        assert_eq!(state_of(&mngr, exited).await, exited_state);
        assert_eq!(mngr.list_boxes(None).await.unwrap().len(), 2);
    }
}

/// Which of `ids` holds the row of `name` in the hostname registry, with
/// the zone's answer for the name. The zone holds the name exactly while
/// one of `ids` holds its row.
fn row_of(mngr: &BoxManagerHandle, name: &str, ids: &[BoxId]) -> Option<BoxId> {
    let registry = mngr.hostnames();
    let registry = registry.read().expect("registry lock");
    let holder = ids
        .iter()
        .copied()
        .find(|id| registry.name_held_by(*id, name));
    let zone = registry.zone_entry(&format!("{name}.min.internal"), &[]);
    match holder {
        Some(_) => assert!(
            matches!(zone, crate::net::dns::ZoneEntry::Held { .. }),
            "the zone holds `{name}` while a box holds its row: {zone:?}"
        ),
        None => assert_eq!(
            zone,
            crate::net::dns::ZoneEntry::Absent,
            "the zone answers NXDOMAIN for `{name}` with no holder"
        ),
    }
    holder
}

/// A running `HostNet` box named `name`, which registers the name's row.
async fn host_net_box(mngr: &BoxManagerHandle, name: &str) -> BoxId {
    let mut config = sample_config();
    config.name = Some(name.to_string());
    config.network = boxes::NetworkMode::HostNet;
    let id = create_active_box_with(mngr, config).await;
    box_handle(mngr, id)
        .await
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
    id
}

/// Stops the running box `id`, which keeps its record and its name.
async fn stop(mngr: &BoxManagerHandle, id: BoxId) {
    mngr.stop_box_with_grace(id, false, std::time::Duration::from_secs(5))
        .await
        .expect("the stop succeeds");
}

/// The refusal of a `HostNet` create named `name` while `holder` keeps
/// the name in `state`: exit 2, naming the holder (BOX-007).
async fn assert_create_refused(mngr: &BoxManagerHandle, name: &str, holder: BoxId, state: &str) {
    let mut config = sample_config();
    config.name = Some(name.to_string());
    config.network = boxes::NetworkMode::HostNet;
    let err = mngr
        .create_session(config, None)
        .await
        .expect_err("a kept box's name is refused");
    assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");
    let refusal = err
        .get_ref()
        .and_then(|e| e.downcast_ref::<HeldNameRefusal>())
        .unwrap_or_else(|| panic!("the refusal names the holder: {err}"));
    assert_eq!(refusal.holder, holder);
    assert_eq!(refusal.state, state);
    assert_eq!(refusal.exit_code(), 2);
}

/// BOX-007, BOX-019, NET-012: a stopped box keeps its name and its row,
/// so a second box of the name is refused with exit 2 and the row stays.
/// Once the holder is reaped, the name answers nothing. Two boxes of one
/// name, and so a handover between them, come only from a store written
/// before BOX-007.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reap_of_the_only_holder_frees_the_name() {
    let (_state, _cache, mngr) = manager().await;

    let first = host_net_box(&mngr, "dev").await;
    assert_create_refused(&mngr, "dev", first, "running").await;
    stop(&mngr, first).await;
    assert_eq!(row_of(&mngr, "dev", &[first]), Some(first));
    assert_create_refused(&mngr, "DEV", first, "stopped").await;
    assert_eq!(row_of(&mngr, "dev", &[first]), Some(first));
    assert_eq!(answers_to(&mngr, "dev").await, Some(first));

    mngr.reap_box(first, false).await.unwrap();
    assert_eq!(row_of(&mngr, "dev", &[first]), None);
    assert_eq!(answers_to(&mngr, "dev").await, None);

    // The name is free again.
    let second = host_net_box(&mngr, "dev").await;
    assert_eq!(row_of(&mngr, "dev", &[first, second]), Some(second));
}

/// BOX-007, BOX-019, NET-012: a destroy of the one box with a name frees
/// its row, and the destroy returns after that. The daemon log says no
/// box took the row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destroy_of_the_only_holder_frees_the_name() {
    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;

    let first = host_net_box(&mngr, "dev").await;
    stop(&mngr, first).await;
    assert_create_refused(&mngr, "dev", first, "stopped").await;
    assert_eq!(row_of(&mngr, "dev", &[first]), Some(first));

    mngr.delete_box(first).await.unwrap();
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(first))
            .await
            .unwrap()
            .is_none(),
        "the destroyed record is gone when the destroy returns"
    );
    assert_eq!(row_of(&mngr, "dev", &[first]), None);
    assert_eq!(answers_to(&mngr, "dev").await, None);

    let logged = log.contents();
    assert!(
        logged.lines().any(|line| line.contains("destroy:")
            && line.contains(&first.to_string())
            && line.contains("successor=none")),
        "the daemon log says no box took the row:\n{logged}"
    );
}

/// BOX-019, BOX-021, NET-012: a reap returns only once the reaped box's
/// teardown is done, under contention. The removal of another box is held
/// in its teardown while the row holder is reaped. When that reap
/// returns, the reaped record is gone and the reaped box holds no row. A
/// prune that runs beside a held removal does the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reap_returns_after_teardown_under_contention() {
    let log = crate::test_harness::captured_log();
    let (state, _cache, mngr) = manager().await;

    let leaving = host_net_box(&mngr, "leaving").await;
    stop(&mngr, leaving).await;
    let holder = host_net_box(&mngr, "dev").await;
    assert_eq!(row_of(&mngr, "dev", &[holder]), Some(holder));

    // The removal of `leaving` waits in its teardown.
    let handle = box_handle(&mngr, leaving).await;
    let release = handle.hold_for_test().await;
    let held_reap = crate::traced::spawn({
        let mngr = mngr.clone();
        async move { mngr.reap_box(leaving, false).await }
    });
    handle.until_queued(1).await;

    mngr.reap_box(holder, true).await.unwrap();
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(holder))
            .await
            .unwrap()
            .is_none(),
        "the reaped record is gone when the reap returns"
    );
    assert!(
        !mngr
            .hostnames()
            .read()
            .expect("registry lock")
            .name_held_by(holder, "dev"),
        "the reaped box holds no row when the reap returns"
    );
    assert_eq!(row_of(&mngr, "dev", &[holder]), None);
    release.send(()).expect("the actor is held");
    held_reap.await.unwrap().expect("the held removal goes on");
    assert_eq!(row_of(&mngr, "leaving", &[leaving]), None);

    // Prune beside a held removal: `pruned` holds its row and is pruned
    // while `waiting` is being removed.
    let waiting = host_net_box(&mngr, "waiting").await;
    stop(&mngr, waiting).await;
    let pruned = host_net_box(&mngr, "dev").await;
    stop(&mngr, pruned).await;
    assert_eq!(row_of(&mngr, "dev", &[pruned]), Some(pruned));
    let handle = box_handle(&mngr, waiting).await;
    let release = handle.hold_for_test().await;
    let held_reap = crate::traced::spawn({
        let mngr = mngr.clone();
        async move { mngr.reap_box(waiting, false).await }
    });
    handle.until_queued(1).await;
    // Only `pruned` ended long enough ago for the age selector.
    let now = std::time::SystemTime::now();
    let hour = std::time::Duration::from_secs(3600);
    write_exited_event(state.path(), pruned, now - 2 * hour).await;
    let reply = mngr.prune_boxes(Some(hour), None, true).await.unwrap();
    let reaped: Vec<_> = reply.reaped.iter().map(|entry| entry.box_id).collect();
    assert_eq!(
        reaped,
        vec![pruned],
        "the prune reaped the holder alone: {reply:?}"
    );
    assert!(
        !mngr
            .hostnames()
            .read()
            .expect("registry lock")
            .name_held_by(pruned, "dev"),
        "the pruned box holds no row when the prune returns"
    );
    release.send(()).expect("the actor is held");
    held_reap.await.unwrap().expect("the held removal goes on");

    let logged = log.contents();
    assert!(
        logged
            .lines()
            .any(|line| line.contains("name-released") && line.contains(&holder.to_string())),
        "the release is logged:\n{logged}"
    );
}

/// BOX-019, BOX-025: a resume of a box whose removal is in flight is
/// refused, so the removal never destroys a box that just started.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claim_name_refuses_a_box_being_removed() {
    use boxes::core::record::{RecordState, StopEnding};

    let (state, _cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, rooted_config("leaving", "/p")).await;
    set_record_state(
        state.path(),
        id,
        RecordState::Stopped(StopEnding::AtDaemonStart),
    )
    .await;

    // The actor is held, so the removal's destroy waits in its mailbox.
    let handle = box_handle(&mngr, id).await;
    let release = handle.hold_for_test().await;
    let reap = crate::traced::spawn({
        let mngr = mngr.clone();
        async move { mngr.reap_box(id, false).await }
    });
    handle.until_queued(1).await;

    let refused = mngr
        .running_name_holder(id, "leaving".to_string())
        .await
        .expect_err("a box being removed does not resume");
    assert_eq!(refused.kind(), ErrorKind::ResourceBusy);
    assert_eq!(
        refused.to_string(),
        format!(
            "Box `{}` is being removed, so it was not started.",
            id.as_ref()
        )
    );

    release.send(()).expect("the actor is held");
    reap.await.unwrap().expect("the removal goes on");
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_none(),
        "the record is gone"
    );
}

/// #4291: a stop of a box that already exited is answered from its record,
/// not refused: it already exited, so `min box stop` prints that it was
/// already stopped and exits 0. The stop writes no second ending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_of_an_exited_box_answers_that_it_already_exited() {
    use boxes::core::record::{ExitEnding, RecordState};

    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, sample_config()).await;
    let host = box_handle(&mngr, id)
        .await
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");
    host.feed_stdin(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let record = mngr
                .get_record(BoxKeyPredicate::Id(id))
                .await
                .unwrap()
                .expect("an ended box keeps its record");
            if record.status == boxes::BoxState::Exited && mngr.running_count().await == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the daemon ends the box when its entrypoint returns");

    let answer = mngr
        .stop_box(id, false)
        .await
        .expect("a stop of an exited box is answered, not refused");
    assert_eq!(
        answer,
        StopAnswer::AlreadyExited(ExitEnding::Exit { exit_code: 0 })
    );
    assert!(crate::rpc::stop_box_response(answer).already_exited);
    let record = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("an exited box keeps its record");
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Exit { exit_code: 0 })
    );
}

/// BOX-013, BOX-038: a stop reads the box as running, and the entrypoint
/// returns before the stop reaches the box's actor. The daemon ends the box
/// as `exited` with the code, and the stop answers that the box already
/// exited, with that code. The stop writes no second ending: the record
/// keeps `exited`, and it has one `exited` event.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_racing_natural_end_answers_already_exited() {
    use boxes::core::record::{ExitEnding, RecordState};

    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;
    let id = create_active_box_with(&mngr, sample_config()).await;
    let host = box_handle(&mngr, id)
        .await
        .ensure_host("tester".to_string())
        .await
        .expect("an Active session launches a headless host");

    let (reached, release) = stop_dispatch_seam::pause(id);
    let stop = {
        let mngr = mngr.clone();
        crate::traced::spawn(async move { mngr.stop_box(id, false).await })
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), reached)
        .await
        .expect("the stop reads the box as running")
        .expect("the seam answers");

    // The entrypoint returns while the stop is on its way to the actor.
    host.feed_stdin(format!("{}\n", crate::box_runtime::MOCK_EXIT_LINE).into_bytes())
        .await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let record = mngr
                .get_record(BoxKeyPredicate::Id(id))
                .await
                .unwrap()
                .expect("an ended box keeps its record");
            if record.status == boxes::BoxState::Exited && mngr.running_count().await == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the daemon ends the box when its entrypoint returns");

    release.send(()).expect("the stop waits at the seam");
    let answer = tokio::time::timeout(std::time::Duration::from_secs(10), stop)
        .await
        .expect("the stop answers")
        .expect("the stop task does not panic")
        .expect("a stop that lost the race is not an error");
    assert_eq!(
        answer,
        StopAnswer::AlreadyExited(ExitEnding::Exit { exit_code: 0 })
    );
    assert_eq!(answer.outcome(), "already_exited");
    assert_eq!(
        crate::rpc::stop_box_response(answer),
        minimald_rpc::StopBoxResponse {
            exit_code: Some(0),
            signal: None,
            already_exited: true,
        }
    );

    let record = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("an exited box keeps its record");
    assert_eq!(
        record.state().unwrap(),
        RecordState::Exited(ExitEnding::Exit { exit_code: 0 })
    );
    let mut reader = mngr.box_events(id).await.unwrap();
    let exited: Vec<_> = reader
        .read_new()
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == BoxEventType::Exited)
        .collect();
    assert_eq!(exited.len(), 1, "one ending: {exited:?}");
    assert_eq!(exited[0].data["reason"], "exit");
    assert_eq!(exited[0].data["exit_code"], 0);

    let logged = log.contents();
    assert!(
        logged.contains("stop: the box already exited before the stop reached it"),
        "the daemon log names the race outcome:\n{logged}"
    );
}

/// A classifier tree laid out the way the privileged step installs it, with
/// a mount table that covers it with `nsdelegate`: every fact the decision
/// reads off the tree, so the probe's reading (a stand-in) is the one input
/// it still needs. The guard keeps the tree alive.
fn stand_in_classifier_tree() -> (TempDir, std::path::PathBuf, String) {
    let tree = TempDir::new().expect("a temp dir standing in for the classifier tree");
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
            std::fs::write(subtree.join(file), "").expect("the step makes the subtree's files");
        }
    }
    std::fs::create_dir_all(root.join(sandbox::classifier::TABLE_MARKER))
        .expect("the step writes the table's marker");
    std::fs::create_dir_all(root.join("ct-mark-mask-0x30000000"))
        .expect("the step records the ct-mark mask beside the marker");
    let mountinfo = format!(
        "35 30 0:26 / {} rw,relatime shared:2 - cgroup2 cgroup2 rw,nsdelegate\n",
        root.display()
    );
    (tree, root, mountinfo)
}

/// NET-079: a host-address create re-reads the host's classifier fact when
/// the stored one says the probe could not read the table — the read a
/// daemon takes before it stands in its own leaf — so the create answers
/// over the host as it is now. A deny-all box is then created over
/// `per_box`, and a narrowing declaration is refused naming only the rule
/// it declared. Any other stored cause, and any other mode's create, is
/// answered from the stored fact with no re-read.
// The guard spans the awaited creates on purpose: the fact, the reading
// stand-in and the tree stand-in are process-global.
#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              creates it is set for"
)]
#[tokio::test]
async fn host_ip_create_rereads_a_stale_unreadable_fact() {
    use crate::net::classifier::{Cause, Decision, Reading};
    let _fact_window = crate::box_runtime::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let (_state, _cache, mngr) = manager().await;
    let capture = crate::test_harness::captured_log();
    let (tree, root, mountinfo) = stand_in_classifier_tree();
    // Resets the process-global stand-ins and the fact on every exit, a
    // failed assert included, before the fact window's lock is released.
    // The tree drops after the reset, so no stand-in names a removed path.
    struct ResetStandins(Option<TempDir>);
    impl Drop for ResetStandins {
        fn drop(&mut self) {
            *CREATE_CLASSIFIER_TREE_STANDIN
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            crate::box_runtime::clear_classifier_reading_standin();
            crate::box_runtime::clear_host_ip_enforcement_fact();
            drop(self.0.take());
        }
    }
    let _reset = ResetStandins(Some(tree));
    *CREATE_CLASSIFIER_TREE_STANDIN
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some((root, mountinfo));
    // The table refuses, as a loaded table does once the daemon is placed.
    crate::box_runtime::install_classifier_reading_standin(Reading::Refused(Vec::new()));
    let host_ip = |name: &str, egress: boxes::EgressPolicy| {
        let mut config = sample_config();
        config.name = Some(name.to_string());
        config.network = boxes::NetworkMode::HostNet;
        config.policy = boxes::BoxPolicy::new(Some(egress), None);
        config
    };

    // The stale start-up read: the probe could not read the table.
    crate::box_runtime::set_host_ip_enforcement_fact(&Decision::undecidable(
        Cause::ProbeUnreadable,
    ));
    mngr.create_session(
        host_ip("stale-deny-all", boxes::EgressPolicy::deny_all()),
        None,
    )
    .await
    .expect("a deny-all host-address box is created over the re-read fact");
    let fact = crate::box_runtime::host_ip_enforcement_fact();
    assert!(
        fact.can_decide_per_box() && fact.cause.is_none(),
        "the create re-read the host and found it decides per box"
    );

    // The same stale fact, and a box started with `--allow-subnets` alone:
    // the re-read says the host decides per box, so the create refuses the
    // narrowing, and names only the rule the box declared.
    crate::box_runtime::set_host_ip_enforcement_fact(&Decision::undecidable(
        Cause::ProbeUnreadable,
    ));
    let refused = mngr
        .create_session(
            host_ip(
                "stale-allow-subnets",
                boxes::EgressPolicy {
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    ..Default::default()
                },
            ),
            None,
        )
        .await
        .expect_err("a per-box host refuses a narrowing it cannot enforce");
    assert_eq!(refused.kind(), ErrorKind::InvalidInput);
    let words = refused.to_string();
    assert!(
        words.contains("allow_subnets") && !words.contains("allow_dns_hosts"),
        "the refusal names only the declared rule: {words}"
    );

    // Any other stored cause is answered as stored: no re-read.
    crate::box_runtime::set_host_ip_enforcement_fact(&Decision::undecidable(
        Cause::TableNotEffective,
    ));
    mngr.create_session(
        host_ip("stored-cause", boxes::EgressPolicy::deny_all()),
        None,
    )
    .await
    .expect("a create over a stored cause is not refused at create");
    assert_eq!(
        crate::box_runtime::host_ip_enforcement_fact().cause,
        Some(Cause::TableNotEffective),
        "a create over any other cause does not re-read the host"
    );

    // An own-address create never re-reads the host-address fact.
    crate::box_runtime::set_host_ip_enforcement_fact(&Decision::undecidable(
        Cause::ProbeUnreadable,
    ));
    let mut own = sample_config();
    own.name = Some("own-address".to_string());
    own.network = boxes::NetworkMode::OwnIp;
    mngr.create_session(own, None)
        .await
        .expect("an own-address box is created");
    assert_eq!(
        crate::box_runtime::host_ip_enforcement_fact().cause,
        Some(Cause::ProbeUnreadable),
        "an own-address create does not re-read the host"
    );

    let logged = capture.contents();
    assert!(
        logged.contains("reread=true") && logged.contains("reread=false"),
        "each host-address create logs whether it re-read the fact:\n{logged}"
    );
}

/// Resets the process-global classifier stand-ins, the fact and the cgroup
/// it was read in on drop, a failed assert included, before the fact
/// window's lock is released. A watch still running is aborted first. The
/// tree drops after the reset, so no stand-in names a removed path.
struct ResetClassifierStandins(Option<TempDir>, Option<tokio::task::JoinHandle<()>>);

impl Drop for ResetClassifierStandins {
    fn drop(&mut self) {
        if let Some(watch) = self.1.take() {
            watch.abort();
        }
        *CREATE_CLASSIFIER_TREE_STANDIN
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
        *CREATE_OWN_CGROUP_STANDIN
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
        crate::box_runtime::clear_classifier_reading_standin();
        crate::box_runtime::clear_host_ip_enforcement_fact();
        crate::box_runtime::clear_fact_cgroup();
        drop(self.0.take());
    }
}

/// A watch the test started, stopped and awaited, so the recorded cgroup's
/// lock is free before the next phase.
async fn stop_watch(reset: &mut ResetClassifierStandins) {
    if let Some(watch) = reset.1.take() {
        watch.abort();
        let _ = watch.await;
    }
}

/// gominimal/inbox#1054: the daemon's start-up wiring
/// (`read_fact_and_watch_placement`, as `main` calls it). A guest daemon
/// reads no cgroup and starts no watch, nor does a host whose cgroup is
/// unreadable. A native daemon records the cgroup it stood in *before* its
/// start-up reading, so a placement that lands while the reading runs is
/// still a move; then its watch re-reads the classifier fact when it moves
/// into its leaf, so the creates that follow answer over the host as it is
/// now and not with the cause read before the move. The same cgroup, or an
/// unreadable one, is no move and re-reads nothing.
#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited watch it is set for"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_moved_after_its_start_reading_re_reads_the_classifier_fact() {
    use crate::net::classifier::{Cause, Decision, Reading};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    let _fact_window = crate::box_runtime::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let capture = crate::test_harness::captured_log();
    let (tree, root, mountinfo) = stand_in_classifier_tree();
    let mut reset = ResetClassifierStandins(Some(tree), None);
    // The table refuses once the daemon can place the probe.
    crate::box_runtime::install_classifier_reading_standin(Reading::Refused(Vec::new()));
    const BEFORE: &str = "/user.slice/user-1000.slice";
    const LEAF: &str = "/minimald.slice/daemon";
    let cgroup = Arc::new(Mutex::new(Some(BEFORE.to_string())));
    let calls = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let own_cgroup = {
        let cgroup = Arc::clone(&cgroup);
        let calls = Arc::clone(&calls);
        move || {
            calls.lock().unwrap().push("cgroup");
            cgroup.lock().unwrap().clone()
        }
    };
    // What the running daemon read at start, before the install.
    let start_reading = |moves_to: Option<&'static str>| {
        let cgroup = Arc::clone(&cgroup);
        let calls = Arc::clone(&calls);
        move || {
            calls.lock().unwrap().push("read");
            crate::box_runtime::set_host_ip_enforcement_fact(&Decision::undecidable(
                Cause::StepNotInstalled,
            ));
            if let Some(leaf) = moves_to {
                *cgroup.lock().unwrap() = Some(leaf.to_string());
            }
        }
    };
    let poll = Duration::from_millis(10);
    let wait_for_re_read = || async {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !crate::box_runtime::host_ip_enforcement_fact().can_decide_per_box() {
            assert!(
                Instant::now() < deadline,
                "the moved daemon re-read the fact within the deadline"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The fact is set inside the re-read, but the watch still logs and
        // records the move after it, holding the recorded cgroup's lock
        // until then; taking the lock waits for that, so a watch stopped
        // next has already logged and recorded the move.
        let _ = crate::box_runtime::fact_cgroup().await;
    };

    // A guest daemon: the reading runs, and nothing else.
    let watch = crate::box_runtime::read_fact_and_watch_placement(
        root.clone(),
        Some(mountinfo.clone()),
        true,
        poll,
        own_cgroup.clone(),
        start_reading(None),
    )
    .await;
    assert!(watch.is_none(), "a guest daemon starts no watch");
    assert_eq!(
        *calls.lock().unwrap(),
        ["read"],
        "a guest daemon reads no cgroup"
    );
    assert_eq!(crate::box_runtime::fact_cgroup().await, None);

    // A native daemon whose cgroup is unreadable: nothing to compare.
    calls.lock().unwrap().clear();
    *cgroup.lock().unwrap() = None;
    let watch = crate::box_runtime::read_fact_and_watch_placement(
        root.clone(),
        Some(mountinfo.clone()),
        false,
        poll,
        own_cgroup.clone(),
        start_reading(None),
    )
    .await;
    assert!(watch.is_none(), "an unreadable cgroup starts no watch");
    assert_eq!(
        *calls.lock().unwrap(),
        ["cgroup", "read"],
        "the cgroup is read before the start-up reading"
    );
    assert_eq!(crate::box_runtime::fact_cgroup().await, None);

    // A native daemon, not moved by its reading.
    *cgroup.lock().unwrap() = Some(BEFORE.to_string());
    reset.1 = crate::box_runtime::read_fact_and_watch_placement(
        root.clone(),
        Some(mountinfo.clone()),
        false,
        poll,
        own_cgroup.clone(),
        start_reading(None),
    )
    .await;
    assert!(reset.1.is_some(), "a native daemon watches its cgroup");
    assert_eq!(
        crate::box_runtime::fact_cgroup().await.as_deref(),
        Some(BEFORE)
    );
    // Not moved, then unreadable: neither is a move.
    tokio::time::sleep(Duration::from_millis(80)).await;
    *cgroup.lock().unwrap() = None;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        crate::box_runtime::host_ip_enforcement_fact().cause,
        Some(Cause::StepNotInstalled),
        "a daemon that did not move keeps the fact it read"
    );
    // The install's placement moves the daemon into its leaf.
    *cgroup.lock().unwrap() = Some(LEAF.to_string());
    wait_for_re_read().await;
    assert_eq!(crate::box_runtime::host_ip_enforcement_fact().cause, None);
    stop_watch(&mut reset).await;
    assert_eq!(
        crate::box_runtime::fact_cgroup().await.as_deref(),
        Some(LEAF)
    );
    let logged = capture.contents();
    assert!(
        logged.lines().any(|line| line
            .contains("this daemon moved to another cgroup, so it re-read the classifier fact")
            && line.contains(LEAF)
            && line.contains("the cgroup watch")),
        "the move is one line naming the cgroup it moved to:\n{logged}"
    );

    // A placement that lands while the start-up reading runs: the cgroup
    // recorded is the one read before it, so the watch still sees a move.
    *cgroup.lock().unwrap() = Some(BEFORE.to_string());
    reset.1 = crate::box_runtime::read_fact_and_watch_placement(
        root.clone(),
        Some(mountinfo.clone()),
        false,
        poll,
        own_cgroup.clone(),
        start_reading(Some(LEAF)),
    )
    .await;
    wait_for_re_read().await;
    stop_watch(&mut reset).await;
    assert_eq!(
        crate::box_runtime::fact_cgroup().await.as_deref(),
        Some(LEAF)
    );
}

/// gominimal/inbox#1054: a host-address create that finds the daemon in
/// another cgroup than the one its fact was read in re-reads the fact
/// itself, so a create in the second after `min finalize-install` placed
/// the daemon does not wait for the cgroup watch's next poll. The move is
/// recorded, so the next create in the same cgroup answers as stored.
#[expect(
    clippy::await_holding_lock,
    reason = "the fact is process-global, so the guard must span the awaited \
              creates it is set for"
)]
#[tokio::test]
async fn a_host_address_create_after_a_move_re_reads_the_classifier_fact() {
    use crate::net::classifier::{Cause, Decision, Reading};
    let _fact_window = crate::box_runtime::PROBE_TEST_MUTEX
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let (_state, _cache, mngr) = manager().await;
    let capture = crate::test_harness::captured_log();
    let (tree, root, mountinfo) = stand_in_classifier_tree();
    let _reset = ResetClassifierStandins(Some(tree), None);
    *CREATE_CLASSIFIER_TREE_STANDIN
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some((root, mountinfo));
    crate::box_runtime::install_classifier_reading_standin(Reading::Refused(Vec::new()));
    let host_ip = |name: &str| {
        let mut config = sample_config();
        config.name = Some(name.to_string());
        config.network = boxes::NetworkMode::HostNet;
        config.policy = boxes::BoxPolicy::new(Some(boxes::EgressPolicy::deny_all()), None);
        config
    };
    // The daemon read the host outside its leaf, before the install, and
    // the install has since placed it.
    crate::box_runtime::set_fact_cgroup(Some("/user.slice/user-1000.slice".to_string())).await;
    crate::box_runtime::set_host_ip_enforcement_fact(&Decision::undecidable(
        Cause::StepNotInstalled,
    ));
    *CREATE_OWN_CGROUP_STANDIN
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some("/minimald.slice/daemon".to_string());
    mngr.create_session(host_ip("moved"), None)
        .await
        .expect("a deny-all host-address box is created");
    let fact = crate::box_runtime::host_ip_enforcement_fact();
    assert!(
        fact.can_decide_per_box() && fact.cause.is_none(),
        "the create re-read the host after the move"
    );
    assert_eq!(
        crate::box_runtime::fact_cgroup().await.as_deref(),
        Some("/minimald.slice/daemon"),
        "the create recorded the cgroup it re-read in"
    );
    let logged = capture.contents();
    assert!(
        logged.contains("host-address create re-read the classifier fact because the daemon")
            && logged.contains("a host-address create"),
        "the create says it re-read because the daemon moved:\n{logged}"
    );

    // No move since: the next create answers as stored.
    crate::box_runtime::set_host_ip_enforcement_fact(&Decision::undecidable(
        Cause::StepNotInstalled,
    ));
    mngr.create_session(host_ip("not-moved"), None)
        .await
        .expect("a create over a stored cause is not refused at create");
    assert_eq!(
        crate::box_runtime::host_ip_enforcement_fact().cause,
        Some(Cause::StepNotInstalled),
        "a create in the cgroup the fact was read in does not re-read"
    );
}

/// The directory of box `id` and its workspace, through a store over
/// `state_dir`, with the workspace made when the box has none yet.
async fn box_dir_and_tree(
    state_dir: &std::path::Path,
    id: BoxId,
) -> (boxes::store::BoxDir, std::path::PathBuf) {
    use boxes::store::BoxObject as _;

    let store = crate::store::Store::init(daemon_abs(state_dir))
        .await
        .unwrap();
    let handle = store
        .find(RecordPredicate::Id(id))
        .await
        .unwrap()
        .expect("the record is retained");
    let object = handle.object().await.unwrap();
    let tree = object
        .workspace_path()
        .as_utf8_path()
        .as_std_path()
        .to_path_buf();
    std::fs::create_dir_all(&tree).unwrap();
    (object.dir(), tree)
}

/// Writes `len` bytes of data to `name` in the workspace of box `id`.
async fn write_box_file(state_dir: &std::path::Path, id: BoxId, name: &str, len: usize) {
    let (_, tree) = box_dir_and_tree(state_dir, id).await;
    std::fs::write(tree.join(name), vec![7u8; len]).unwrap();
}

/// BOX-001, BCLI-030: a prune preview and a reap report a box of a project
/// type with the built-in root its stored spec names, as a listing does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_preview_and_reap_report_a_project_types_root() {
    use boxes::core::record::{RecordState, StopEnding};

    let (state, _cache, mngr) = manager().await;
    let spec = serde_json_lenient::json!({
        "v": 0,
        "entry": "net",
        "box": {"type": "netsess"},
        "type": {"root": "session"},
        "io": {"pty_enabled": true},
        "install": {"packages": []},
        "network": {"mode": "host_ip"},
    });
    let id = mngr
        .create_box_with_spec(rooted_config("netbox", "/p"), Some(spec), None, None)
        .await
        .unwrap();
    set_record_state(
        state.path(),
        id,
        RecordState::Stopped(StopEnding::AtDaemonStart),
    )
    .await;

    let preview = mngr.preview_prune(None, None, true).await.unwrap();
    let entry = preview
        .matched
        .iter()
        .find(|entry| entry.record.box_id == id)
        .expect("the stopped box is a prune candidate");
    assert_eq!(entry.record.box_type.as_deref(), Some("netsess"));
    assert_eq!(entry.record.type_root.as_deref(), Some("session"));

    let reply = mngr
        .reap_box(id, false)
        .await
        .expect("the stopped box is reaped");
    assert_eq!(reply.reaped.box_type.as_deref(), Some("netsess"));
    assert_eq!(reply.reaped.type_root.as_deref(), Some("session"));
}

/// BOX-021: a prune preview lists every stopped or exited box the
/// selectors match, in box id order, each with the disk a reap of it
/// frees. A running or pending box is not listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_dry_run_lists_matches_with_disk() {
    use boxes::core::record::{ExitEnding, RecordState, StopEnding};

    let log = crate::test_harness::captured_log();
    let (state, _cache, mngr) = manager().await;
    let running = create_active_box_with(&mngr, rooted_config("running", "/p")).await;
    let stopped = create_active_box_with(&mngr, rooted_config("stopped", "/p")).await;
    let exited = create_active_box_with(&mngr, rooted_config("exited", "/p")).await;
    let pending = mngr
        .create_session(rooted_config("pending", "/p"), None)
        .await
        .unwrap();
    set_record_state(
        state.path(),
        stopped,
        RecordState::Stopped(StopEnding::AtDaemonStart),
    )
    .await;
    set_record_state(state.path(), exited, RecordState::Exited(ExitEnding::Oom)).await;
    let mib = 1024 * 1024;
    write_box_file(state.path(), stopped, "big.bin", 4 * mib).await;
    write_box_file(state.path(), exited, "small.bin", 64 * 1024).await;

    let preview = mngr.preview_prune(None, None, true).await.unwrap();
    let mut expected = vec![stopped, exited];
    expected.sort();
    let listed: Vec<_> = preview
        .matched
        .iter()
        .map(|entry| entry.record.box_id)
        .collect();
    assert_eq!(
        listed, expected,
        "the ended boxes, never {running} or {pending}"
    );
    for entry in &preview.matched {
        let (dir, _) = box_dir_and_tree(state.path(), entry.record.box_id).await;
        assert_eq!(
            entry.disk_bytes,
            Some(dir.disk_bytes().unwrap()),
            "the figure is what a reap of the box directory frees"
        );
    }
    let disk_of = |id| {
        preview
            .matched
            .iter()
            .find(|entry| entry.record.box_id == id)
            .and_then(|entry| entry.disk_bytes)
            .unwrap()
    };
    assert!(disk_of(stopped) >= 4 * mib as u64, "{}", disk_of(stopped));
    assert!(disk_of(exited) >= 64 * 1024, "{}", disk_of(exited));
    assert!(disk_of(exited) < disk_of(stopped));
    let state_of = |id| {
        preview
            .matched
            .iter()
            .find(|entry| entry.record.box_id == id)
            .map(|entry| entry.record.state.clone())
    };
    assert_eq!(state_of(stopped).as_deref(), Some("stopped"));
    assert_eq!(state_of(exited).as_deref(), Some("exited"));

    // The parent selector narrows the preview as it narrows a prune.
    let preview = mngr.preview_prune(None, Some(running), true).await.unwrap();
    assert!(preview.matched.is_empty(), "{preview:?}");

    let logged = log.contents();
    assert!(
        logged.contains("previewed a prune: no box was reaped"),
        "{logged}"
    );
}

/// BOX-021: a prune preview reaps none of the boxes it lists. Each
/// record and its directory stay, and a later prune reaps them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_dry_run_reaps_none() {
    use boxes::core::record::{RecordState, StopEnding};

    let log = crate::test_harness::captured_log();
    let (state, _cache, mngr) = manager().await;
    let running = create_active_box_with(&mngr, rooted_config("running", "/p")).await;
    let stopped = create_active_box_with(&mngr, rooted_config("stopped", "/p")).await;
    set_record_state(
        state.path(),
        stopped,
        RecordState::Stopped(StopEnding::AtDaemonStart),
    )
    .await;
    write_box_file(state.path(), stopped, "kept.bin", 64 * 1024).await;
    let (dir, tree) = box_dir_and_tree(state.path(), stopped).await;
    let before = dir.disk_bytes().unwrap();

    let mut listed_before: Vec<_> = mngr
        .list_boxes(None)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| (entry.box_id, entry.state))
        .collect();
    listed_before.sort();
    for _ in 0..2 {
        let preview = mngr.preview_prune(None, None, true).await.unwrap();
        assert_eq!(preview.matched.len(), 1, "{preview:?}");
    }
    let mut listed_after: Vec<_> = mngr
        .list_boxes(None)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| (entry.box_id, entry.state))
        .collect();
    listed_after.sort();
    assert_eq!(listed_after, listed_before, "the preview changes no record");
    assert!(dir.is_retained(), "the previewed box is retained");
    assert!(tree.join("kept.bin").exists(), "its files are on disk");
    assert_eq!(dir.disk_bytes().unwrap(), before);
    let logged = log.contents();
    assert!(
        !logged
            .lines()
            .any(|line| line.contains("reaped a box") && line.contains(&stopped.to_string())),
        "no reap ran:\n{logged}"
    );

    let reply = mngr.prune_boxes(None, None, true).await.unwrap();
    let reaped: Vec<_> = reply.reaped.iter().map(|entry| entry.box_id).collect();
    assert_eq!(reaped, vec![stopped]);
    assert!(!dir.is_retained());
    assert_eq!(
        mngr.show_box(running).await.unwrap().unwrap().record.state,
        "running"
    );
}

/// BOX-021: for each set of selectors, a prune preview lists exactly the
/// boxes a prune with the same selectors then reaps.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prune_dry_run_matches_what_prune_reaps() {
    use boxes::core::record::{ExitEnding, RecordState, StopEnding};

    let (state, _cache, mngr) = manager().await;
    let running = create_active_box_with(&mngr, rooted_config("running", "/p")).await;
    let child_stopped = create_active_box_with(&mngr, rooted_config("child-a", "/p")).await;
    let child_exited = create_active_box_with(&mngr, rooted_config("child-b", "/p")).await;
    let running_child = create_active_box_with(&mngr, rooted_config("child-c", "/p")).await;
    let orphan = create_active_box_with(&mngr, rooted_config("orphan", "/p")).await;
    let recent = create_active_box_with(&mngr, rooted_config("recent", "/p")).await;
    let no_exit = create_active_box_with(&mngr, rooted_config("no-exit", "/p")).await;
    for id in [child_stopped, child_exited, running_child] {
        edit_record(state.path(), id, |record| record.parent = Some(running)).await;
    }
    let stopped = RecordState::Stopped(StopEnding::AtDaemonStart);
    for id in [child_stopped, orphan, recent, no_exit] {
        set_record_state(state.path(), id, stopped).await;
    }
    set_record_state(
        state.path(),
        child_exited,
        RecordState::Exited(ExitEnding::Oom),
    )
    .await;
    let day = std::time::Duration::from_secs(24 * 60 * 60);
    let now = std::time::SystemTime::now();
    write_exited_event(state.path(), orphan, now).await;
    write_exited_event(state.path(), recent, now + day + day / 2).await;
    write_exited_event(state.path(), child_stopped, now).await;

    let later = now + 2 * day;
    // Each step previews and then prunes with the same selectors, over
    // what the steps before it left.
    let steps: [(
        Option<std::time::Duration>,
        Option<BoxId>,
        std::time::SystemTime,
    ); 4] = [
        (Some(day), None, now),
        (Some(day), Some(running), later),
        (None, Some(running), later),
        (Some(day), None, later),
    ];
    let mut reaped_any = 0;
    for (older_than, parent, at) in steps {
        let preview = mngr
            .preview_prune_at(older_than, parent, true, at)
            .await
            .unwrap();
        let listed: Vec<_> = preview
            .matched
            .iter()
            .map(|entry| entry.record.clone())
            .collect();
        let reply = mngr
            .prune_boxes_at(older_than, parent, true, at)
            .await
            .unwrap();
        assert!(reply.failed.is_empty(), "{:?}", reply.failed);
        assert_eq!(
            listed, reply.reaped,
            "the preview with {older_than:?} {parent:?} lists what the prune reaps"
        );
        reaped_any += reply.reaped.len();
    }
    assert_eq!(reaped_any, 3, "the steps reap child-a, child-b and orphan");

    let preview = mngr.preview_prune(None, None, true).await.unwrap();
    let mut listed: Vec<_> = preview
        .matched
        .iter()
        .map(|entry| entry.record.box_id)
        .collect();
    listed.sort();
    let mut expected = vec![recent, no_exit];
    expected.sort();
    assert_eq!(listed, expected);
    let reply = mngr.prune_boxes(None, None, true).await.unwrap();
    let mut reaped: Vec<_> = reply.reaped.iter().map(|entry| entry.box_id).collect();
    reaped.sort();
    assert_eq!(reaped, expected);
}

/// BOX-159: a read of a stopped or exited box returns the disk a reap of
/// it frees, the same figure a prune preview lists. A running box has no
/// figure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn show_reports_disk_a_reap_frees() {
    use boxes::core::record::{ExitEnding, RecordState, StopEnding};

    let log = crate::test_harness::captured_log();
    let (state, cache, mngr) = manager().await;
    let stopped = create_active_box_with(&mngr, rooted_config("stopped", "/p")).await;
    let exited = create_active_box_with(&mngr, rooted_config("exited", "/p")).await;
    let running = create_active_box_with(&mngr, rooted_config("running", "/p")).await;
    let shown = mngr.show_box(running).await.unwrap().unwrap();
    assert_eq!(shown.record.state, "running");
    assert_eq!(shown.disk_bytes, None, "a running box has no figure");
    drop(mngr);

    set_record_state(
        state.path(),
        stopped,
        RecordState::Stopped(StopEnding::ExitedFirst { exit_code: 0 }),
    )
    .await;
    set_record_state(
        state.path(),
        exited,
        RecordState::Exited(ExitEnding::Exit { exit_code: 1 }),
    )
    .await;
    write_box_file(state.path(), stopped, "data.bin", 1024 * 1024).await;
    let mngr = manager_over(state.path(), cache.path()).await;

    let preview = mngr.preview_prune(None, None, true).await.unwrap();
    for id in [stopped, exited] {
        let shown = mngr.show_box(id).await.unwrap().unwrap();
        let (dir, _) = box_dir_and_tree(state.path(), id).await;
        assert_eq!(shown.disk_bytes, Some(dir.disk_bytes().unwrap()));
        let listed = preview
            .matched
            .iter()
            .find(|entry| entry.record.box_id == id)
            .expect("the preview lists the box");
        assert_eq!(
            shown.disk_bytes, listed.disk_bytes,
            "show and the preview give the same figure"
        );
    }
    let stopped_disk = mngr
        .show_box(stopped)
        .await
        .unwrap()
        .unwrap()
        .disk_bytes
        .unwrap();
    assert!(stopped_disk >= 1024 * 1024, "{stopped_disk}");

    // The reap frees the whole directory the figure counts.
    let (dir, _) = box_dir_and_tree(state.path(), stopped).await;
    mngr.reap_box(stopped, false).await.unwrap();
    assert_eq!(
        dir.disk_bytes().unwrap_err().kind(),
        ErrorKind::NotFound,
        "nothing the figure counted is left"
    );
    assert_eq!(mngr.show_box(stopped).await.unwrap(), None);

    let logged = log.contents();
    assert!(logged.contains("read a box record"), "{logged}");
}

/// The client trace the request in the tests below adopts.
#[cfg(target_os = "linux")]
const CLIENT_TRACE: &str = "0af7651916cd43dd8448eb211c80319c";

/// An `rpc` span that adopted a client's `TRACEPARENT`, as the RPC handler's
/// does: the request a test makes a hand-over or a publish move from.
#[cfg(target_os = "linux")]
fn request_span() -> tracing::Span {
    let request = tracing::info_span!(
        "rpc",
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
    );
    let traceparent = format!("00-{CLIENT_TRACE}-b7ad6b7169203331-01");
    let ctx = minimald_rpc::trace::TraceContext::parse_traceparent(&traceparent);
    crate::exec::adopt_trace(&request, ctx);
    request
}

/// The one span named `name` whose `field` is `value`, once a task the
/// test does not await has opened it.
#[cfg(target_os = "linux")]
async fn logged(
    log: &crate::test_harness::SpanLog,
    name: &str,
    field: &str,
    value: &str,
) -> crate::test_harness::LoggedSpan {
    let turn = std::time::Duration::from_millis(10);
    for _ in 0..500 {
        if !log.find(name, field, value).is_empty() {
            break;
        }
        tokio::time::sleep(turn).await;
    }
    log.one(name, field, value)
}

/// The one span named `name`.
#[cfg(target_os = "linux")]
fn only(log: &crate::test_harness::SpanLog, name: &str) -> crate::test_harness::LoggedSpan {
    let mut found = log.spans();
    found.retain(|s| s.name == name);
    assert_eq!(found.len(), 1, "{name}: {found:?}");
    found.remove(0)
}

/// Two boxes publish port 8080 at `node`. `first` published it first and
/// holds it until its next publish drops the port, which hands the port to
/// `second` (NET-129).
#[cfg(target_os = "linux")]
fn hand_over_8080(mngr: &BoxManagerHandle, node: std::net::Ipv4Addr, first: BoxId, second: BoxId) {
    let ports = std::collections::BTreeSet::from([8080u16]);
    let registry = mngr.hostnames();
    let mut registry = registry.write().expect("registry lock");
    for (box_id, name) in [(first, "first"), (second, "second")] {
        registry.publish_own_address(box_id, name, node, ports.clone());
        registry.register_own_ip(box_id, name, ports.clone());
    }
    assert!(registry.holds_shared_port(first, node, 8080));
    let ports = std::collections::BTreeSet::from([9090u16]);
    registry.publish_own_address(first, "first", node, ports);
    assert!(registry.holds_shared_port(second, node, 8080));
}

/// TEL-030, TEL-022: the manager's lifetime loops run under its root, and
/// the work the daemon does by itself joins the root's trace: the boot
/// resume, sent from no span as `Server::run` sends it, and a hand-over no
/// request made. Each was a root of its own, a stray trace in every
/// telemetry-on lab run (`sessions.hand_overs`, `sessions.publish_moves`,
/// `sessions.manager.message` ResumeActive; lab job 01958).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_managers_own_work_runs_in_its_root_trace() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let log = crate::test_harness::SpanLog::default();
    let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
    let (_state, _cache, mngr) = manager().await;

    let root = only(&log, "sessions.manager");
    assert!(
        root.parent.is_none(),
        "the manager's span is a root: {root:?}"
    );
    let root_trace = root.field("trace_id").expect("the root's ids");
    let root_span = root.field("span_id").expect("the root's ids");
    for name in ["sessions.hand_overs", "sessions.publish_moves"] {
        let found = only(&log, name);
        let parent = log.parent_of(&found).expect("a loop's parent");
        assert_eq!(parent.name, "sessions.manager", "{name}");
    }

    assert_eq!(mngr.resume_active_boxes().await.unwrap(), 0);
    let resume = log.one("sessions.manager.message", "kind", "ResumeActive");
    assert_eq!(resume.field("trace_id"), Some(root_trace));
    assert_eq!(resume.field("parent_span_id"), Some(root_span));

    let node = std::net::Ipv4Addr::new(127, 0, 64, 200);
    hand_over_8080(&mngr, node, BoxId::mint(), BoxId::mint());
    let hand_over = logged(&log, "sessions.hand_over", "port", "8080").await;
    assert_eq!(hand_over.field("trace_id"), Some(root_trace));
    assert_eq!(hand_over.field("parent_span_id"), Some(root_span));
}

/// TEL-030: the manager's root closes when its mainloop ends, and so do
/// the hand-over and publish-move loops under it. A loop that outlived the
/// mainloop held the root open until the runtime's drop, so a daemon whose
/// drop came after its last flush never exported the root, and the boot
/// work in its trace read as orphans instead of joined spans.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_managers_root_closes_when_its_mainloop_ends() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let log = crate::test_harness::SpanLog::default();
    let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
    let (_state, _cache, mngr) = manager().await;
    assert_eq!(mngr.resume_active_boxes().await.unwrap(), 0);
    assert!(!only(&log, "sessions.manager").closed, "open while serving");

    // The last handle gone, the mainloop's receiver ends.
    drop(mngr);
    let names = [
        "sessions.manager",
        "sessions.hand_overs",
        "sessions.publish_moves",
    ];
    let turn = std::time::Duration::from_millis(10);
    for _ in 0..500 {
        if names.iter().all(|name| only(&log, name).closed) {
            break;
        }
        tokio::time::sleep(turn).await;
    }
    for name in names {
        let span = only(&log, name);
        assert!(span.closed, "{name} outlives the mainloop: {span:?}");
    }
}

/// TEL-022: a hand-over and a publish move are handled in the trace of the
/// request that made them, as children of its span, and the manager
/// messages their handling sends are children of theirs: not in the
/// manager's lifetime trace, and not in a trace of their own.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_hand_over_and_a_publish_move_join_the_requests_trace() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let log = crate::test_harness::SpanLog::default();
    let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
    let (_state, _cache, mngr) = manager().await;
    let request = request_span();
    let rpc = log.one("rpc", "trace_id", CLIENT_TRACE);

    let node = std::net::Ipv4Addr::new(127, 0, 64, 200);
    let (first, second) = (BoxId::mint(), BoxId::mint());
    request.in_scope(|| hand_over_8080(&mngr, node, first, second));
    let hand_over = logged(&log, "sessions.hand_over", "port", "8080").await;
    assert_eq!(hand_over.field("trace_id"), Some(CLIENT_TRACE));
    assert_eq!(hand_over.field("parent_span_id"), rpc.field("span_id"));
    assert!(
        hand_over.parent.is_none(),
        "the hand-over's span is not held under the loop's: {hand_over:?}"
    );
    let lookup = logged(&log, "sessions.manager.message", "kind", "GetSession").await;
    assert_eq!(lookup.field("trace_id"), Some(CLIENT_TRACE));
    assert_eq!(lookup.field("parent_span_id"), hand_over.field("span_id"));

    let mover = BoxId::mint();
    let to = std::net::Ipv4Addr::new(127, 0, 64, 201);
    let from = std::net::Ipv4Addr::LOCALHOST;
    {
        let registry = mngr.hostnames();
        let mut registry = registry.write().expect("registry lock");
        let ports = std::collections::BTreeSet::from([7070u16]);
        registry.publish_own_address(mover, "mover", to, ports);
        let moved = request.in_scope(|| registry.hand_over_moved_publish(mover, from));
        assert_eq!(moved.len(), 1, "{moved:?}");
    }
    let moved = logged(&log, "sessions.publish_move", "trace_id", CLIENT_TRACE).await;
    assert_eq!(moved.field("parent_span_id"), rpc.field("span_id"));
    let lookup = logged(&log, "sessions.manager.message", "kind", "GetRunning").await;
    assert_eq!(lookup.field("trace_id"), Some(CLIENT_TRACE));
    assert_eq!(lookup.field("parent_span_id"), moved.field("span_id"));
}

/// A task spec whose `[secrets]` table holds `secrets`, as the client
/// expands it (BOX-071).
fn spec_with_secrets(entry: &str, secrets: serde_json_lenient::Value) -> serde_json_lenient::Value {
    let mut spec = task_spec(entry, None);
    spec.as_object_mut()
        .expect("a spec is an object")
        .insert("secrets".to_string(), secrets);
    spec
}

/// A brokered secret, as `[secrets.<name>] source = "broker"` expands.
fn broker_secret() -> serde_json_lenient::Value {
    serde_json_lenient::json!({ "source": "broker", "scopes": ["github:repo"] })
}

/// A store reference with the `authorities` and `inject` expansion written
/// into it (BOX-071, BOX-141).
fn store_secret() -> serde_json_lenient::Value {
    serde_json_lenient::json!({
        "source": "store",
        "store": "keychain",
        "id": "npm-token",
        "authorities": ["registry.npmjs.org"],
        "inject": { "header": "Authorization", "format": "Bearer {}" },
    })
}

/// BOX-081: on a host with no identity plane, a create whose spec carries
/// a `source = "broker"` secret is refused with exit 5 and the
/// `gatehouse_unenrolled_node` code when no node-local proxy serves the
/// box. The refusal files no record, and the daemon log names the
/// refused secret. The host is never enrolled here, so the enumeration
/// covers the other two facts: whether a proxy serves the box, and
/// whether the spec carries a brokered secret, a store reference or none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_secret_unenrolled_exit5() {
    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;

    const ROOT_PEM: &str = "-----BEGIN CERTIFICATE-----\nUk9PVA==\n-----END CERTIFICATE-----\n";
    // The secret names are unique to this test, so the log lines it counts
    // are its own when tests share one subscriber (libtest).
    let gh = || serde_json_lenient::json!({ "x5-gh": broker_secret() });
    let cases = [
        // (secrets, the create's root certificate, the refused secrets)
        (gh(), None, vec!["x5-gh"]),
        (
            serde_json_lenient::json!({ "x5-gh": broker_secret(), "npm": store_secret() }),
            None,
            vec!["x5-gh"],
        ),
        (gh(), Some(ROOT_PEM), vec![]),
        (
            serde_json_lenient::json!({ "npm": store_secret() }),
            None,
            vec![],
        ),
        (
            serde_json_lenient::json!({ "npm": store_secret() }),
            Some(ROOT_PEM),
            vec![],
        ),
        (serde_json_lenient::json!({}), None, vec![]),
        (serde_json_lenient::json!({}), Some(ROOT_PEM), vec![]),
        // A certificate that is not one well-formed block does not count
        // as the proxy's, so the brokered secret is still refused.
        (gh(), Some(""), vec!["x5-gh"]),
        (gh(), Some("not a certificate"), vec!["x5-gh"]),
        // A node-local proxy serves only a GitHub grant, so a brokered
        // secret with no `github:` scope is refused beside it.
        (
            serde_json_lenient::json!({ "x5-aws": broker_secret_aws() }),
            Some(ROOT_PEM),
            vec!["x5-aws"],
        ),
        (
            serde_json_lenient::json!({ "x5-gh": broker_secret(), "x5-aws": broker_secret_aws() }),
            Some(ROOT_PEM),
            vec!["x5-aws"],
        ),
        (
            serde_json_lenient::json!({ "x5-aws": broker_secret_aws() }),
            None,
            vec!["x5-aws"],
        ),
    ];
    let expected_lines = cases.iter().filter(|(_, _, r)| !r.is_empty()).count();
    for (n, (secrets, certificate, refused)) in cases.into_iter().enumerate() {
        let entry = format!("case-{n}");
        let mut config = unnamed_config();
        config.root_certificate = certificate.map(str::to_string);
        let before = mngr.list_boxes(None).await.unwrap().len();
        let created = mngr
            .create_box_with_spec(config, Some(spec_with_secrets(&entry, secrets)), None, None)
            .await;
        if refused.is_empty() {
            let id = created.unwrap_or_else(|e| panic!("{entry} is created: {e}"));
            let filed = mngr.get_record(BoxKeyPredicate::Id(id)).await.unwrap();
            assert!(filed.is_some(), "{entry} files its record");
            continue;
        }
        let err = created.expect_err("a brokered secret nothing serves is refused");
        let refusal = unenrolled_refusal(&err).expect("the error is the un-enrolled refusal");
        assert_eq!(refusal.exit_code(), 5, "{entry}");
        assert_eq!(
            refusal
                .refusals
                .iter()
                .map(|r| r.code())
                .collect::<Vec<_>>(),
            vec![Some(boxes::core::bep::GATEHOUSE_UNENROLLED_NODE)],
            "{entry}"
        );
        let text = err.to_string();
        for name in ["x5-gh", "x5-aws"] {
            assert_eq!(
                text.contains(name),
                refused.contains(&name),
                "{entry}: the refusal names only the refused secrets: {text}"
            );
        }
        assert!(
            !text.contains("npm"),
            "the refusal does not name a store reference: {text}"
        );
        assert_eq!(
            mngr.list_boxes(None).await.unwrap().len(),
            before,
            "{entry}: a refused create files no record"
        );
    }

    let logged = log.contents();
    let refusals: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("the spec carries a brokered secret"))
        .filter(|line| line.contains("x5-"))
        .collect();
    assert_eq!(
        refusals.len(),
        expected_lines,
        "one log line per refusal:\n{logged}"
    );
    for line in refusals {
        assert!(
            line.contains("\"x5-gh\"") || line.contains("\"x5-aws\""),
            "the log names the secret: {line}"
        );
        assert!(
            line.contains("gatehouse_unenrolled_node"),
            "the log names the code: {line}"
        );
        assert!(line.contains("exit_code=5"), "{line}");
        assert!(line.contains("identity=\"none\""), "{line}");
    }
}

/// Publishes an identity whose root certificate is `root`, where the
/// manager over `state` reads the node-local proxy's identity.
fn publish_root(state: &std::path::Path, root: &str) {
    bep::publish::Identity {
        root_certificate: Some(root.to_owned()),
        ..Default::default()
    }
    .publish(&published_identity_path(state))
    .unwrap();
}

/// Creates a task box whose spec carries one GitHub grant, with
/// `certificate` as the create's root certificate.
async fn create_with_grant(
    mngr: &BoxManagerHandle,
    entry: &str,
    certificate: &str,
) -> Result<BoxId, std::io::Error> {
    let mut config = unnamed_config();
    config.root_certificate = Some(certificate.to_owned());
    let secrets = serde_json_lenient::json!({ "gh": broker_secret() });
    mngr.create_box_with_spec(config, Some(spec_with_secrets(entry, secrets)), None, None)
        .await
}

// D3279, BOX-081: where the daemon reads the proxy's published identity, a
// well-formed certificate that is not its root does not count as the
// proxy's. The GitHub grant is refused with exit 5 and
// `gatehouse_unenrolled_node`, and no record is filed. The published root
// passes, also in another PEM line layout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_refuses_a_root_certificate_that_is_not_the_published_root() {
    let (state, _cache, mngr) = manager().await;
    const PUBLISHED: &str = "-----BEGIN CERTIFICATE-----\nUk9PVA==\n-----END CERTIFICATE-----\n";
    const MADE_UP: &str = "-----BEGIN CERTIFICATE-----\nRkFLRQ==\n-----END CERTIFICATE-----\n";
    publish_root(state.path(), PUBLISHED);

    let err = create_with_grant(&mngr, "made-up", MADE_UP)
        .await
        .expect_err("a certificate that is not the published root is refused");
    let refusal = unenrolled_refusal(&err).expect("the error is the un-enrolled refusal");
    assert_eq!(refusal.exit_code(), 5);
    assert_eq!(
        refusal
            .refusals
            .iter()
            .map(|r| r.code())
            .collect::<Vec<_>>(),
        vec![Some(boxes::core::bep::GATEHOUSE_UNENROLLED_NODE)]
    );
    assert!(
        mngr.list_boxes(None).await.unwrap().is_empty(),
        "a refused create files no record"
    );

    let id = create_with_grant(&mngr, "published", PUBLISHED)
        .await
        .expect("the published root passes");
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_some()
    );
    let id = create_with_grant(
        &mngr,
        "reflowed",
        "-----BEGIN CERTIFICATE-----\r\nUk9P\r\nVA==\r\n-----END CERTIFICATE-----",
    )
    .await
    .expect("the published root passes in another line layout");
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_some()
    );
}

// D3279, BOX-081: an identity file that is there but that the daemon cannot
// use does not make the check advisory. One with no root certificate names no
// root, and one that is not JSON names nothing. No certificate counts as the
// proxy's root, the GitHub grant is refused with exit 5 and
// `gatehouse_unenrolled_node`, and no record is filed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_refuses_a_root_certificate_when_the_published_identity_is_unusable() {
    const MADE_UP: &str = "-----BEGIN CERTIFICATE-----\nRkFLRQ==\n-----END CERTIFICATE-----\n";
    for damaged in [false, true] {
        let (state, _cache, mngr) = manager().await;
        let path = published_identity_path(state.path());
        bep::publish::Identity::default().publish(&path).unwrap();
        if damaged {
            std::fs::write(&path, "not json").unwrap();
        }
        let err = create_with_grant(&mngr, "made-up", MADE_UP)
            .await
            .expect_err("an unusable published identity refuses the create");
        let refusal = unenrolled_refusal(&err).expect("the error is the un-enrolled refusal");
        assert_eq!(refusal.exit_code(), 5, "damaged: {damaged}");
        assert_eq!(
            refusal
                .refusals
                .iter()
                .map(|r| r.code())
                .collect::<Vec<_>>(),
            vec![Some(boxes::core::bep::GATEHOUSE_UNENROLLED_NODE)],
            "damaged: {damaged}"
        );
        assert!(
            mngr.list_boxes(None).await.unwrap().is_empty(),
            "damaged: {damaged}: a refused create files no record"
        );
    }
}

// D3279, BOX-081: with no published identity file, the daemon cannot
// compare. The check stays advisory: any well-formed certificate passes, and
// a malformed one is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_without_a_published_identity_checks_only_the_certificate_shape() {
    const MADE_UP: &str = "-----BEGIN CERTIFICATE-----\nRkFLRQ==\n-----END CERTIFICATE-----\n";
    let (_state, _cache, mngr) = manager().await;
    let id = create_with_grant(&mngr, "made-up", MADE_UP)
        .await
        .unwrap_or_else(|e| panic!("a well-formed certificate passes: {e}"));
    assert!(
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .is_some()
    );
    let err = create_with_grant(&mngr, "malformed", "not a certificate")
        .await
        .expect_err("a malformed certificate is refused");
    assert_eq!(
        unenrolled_refusal(&err)
            .expect("the error is the un-enrolled refusal")
            .exit_code(),
        5
    );
}

// BCLI-021, BCLI-078: the daemon gets a spec from any entry, and not the
// minimal.toml table that set its `secrets`. Its refusal of a task entry's
// GitHub grant names the entry's secrets, and no `[defaults.session.secrets]`.
#[test]
fn unenrolled_refusal_of_a_task_entry_names_no_session_table() {
    let spec = spec_with_secrets(
        "ci",
        serde_json_lenient::json!({ "GH_TOKEN": broker_secret() }),
    );
    let (refusal, grants) =
        unenrolled_broker_refusal(&spec, false).expect("a GitHub grant nothing serves is refused");
    assert_eq!(grants, vec!["GH_TOKEN"]);
    let text = refusal.to_string();
    assert!(!text.contains("[defaults.session.secrets]"), "{text}");
    assert!(
        text.ends_with(
            "To create the box without the grant, remove GH_TOKEN from the secrets of \
             this box's entry in minimal.toml."
        ),
        "{text}"
    );
    assert_eq!(
        refusal.refusals[0].next_step().as_deref(),
        Some(
            "to create the box without the grant, remove GH_TOKEN from the secrets of \
             this box's entry in minimal.toml"
        )
    );
}

/// A brokered secret with no `github:` scope.
fn broker_secret_aws() -> serde_json_lenient::Value {
    serde_json_lenient::json!({ "source": "broker", "scopes": ["aws:s3"] })
}

/// BOX-081 over the socket: the create reply carries the refusal's text,
/// and the daemon files no record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broker_secret_unenrolled_exit5_reply_over_socket() {
    use crate::test_harness::{TestServer, create_session_req};
    use minimald_rpc::{CreateSession, CreateSessionReply};

    let server = TestServer::new().await;
    let mut client = server.connect().await;
    let mut req = create_session_req("brokered", "/uwu");
    req.config.name = None;
    req.spec = Some(spec_with_secrets(
        "brokered",
        serde_json_lenient::json!({ "gh": broker_secret() }),
    ));
    match client.call::<CreateSession>(&req).await {
        CreateSessionReply::Err { error, .. } => {
            assert!(error.contains("gh"), "{error}");
            assert!(
                error.contains("no Box Egress Proxy serves boxes on this machine"),
                "{error}"
            );
        }
        CreateSessionReply::Ok(reply) => panic!("the create is refused, not {reply:?}"),
    }
    let mngr = server.state.box_manager().await;
    assert!(mngr.list_boxes(None).await.unwrap().is_empty());
}

/// BOX-141: on a host with no identity plane, a `source = "store"`
/// reference, with its `authorities` and `inject` expansion, passes through
/// to the daemon unchanged: the box is created and its stored spec holds
/// the reference key for key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_secret_passed_through_unenrolled() {
    let (_state, _cache, mngr) = manager().await;
    let spec = spec_with_secrets(
        "stored",
        serde_json_lenient::json!({ "npm": store_secret() }),
    );
    let id = mngr
        .create_box_with_spec(unnamed_config(), Some(spec.clone()), None, None)
        .await
        .expect("a store reference creates its box");

    let spec_path = mngr.box_events(id).await.unwrap().object.spec_path();
    let bytes = std::fs::read(spec_path.as_utf8_path()).expect("the spec is stored");
    let stored: serde_json_lenient::Value =
        serde_json_lenient::from_slice(&bytes).expect("the stored spec is JSON");
    assert_eq!(stored["secrets"]["npm"], store_secret());
    assert_eq!(stored, spec, "the stored spec is the spec the create sent");
    let shown = mngr
        .show_box(id)
        .await
        .unwrap()
        .expect("the box is retained");
    assert_eq!(shown.identity, minimald_rpc::BoxIdentity::None);
}

/// BOX-140: on a host with no identity plane, every operation on a box
/// runs over the local socket, which only its owner can open: creation,
/// listing and reading the record, exec, rename, stop, reading the events
/// and a stopped box's files, resume, restart, reaping and pruning. The
/// record reports the identity none, and no file named `identity.sock` is
/// in the box.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unenrolled_operations_over_file_mode_trust() {
    use crate::test_harness::{TestServer, connect_uds};
    use minimald_rpc::exec::{ExecMode, ExecRequest, ExecSpec};
    use minimald_rpc::{
        Errorable, PruneBoxes, PruneBoxesRequest, ReadEventsUpdate, ReapBox, ReapBoxRequest,
        RenameSession, RenameSessionRequest, RenameSessionResponse, RestartBox, RestartBoxRequest,
        RestartBoxResponse, ShowBox, ShowBoxRequest, StopBox, StopBoxRequest,
    };
    use std::os::unix::fs::PermissionsExt as _;

    let server = TestServer::new().await;
    // The daemon's local socket, open to its owner alone: the file mode is
    // the only trust the un-enrolled host has.
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("minimald.sock");
    server.listen_on_uds(&sock).await;
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut client = connect_uds(&sock).await;

    let stop = |id: BoxId| StopBoxRequest { id, force: true };
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.lifetime = mfile::spec::Lifetime::UntilStopped;
    spec.pty_enabled = true;
    let spec = serde_json_lenient::to_value(&spec).expect("a spec serializes");

    // Creation, listing, and the record with the identity none.
    let id = create_box_over_rpc(&mut client, "plain", Some(spec)).await;
    assert_eq!(listed(&mut client, id).await.state, "running");
    let shown = match client.call::<ShowBox>(&ShowBoxRequest { id }).await {
        Errorable::Ok(shown) => shown,
        Errorable::Err { error } => panic!("ShowBox failed: {error}"),
    };
    assert_eq!(shown.identity, minimald_rpc::BoxIdentity::None);
    assert_eq!(
        serde_json_lenient::to_value(shown.identity).unwrap()["kind"],
        "none",
        "the record reports `identity: none`"
    );

    // Attach, then exec into the box.
    attach_until_echo(&mut client, id).await;
    let exec = ExecRequest::Exec(ExecSpec {
        argv: vec!["/bin/sh".into(), "-c".into(), "echo exec-ran".into()],
        mode: ExecMode::Attached,
        timeout_secs: None,
    });
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        client.exec(
            &[(crate::MINIMAL_SESSION_ID_ENV, &id.to_string())],
            false,
            &exec.encode(),
            b"",
        ),
    )
    .await
    .expect("the exec ends")
    .expect("the daemon takes the exec");
    assert_eq!(outcome.exit_status, Some(0), "{outcome:?}");
    assert!(
        String::from_utf8_lossy(&outcome.stdout).contains("exec-ran"),
        "{outcome:?}"
    );

    // No identity socket anywhere in the box's directories.
    let mngr = server.state.box_manager().await;
    let paths = box_handle(&mngr, id).await.paths().await.unwrap();
    let box_dir = mngr.box_events(id).await.unwrap().object.spec_path();
    let box_dir = box_dir
        .as_utf8_path()
        .parent()
        .unwrap()
        .as_std_path()
        .to_path_buf();
    let roots = [
        std::path::Path::new(paths.working.as_str()),
        std::path::Path::new(paths.home.as_str()),
        std::path::Path::new(paths.cache.as_str()),
        box_dir.as_path(),
    ];
    assert_eq!(crate::env::find_identity_socket(&roots), None);

    // Rename.
    let reply = client
        .call::<RenameSession>(&RenameSessionRequest {
            id,
            new_name: "renamed".to_string(),
        })
        .await;
    assert_eq!(reply, Errorable::Ok(RenameSessionResponse));
    assert_eq!(
        listed(&mut client, id).await.name.as_deref(),
        Some("renamed")
    );

    // Stop, then read the events and the stopped box's files.
    let workspace_file = std::path::Path::new(paths.working.as_str()).join("kept.txt");
    std::fs::write(&workspace_file, "kept").unwrap();
    match client.call::<StopBox>(&stop(id)).await {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("StopBox failed: {error}"),
    }
    assert_eq!(listed(&mut client, id).await.state, "stopped");
    let mut lines = open_events_read(&mut client, id, false).await;
    let mut kinds = Vec::new();
    while let Some(update) = next_update(&mut lines).await {
        match update {
            ReadEventsUpdate::Event { event } => kinds.push(event.kind),
            ReadEventsUpdate::Done => break,
            other => panic!("the read ends with Done, not {other:?}"),
        }
    }
    for kind in [
        BoxEventType::Created,
        BoxEventType::Renamed,
        BoxEventType::Exited,
    ] {
        assert!(kinds.contains(&kind), "{kind:?} in {kinds:?}");
    }
    let sftp = client.open_sftp(id).await;
    let read = sftp
        .read(format!("{}/kept.txt", crate::env::WORKSPACE_ROOT))
        .await
        .expect("a stopped box's file reads");
    assert_eq!(read, b"kept");
    drop(sftp);

    // Resume by attach, then restart.
    attach_until_echo(&mut client, id).await;
    assert_eq!(listed(&mut client, id).await.state, "running");
    let reply = client.call::<RestartBox>(&RestartBoxRequest { id }).await;
    assert!(
        matches!(reply, Errorable::Ok(RestartBoxResponse::Restarted { .. })),
        "{reply:?}"
    );
    assert_eq!(listed(&mut client, id).await.state, "running");

    // Reap.
    let reply = client
        .call::<ReapBox>(&ReapBoxRequest { id, force: true })
        .await;
    match reply {
        Errorable::Ok(reaped) => assert_eq!(reaped.reaped.box_id, id),
        Errorable::Err { error } => panic!("ReapBox failed: {error}"),
    }

    // Prune.
    let pruned = create_box_over_rpc(&mut client, "pruned", None).await;
    match client.call::<StopBox>(&stop(pruned)).await {
        Errorable::Ok(_) => {}
        Errorable::Err { error } => panic!("StopBox failed: {error}"),
    }
    match client
        .call::<PruneBoxes>(&PruneBoxesRequest::default())
        .await
    {
        Errorable::Ok(reply) => {
            let reaped: Vec<_> = reply.reaped.iter().map(|entry| entry.box_id).collect();
            assert_eq!(reaped, vec![pruned]);
        }
        Errorable::Err { error } => panic!("PruneBoxes failed: {error}"),
    }
    assert!(mngr.list_boxes(None).await.unwrap().is_empty());
}

/// BOX-160: the daemon re-checks a create's spec against the constraints
/// of its type's built-in root at admission, whatever the client checked.
/// A spec that breaks one is refused with exit 3 naming the type, its root
/// and the key, files no record, and the daemon log names the refusal. A
/// spec inside its root's constraints is created.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_refuses_spec_breaching_builtin_root_constraint_exit3() {
    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;

    // A spec of `box_type` whose entry is `entry`, edited by `edit`.
    let spec_of = |entry: &str, box_type: &str, edit: &dyn Fn(&mut serde_json_lenient::Value)| {
        let mut spec = task_spec(entry, None);
        spec["box"]["type"] = serde_json_lenient::json!(box_type);
        edit(&mut spec);
        spec
    };
    let pty = |on: bool| {
        move |spec: &mut serde_json_lenient::Value| {
            spec["io"]["pty_enabled"] = serde_json_lenient::json!(on);
        }
    };
    // The refused type, root, key and value.
    type Refused = Option<(&'static str, &'static str, &'static str, &'static str)>;
    let cases: Vec<(minimald_rpc::BoxConfig, serde_json_lenient::Value, Refused)> = vec![
        // (the create's config, spec, the refused type, root, key and
        // value)
        (
            unnamed_config(),
            spec_of("rc-task-pty", "task", &pty(true)),
            Some(("task", "task", "io.pty_enabled", "true")),
        ),
        (
            unnamed_config(),
            spec_of("rc-task-flat", "task", &|spec| {
                spec["pty_enabled"] = serde_json_lenient::json!(true);
            }),
            Some(("task", "task", "pty_enabled", "true")),
        ),
        (
            unnamed_config(),
            spec_of("rc-session-nopty", "session", &pty(false)),
            Some(("session", "session", "io.pty_enabled", "false")),
        ),
        // A project type is checked against its built-in root.
        (
            unnamed_config(),
            spec_of("rc-derived", "ci", &|spec| {
                pty(true)(spec);
                spec["type"] = serde_json_lenient::json!({ "root": "task" });
            }),
            Some(("ci", "task", "io.pty_enabled", "true")),
        ),
        (
            unnamed_config(),
            spec_of("rc-build-nesting", "build", &|spec| {
                spec["nesting"] = serde_json_lenient::json!({ "allowed": true });
            }),
            Some(("build", "build", "nesting.allowed", "true")),
        ),
        // Inside the root's constraints: created. A spec with no `box.type`
        // has the built-in type `box`, which does not constrain the
        // terminal.
        (
            unnamed_config(),
            spec_of("rc-no-type", "session", &|spec| {
                pty(false)(spec);
                spec["box"].as_object_mut().unwrap().remove("type");
            }),
            None,
        ),
        (
            unnamed_config(),
            spec_of("rc-task-ok", "task", &pty(false)),
            None,
        ),
        (
            unnamed_config(),
            spec_of("rc-session-ok", "session", &|spec| {
                pty(true)(spec);
                spec["execution"]
                    .as_object_mut()
                    .expect("the spec has [execution]")
                    .remove("exec");
            }),
            None,
        ),
    ];
    for (config, spec, refused) in cases {
        let entry = spec["entry"].as_str().unwrap_or_default().to_owned();
        let before = mngr.list_boxes(None).await.unwrap().len();
        let created = mngr
            .create_box_with_spec(config, Some(spec), None, None)
            .await;
        let Some((box_type, root, key, value)) = refused else {
            created.unwrap_or_else(|e| panic!("{entry} is created: {e}"));
            continue;
        };
        let err = created.expect_err("a spec its root excludes is refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{entry}");
        let refusal = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<RootConstraintRefusal>())
            .unwrap_or_else(|| panic!("{entry}: the error is the root refusal: {err}"));
        assert_eq!(refusal.exit_code(), 3, "{entry}");
        assert_eq!(
            (
                refusal.box_type.as_str(),
                refusal.root.as_str(),
                refusal.key.as_str(),
                refusal.value.as_str()
            ),
            (box_type, root, key, value),
            "{entry}"
        );
        let text = err.to_string();
        for word in [
            format!("`{box_type}`"),
            format!("`{root}`"),
            format!("`{key}`"),
        ] {
            assert!(
                text.contains(&word),
                "{entry}: the refusal names {word}: {text}"
            );
        }
        assert!(!text.contains("BOX-"), "{entry}: {text}");
        assert_eq!(
            mngr.list_boxes(None).await.unwrap().len(),
            before,
            "{entry}: a refused create files no record"
        );
        let logged = log.contents();
        let line = logged
            .lines()
            .find(|line| {
                line.contains("its type's built-in root excludes")
                    && line.contains(&format!("box_type={box_type} root={root} key={key} "))
            })
            .unwrap_or_else(|| panic!("{entry}: the daemon log names the refusal:\n{logged}"));
        assert!(line.contains("exit_code=3"), "{line}");
        assert!(
            line.contains("refusal="),
            "the create span records it: {line}"
        );
    }

    // A spec that names a type with no built-in root, or the wrong one, is
    // refused: it has no root to trust, so it never passes unchecked. A
    // built-in type is its own root, so a `task` spec cannot claim the
    // `session` root and keep a terminal.
    let unknown: [(serde_json_lenient::Value, &str, &str); 3] = [
        (
            spec_of("rc-custom-no-root", "ci", &pty(true)),
            "box.type",
            "ci",
        ),
        (
            spec_of("rc-root-not-builtin", "ci", &|spec| {
                spec["type"] = serde_json_lenient::json!({ "root": "nope" });
            }),
            "type.root",
            "nope",
        ),
        (
            spec_of("rc-builtin-other-root", "task", &|spec| {
                pty(true)(spec);
                spec["type"] = serde_json_lenient::json!({ "root": "session" });
            }),
            "type.root",
            "session",
        ),
    ];
    for (spec, key, value) in unknown {
        let entry = spec["entry"].as_str().unwrap_or_default().to_owned();
        let before = mngr.list_boxes(None).await.unwrap().len();
        let err = mngr
            .create_box_with_spec(unnamed_config(), Some(spec), None, None)
            .await
            .expect_err("a type with no built-in root is refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{entry}");
        let refusal = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<UnknownRootRefusal>())
            .unwrap_or_else(|| panic!("{entry}: the error is the root refusal: {err}"));
        assert_eq!(refusal.exit_code(), 3, "{entry}");
        assert_eq!(
            (refusal.key, refusal.value.as_str()),
            (key, value),
            "{entry}"
        );
        let text = err.to_string();
        assert!(
            text.contains(&format!("`{key}`")) && text.contains(&format!("`{value}`")),
            "{entry}: the refusal names the key and the value: {text}"
        );
        assert!(
            text.contains("`session`") && !text.contains("BOX-"),
            "{text}"
        );
        // `box`, the type of an entry with no type, is built in too.
        if key == "box.type" || value == "nope" {
            assert!(
                text.ends_with(
                    "The built-in types are `session`, `task`, `agent`, `service`, `build`, \
                     `container-build`, `box`. No box was created."
                ),
                "{text}"
            );
        }
        assert_eq!(
            mngr.list_boxes(None).await.unwrap().len(),
            before,
            "{entry}: a refused create files no record"
        );
        let logged = log.contents();
        let line = logged
            .lines()
            .find(|line| {
                line.contains("does not name its type's built-in root")
                    && line.contains(&format!("key=\"{key}\" value={value} "))
            })
            .unwrap_or_else(|| panic!("{entry}: the daemon log names the refusal:\n{logged}"));
        assert!(line.contains("exit_code=3"), "{line}");
    }
}

/// BOX-025, BOX-160, BOX-176: a start from a stored spec words a type with
/// no built-in root as the create's refusal does. A project type that
/// omits `type.root` does not name the built-in type it extends. A
/// `type.root` that is not a built-in type is not one. The control: a
/// stored spec of a built-in type that its root admits passes.
#[test]
fn stored_spec_root_refusal_words_each_unknown_root() {
    let spec = |extra: serde_json_lenient::Value| {
        let mut spec = serde_json_lenient::json!({
            "v": 0,
            "box": { "type": "ci" },
            "io": { "pty_enabled": false },
        });
        if let (Some(spec), Some(extra)) = (spec.as_object_mut(), extra.as_object()) {
            spec.extend(extra.clone());
        }
        spec
    };
    for (spec, wanted, unwanted) in [
        (
            spec(serde_json_lenient::json!({})),
            "set `box.type` to `ci`, but they do not name the built-in type that `ci` extends.",
            "is not a built-in type",
        ),
        (
            spec(serde_json_lenient::json!({ "type": { "root": "nope" } })),
            "set `type.root` to `nope`, which is not a built-in type.",
            "extends",
        ),
    ] {
        let err =
            stored_spec_root_refusal(&spec).expect_err("a type with no built-in root is refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let text = err.to_string();
        assert!(text.contains(wanted), "{wanted:?} not in {text}");
        assert!(!text.contains(unwanted), "{unwanted:?} in {text}");
        assert!(!text.contains("names no built-in type"), "{text}");
    }

    let mut task = spec(serde_json_lenient::json!({}));
    task["box"]["type"] = boxes::TASK_BOX_TYPE.into();
    stored_spec_root_refusal(&task).expect("a `task` spec with no terminal passes its root");
}

/// BOX-059, BOX-061, BOX-156, BOX-160 end to end: a project Box Type that
/// extends `task` only narrows it. A type that tries to loosen the root's
/// constraint does not resolve. An entry of the narrowing type that breaks
/// a constraint is refused at expansion, with exit 3. The spec that the
/// client did not check is refused again at the daemon, with exit 3,
/// naming the type, its root `task` and the key. The daemon log names both
/// refusals (the flat key and the key under its section), and the create
/// span records each one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn derived_task_type_refused_at_expansion_and_admission() {
    use mfile::box_types::{BoxTypeError, BoxTypes};
    use mfile::expand::{Layers, expand, expandable_type};

    const FILE: &str = r#"
        [box_types.ci]
        extends = "task"
        constraints = { pty_enabled = false }

        [boxes.lint-flat]
        type = "ci"
        pty_enabled = true

        [boxes.lint-nested]
        type = "ci"
        io = { pty_enabled = true }
    "#;

    // A type cannot loosen the constraint of the root it extends.
    let loose = format!(
        "{FILE}\n[box_types.ci-loose]\nextends = \"task\"\n\
         constraints = {{ pty_enabled = [false, true] }}\n"
    );
    let doc = loose.parse().expect("the file is TOML");
    let err = BoxTypes::from_file(&doc).expect_err("a loosening type does not resolve");
    assert!(
        matches!(&err, BoxTypeError::Loosening { name, key, parent, .. }
            if name == "ci-loose" && key == "pty_enabled" && parent == "task"),
        "{err:?}"
    );
    assert_eq!(err.exit_code(), 3);

    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;
    let doc = FILE.parse().expect("the file is TOML");
    let types = BoxTypes::from_file(&doc).expect("the narrowing type resolves");
    let entries = mfile::entry::read_entries(FILE.as_bytes()).expect("the entries read");

    for (name, key) in [
        ("lint-flat", "pty_enabled"),
        ("lint-nested", "io.pty_enabled"),
    ] {
        let entry = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("{name} is an entry"));
        let resolved = expandable_type(entry, &types).expect("a task-rooted type expands");
        assert_eq!((resolved.name.as_str(), resolved.root), ("ci", "task"));
        let layers = Layers {
            type_defaults: resolved.defaults.clone(),
            ..Layers::default()
        };
        // Refused at expansion: a task-rooted entry never has a terminal
        // (#4044).
        let err = expand(entry, &layers).expect_err("the expansion refuses a terminal");
        assert!(
            matches!(&err, mfile::Error::TerminalExcluded { root: "task", .. }),
            "{name}: {err:?}"
        );
        assert_eq!(err.exit_code(), Some(3), "{name}");
        let text = err.to_string();
        for word in [
            format!("`[boxes.{name}]`"),
            format!("`{key}`"),
            "`task`".to_owned(),
        ] {
            assert!(
                text.contains(&word),
                "{name}: expansion names {word}: {text}"
            );
        }
        // The spec another client sends: the entry without the key, then
        // the key set.
        let mut unchecked = entry.clone();
        unchecked.body.remove("pty_enabled");
        unchecked.body.remove("io");
        let expansion = expand(&unchecked, &layers).expect("the entry expands");

        // Refused again at the daemon, which receives the spec unchecked.
        let mut spec = task_spec(name, None);
        let expanded =
            serde_json_lenient::to_value(&expansion.spec).expect("a TOML table serializes");
        for (k, v) in expanded.as_object().expect("the spec is a table") {
            match (spec.get_mut(k), v) {
                (
                    Some(serde_json_lenient::Value::Object(base)),
                    serde_json_lenient::Value::Object(over),
                ) => base.extend(over.clone()),
                _ => {
                    spec[k.as_str()] = v.clone();
                }
            }
        }
        spec["box"]["type"] = serde_json_lenient::json!(resolved.name);
        spec["type"] = serde_json_lenient::json!({ "root": resolved.root });
        match key {
            "pty_enabled" => spec["pty_enabled"] = serde_json_lenient::json!(true),
            _ => spec["io"]["pty_enabled"] = serde_json_lenient::json!(true),
        }

        let before = mngr.list_boxes(None).await.unwrap().len();
        let err = mngr
            .create_box_with_spec(unnamed_config(), Some(spec), None, None)
            .await
            .expect_err("the daemon refuses the spec its root excludes");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{name}");
        let refusal = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<RootConstraintRefusal>())
            .unwrap_or_else(|| panic!("{name}: the error is the root refusal: {err}"));
        assert_eq!(refusal.exit_code(), 3, "{name}");
        assert_eq!(
            (
                refusal.box_type.as_str(),
                refusal.root.as_str(),
                refusal.key.as_str(),
                refusal.value.as_str()
            ),
            ("ci", "task", key, "true"),
            "{name}"
        );
        let text = err.to_string();
        for word in ["`ci`", "`task`", &format!("`{key}`")] {
            assert!(
                text.contains(word),
                "{name}: the daemon names {word}: {text}"
            );
        }
        assert!(!text.contains("BOX-"), "{name}: {text}");
        assert_eq!(
            mngr.list_boxes(None).await.unwrap().len(),
            before,
            "{name}: a refused create files no record"
        );
        let logged = log.contents();
        let line = logged
            .lines()
            .find(|line| {
                line.contains("its type's built-in root excludes")
                    && line.contains(&format!("box_type=ci root=task key={key} "))
            })
            .unwrap_or_else(|| panic!("{name}: the daemon log names the refusal:\n{logged}"));
        assert!(line.contains("exit_code=3"), "{line}");
        assert!(
            line.contains("refusal="),
            "the create span records it: {line}"
        );
    }
}

/// BOX-071: a created box's record holds the client's projection digest
/// beside the one the daemon recomputed from the spec it received. The
/// daemon's key is its own: a digest a client sends under it is dropped.
/// The daemon log names both digests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn projection_digests_stored_side_by_side() {
    use minimald_rpc::{CLIENT_PROJECTION_DIGEST_ATTR, DAEMON_PROJECTION_DIGEST_ATTR};

    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;
    let spec = spec_with_secrets(
        "digest",
        serde_json_lenient::json!({ "npm": store_secret() }),
    );
    let expected = mfile::projection::spec_digest(&spec).expect("the spec projects");
    let digests_of = |record: boxes::Record| {
        (
            record.attrs.get(CLIENT_PROJECTION_DIGEST_ATTR).cloned(),
            record.attrs.get(DAEMON_PROJECTION_DIGEST_ATTR).cloned(),
        )
    };
    let create = |config: minimald_rpc::BoxConfig| {
        let mngr = mngr.clone();
        let spec = spec.clone();
        async move {
            let id = mngr
                .create_box_with_spec(config, Some(spec), None, None)
                .await
                .expect("the box is created");
            let record = mngr
                .get_record(BoxKeyPredicate::Id(id))
                .await
                .unwrap()
                .expect("the record is filed");
            (id, record)
        }
    };

    // Each create that files a record takes its own name. Otherwise every
    // box takes the entry's name, `digest`, and the second create is
    // refused because a running box holds that name (BOX-163).
    let named = |name: &str| {
        let mut config = unnamed_config();
        config.name = Some(name.to_owned());
        config
    };

    // A client that projected the same spec: both digests, equal.
    let mut config = named("digest-agreed");
    config.set_client_projection_digest(expected.clone());
    let (agreed, record) = create(config).await;
    assert_eq!(
        digests_of(record),
        (Some(expected.clone()), Some(expected.clone()))
    );

    // A digest a client sends under the daemon's key is dropped.
    let mut config = named("digest-asserted");
    config.set_client_projection_digest(expected.clone());
    config.attrs.insert(
        DAEMON_PROJECTION_DIGEST_ATTR.to_owned(),
        "asserted-by-client".to_owned(),
    );
    let (_, record) = create(config).await;
    assert_eq!(
        digests_of(record),
        (Some(expected.clone()), Some(expected.clone()))
    );

    // A client digest that differs, or a client value that is not a
    // digest in form, refuses the create (BOX-072), so nothing is stored.
    for client in [&"A".repeat(43), "client-digest", "A\nB", &"A".repeat(44)] {
        let mut config = unnamed_config();
        config.set_client_projection_digest(client);
        mngr.create_box_with_spec(config, Some(spec.clone()), None, None)
            .await
            .expect_err("a differing client digest refuses the create");
    }

    // A client that predates the digest sends none: the daemon's alone.
    let (_, record) = create(named("digest-none")).await;
    assert_eq!(digests_of(record), (None, Some(expected.clone())));

    // A create with no spec has no daemon digest, so the client's is not
    // stored alone.
    let mut config = unnamed_config();
    config.set_client_projection_digest(expected.clone());
    let id = mngr
        .create_box_with_spec(config, None, None, None)
        .await
        .expect("the box is created");
    let record = mngr
        .get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the record is filed");
    assert_eq!(digests_of(record), (None, None));

    // The daemon log names both digests.
    let logged = log.contents();
    // A malformed client value logs as `malformed`, never as `none` and
    // never as sent.
    assert!(
        logged.lines().any(|line| {
            line.contains("computed the box spec's projection digest")
                && line.contains("client_projection_digest=\"malformed\"")
        }),
        "a log line names a malformed client digest:\n{logged}"
    );
    assert!(!logged.contains("client-digest"), "{logged}");
    let line = logged
        .lines()
        .find(|line| {
            line.contains("computed the box spec's projection digest")
                && line.contains(&format!("client_projection_digest=\"{expected}\""))
        })
        .unwrap_or_else(|| panic!("a log line names both digests of {agreed}:\n{logged}"));
    assert!(
        line.contains(&format!("daemon_projection_digest=\"{expected}\"")),
        "{line}"
    );
}

/// BOX-072: for every pair of specs, one standing for the client's and one
/// for the spec the daemon receives, the create is refused iff their
/// projection digests differ. A refused create leaves no record, the
/// reply says how to recover, and the daemon log and the create span name
/// both digests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn projection_digest_mismatch_refuses_create() {
    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;
    let other_authorities = {
        let mut secret = store_secret();
        secret["authorities"] = serde_json_lenient::json!(["npm.example.com"]);
        secret
    };
    let unprojected_note = {
        let mut secret = store_secret();
        secret["note"] = serde_json_lenient::json!("outside the projection");
        secret
    };
    // The specs differ pairwise. The last one differs from the second
    // only outside the projection, so its digest is the second's.
    let specs = [
        task_spec("x72", None),
        spec_with_secrets("x72", serde_json_lenient::json!({ "npm": store_secret() })),
        spec_with_secrets(
            "x72",
            serde_json_lenient::json!({ "npm": other_authorities }),
        ),
        spec_with_secrets(
            "x72",
            serde_json_lenient::json!({ "npm": unprojected_note }),
        ),
    ];
    let digest = |spec: &serde_json_lenient::Value| {
        mfile::projection::spec_digest(spec).expect("the spec projects")
    };
    assert_eq!(digest(&specs[1]), digest(&specs[3]));
    assert_ne!(digest(&specs[0]), digest(&specs[1]));
    assert_ne!(digest(&specs[1]), digest(&specs[2]));

    let mut refused = 0;
    for (c, client_spec) in specs.iter().enumerate() {
        for (d, sent) in specs.iter().enumerate() {
            let client = digest(client_spec);
            let daemon = digest(sent);
            // Each create takes its own name, so the entry's name, `x72`,
            // held by an earlier box does not refuse it (BOX-163).
            let mut config = unnamed_config();
            config.name = Some(format!("x72-{c}-{d}"));
            config.set_client_projection_digest(client.clone());
            let before = mngr.list_boxes(None).await.unwrap().len();
            let created = mngr
                .create_box_with_spec(config, Some(sent.clone()), None, None)
                .await;
            let after = mngr.list_boxes(None).await.unwrap().len();
            if client == daemon {
                created.unwrap_or_else(|e| panic!("({c}, {d}): equal digests create: {e}"));
                assert_eq!(after, before + 1, "({c}, {d}): the create files a record");
                continue;
            }
            refused += 1;
            let error = created.expect_err("differing digests refuse the create");
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "({c}, {d})");
            assert_eq!(
                error.to_string(),
                "No box was created. minimald read different box settings from the box spec \
                 than the `min` that sent it. This can happen when `min` and minimald are \
                 different builds. Run `min stop` to stop minimald, then run the \
                 command again to start minimald from the same build as `min`."
            );
            assert_eq!(
                after, before,
                "({c}, {d}): a refused create files no record"
            );
            let logged = log.contents();
            let line = logged
                .lines()
                .find(|line| {
                    line.contains("the client's projection digest differs from the daemon's")
                        && line.contains(&format!("client_projection_digest=\"{client}\""))
                        && line.contains(&format!("daemon_projection_digest=\"{daemon}\""))
                })
                .unwrap_or_else(|| panic!("({c}, {d}): the log names both digests:\n{logged}"));
            assert!(
                line.contains("refusal=\"projection digest mismatch\"")
                    || line.contains("refusal=projection digest mismatch"),
                "the create span records the refusal: {line}"
            );
        }
    }
    assert!(refused > 0, "the pairs include differing digests");

    // A client that sends no digest predates the key, so its create is
    // not compared and goes ahead.
    mngr.create_box_with_spec(unnamed_config(), Some(specs[2].clone()), None, None)
        .await
        .expect("a create without a client digest goes ahead");
}

/// BOX-073: this host is not enrolled, so a create evaluates no policy
/// against the projection: a spec any policy could refuse still creates
/// its box, and the daemon log and the create span say the policy is
/// `none`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unenrolled_evaluates_no_policy() {
    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;
    let spec = spec_with_secrets("x73", serde_json_lenient::json!({ "npm": store_secret() }));
    let expected = mfile::projection::spec_digest(&spec).expect("the spec projects");
    let mut config = unnamed_config();
    config.set_client_projection_digest(expected.clone());
    mngr.create_box_with_spec(config, Some(spec), None, None)
        .await
        .expect("an un-enrolled host creates the box with no policy check");

    let logged = log.contents();
    let line = logged
        .lines()
        .find(|line| {
            line.contains("computed the box spec's projection digest")
                && line.contains(&format!("daemon_projection_digest=\"{expected}\""))
        })
        .unwrap_or_else(|| panic!("a log line names the digest:\n{logged}"));
    assert!(
        line.contains("policy=\"none\""),
        "no policy is evaluated: {line}"
    );
    assert!(
        !logged.contains("evaluated policy"),
        "nothing says a policy was evaluated:\n{logged}"
    );
}

/// One hook table of an expanded spec: an `on_activate` script, the
/// `description` that names it, and its `declared_by` table (BOX-179).
fn declared_hook(
    description: &str,
    declared_by: serde_json_lenient::Value,
) -> mfile::spec::SpecHook {
    serde_json_lenient::from_value(serde_json_lenient::json!({
        "description": description,
        "on_activate": {"type": "inline", "value": format!("echo {description}")},
        "declared_by": declared_by,
    }))
    .unwrap()
}

/// A session spec whose hooks are a project hook `from-spec` and a hook
/// of the loadout `dev`, each with its declarer.
fn spec_with_declared_hooks() -> mfile::spec::BoxSpec {
    let mut spec = mfile::spec::BoxSpec::from_entry(
        mfile::spec::EntrySource::default(),
        mfile::spec::SpecFlags::default(),
    );
    spec.lifecycle_hooks = Some(vec![
        declared_hook("from-spec", serde_json_lenient::json!({"kind": "project"})),
        declared_hook(
            "from-dev",
            serde_json_lenient::json!({"kind": "loadout", "name": "dev"}),
        ),
    ]);
    spec
}

/// BOX-068, BOX-179: the daemon stores the spec it receives as
/// `spec.json`, and each hook in it keeps the `declared_by` that names its
/// declarer: the project for one, the loadout for the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stored_spec_keeps_each_hook_with_its_declarer_in_spec_json() {
    let (state, _cache, mngr) = manager().await;
    let sent = serde_json_lenient::to_value(spec_with_declared_hooks()).unwrap();
    let id = mngr
        .create_box_with_spec(
            rooted_config("hooked", "/home/dev/proj"),
            Some(sent.clone()),
            None,
            None,
        )
        .await
        .unwrap();

    // Read the file itself, beside the box's record.
    let mut stored = None;
    for dir in std::fs::read_dir(state.path().join("sessions")).unwrap() {
        let dir = dir.unwrap().path();
        let Ok(record) = std::fs::read_to_string(dir.join("record.json")) else {
            continue;
        };
        if record.contains(&id.to_string()) {
            stored = Some(std::fs::read(dir.join(boxes::store::SPEC_FILE)).unwrap());
        }
    }
    let stored: serde_json_lenient::Value =
        serde_json_lenient::from_slice(&stored.expect("spec.json is beside the record")).unwrap();
    assert_eq!(stored, sent);
    let declarers: Vec<_> = stored["lifecycle_hooks"]
        .as_array()
        .expect("spec.json carries lifecycle_hooks")
        .iter()
        .map(|hook| hook["declared_by"].clone())
        .collect();
    assert_eq!(
        declarers,
        [
            serde_json_lenient::json!({"kind": "project"}),
            serde_json_lenient::json!({"kind": "loadout", "name": "dev"}),
        ]
    );
    let back: mfile::spec::BoxSpec = serde_json_lenient::from_value(stored).unwrap();
    assert_eq!(back, spec_with_declared_hooks());
}

/// BOX-068: the daemon composes the project's hooks from the spec stored
/// beside the box's workspace, not from the `[session]` hooks of the
/// workspace's `minimal.toml`. The loadout hook in the stored spec is not
/// added a second time: it reaches the daemon on the contribution.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn composes_from_stored_expanded_spec_not_minimal_toml() {
    let root = TempDir::new().unwrap();
    let tree = root.path().join("tree");
    std::fs::create_dir(&tree).unwrap();
    std::fs::write(
        tree.join(mfile::MFILE_NAME),
        "[[defaults.session.lifecycle_hooks]]\n\
         description = \"from-toml\"\n\
         on_activate = { type = \"inline\", value = \"echo from-toml\" }\n",
    )
    .unwrap();

    let cache = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let mctx_config = mctx::ConfigBuilder::new()
        .with_cache_dir(cache.path())
        .with_state_dir(state.path())
        .with_daemon_id("test".to_string())
        .build()
        .unwrap();
    let daemon = std::sync::Arc::new(mctx::DaemonContext::init(mctx_config).unwrap());
    let path = DaemonAbsPath::try_new(tree.to_str().unwrap()).unwrap();

    let pending_hooks = || {
        let (outcome, _) = run_compose(
            &daemon,
            &path,
            &declared_path(),
            WireContribution::default(),
            true,
        )
        .expect("the project composes");
        match outcome {
            ComposeOutcome::Pending { response, .. } => response
                .lifecycle_hooks
                .into_iter()
                .map(|pending| pending.hook.description.unwrap_or_default())
                .collect::<Vec<_>>(),
            ComposeOutcome::Ready(composition) => {
                assert!(composition.lifecycle_hooks().is_empty());
                Vec::new()
            }
        }
    };

    // With no stored spec, the hook comes from `minimal.toml`.
    assert_eq!(pending_hooks(), ["from-toml"]);

    std::fs::write(
        root.path().join(boxes::store::SPEC_FILE),
        serde_json_lenient::to_vec(&spec_with_declared_hooks()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        pending_hooks(),
        ["from-spec"],
        "the stored spec's project hook replaces the minimal.toml hook"
    );

    // A stored spec also carries keys that other daemon readers read one at
    // a time. The compose reads past them.
    let mut carried = serde_json_lenient::to_value(spec_with_declared_hooks()).unwrap();
    carried["io"]["exec_enabled"] = serde_json_lenient::json!(false);
    carried["file_exports"] = serde_json_lenient::json!([{"path": "out"}]);
    carried["network"]["vpn_network_names"] = serde_json_lenient::json!(["corp"]);
    std::fs::write(
        root.path().join(boxes::store::SPEC_FILE),
        serde_json_lenient::to_vec(&carried).unwrap(),
    )
    .unwrap();
    assert_eq!(
        pending_hooks(),
        ["from-spec"],
        "the keys the compose does not read do not refuse the spec"
    );

    // A stored spec with no hook list leaves the hooks of `minimal.toml`.
    std::fs::write(
        root.path().join(boxes::store::SPEC_FILE),
        br#"{"v": 1, "io": {"pty_enabled": true}}"#,
    )
    .unwrap();
    assert_eq!(pending_hooks(), ["from-toml"]);

    // Under --no-hooks, no hook composes from either place.
    let (outcome, _) = run_compose(
        &daemon,
        &path,
        &declared_path(),
        WireContribution::default(),
        false,
    )
    .unwrap();
    let ComposeOutcome::Ready(composition) = outcome else {
        panic!("with hooks off nothing is pending");
    };
    assert!(composition.lifecycle_hooks().is_empty());

    // A stored spec that cannot be read fails the compose: the hooks never
    // fall back to `minimal.toml` for a box that stores a spec.
    std::fs::remove_file(root.path().join(boxes::store::SPEC_FILE)).unwrap();
    std::fs::create_dir(root.path().join(boxes::store::SPEC_FILE)).unwrap();
    let err = run_compose(
        &daemon,
        &path,
        &declared_path(),
        WireContribution::default(),
        true,
    )
    .expect_err("an unreadable stored spec fails the compose");
    assert!(
        err.to_string().contains("reading the stored box spec"),
        "{err}"
    );

    // A v0 spec with a hook that has no `declared_by` fails the compose,
    // as a launch refuses it: the hooks never fall back to `minimal.toml`.
    std::fs::remove_dir(root.path().join(boxes::store::SPEC_FILE)).unwrap();
    let mut undeclared = serde_json_lenient::to_value(spec_with_declared_hooks()).unwrap();
    assert_eq!(undeclared["v"], 0, "the fixture is a v0 spec");
    undeclared["lifecycle_hooks"][0]
        .as_object_mut()
        .expect("each hook is a table")
        .remove(mfile::spec::DECLARED_BY)
        .expect("the fixture's hook names its declarer");
    std::fs::write(
        root.path().join(boxes::store::SPEC_FILE),
        serde_json_lenient::to_vec(&undeclared).unwrap(),
    )
    .unwrap();
    let err = run_compose(
        &daemon,
        &path,
        &declared_path(),
        WireContribution::default(),
        true,
    )
    .expect_err("a stored hook with no declared_by fails the compose");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
}

/// BOX-071, BOX-072, end to end over the golden vectors that
/// `crates/mfile/tests/golden.rs` pins. For each expanded spec there, the
/// client's projection (a TOML table, as `min` projects it) and the
/// daemon's (the JSON the create carries) both equal the pinned digest,
/// and the record stores the two side by side. A create whose client
/// digest is another vector's is refused and leaves no record. The daemon
/// log names both digests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_and_daemon_digests_match_vectors_and_mismatch_refused() {
    use minimald_rpc::{CLIENT_PROJECTION_DIGEST_ATTR, DAEMON_PROJECTION_DIGEST_ATTR};

    let log = crate::test_harness::captured_log();
    let (_state, _cache, mngr) = manager().await;
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../mfile/tests/golden/vectors.json");
    let text = std::fs::read_to_string(&path).expect("the golden vectors read");
    let vectors: serde_json_lenient::Value =
        serde_json_lenient::from_str(&text).expect("the golden vectors are JSON");
    let vectors = vectors.as_object().expect("the vectors are an object");

    // (name, the spec as the daemon receives it, client digest, the digest
    // the daemon computes)
    let mut cases = Vec::new();
    for (name, vector) in vectors {
        let (Some(spec), Some(golden)) = (
            vector.get("spec").and_then(|v| v.as_str()),
            vector.get("digest").and_then(|v| v.as_str()),
        ) else {
            // The built-in type vectors carry no spec.
            continue;
        };
        // The vector's projection names the spec's type, a built-in one.
        // The typed spec that `min` sends names it as `box.type`.
        let projection: serde_json_lenient::Value = serde_json_lenient::from_str(
            vector["projection"]
                .as_str()
                .expect("the vector has a projection"),
        )
        .expect("the projection is JSON");
        let box_type = projection["type"]["name"]
            .as_str()
            .expect("the projection names the type");
        // The client's path: project the spec as a TOML table.
        let mut table: toml::Table = spec.parse().expect("the golden spec is TOML");
        let expanded = table.clone();
        if let Some(section) = table
            .entry("box")
            .or_insert_with(|| toml::Table::new().into())
            .as_table_mut()
        {
            section.insert("type".to_owned(), box_type.into());
        }
        let facts = mfile::projection::TypeFacts::of_spec(&table)
            .unwrap_or_else(|| panic!("{name}: the client projects the spec"));
        assert_eq!(
            mfile::projection::project(&expanded, &facts).digest(),
            golden,
            "{name}: the client's digest is the vector's"
        );
        // A create's spec states `io.pty_enabled`, as the typed spec that
        // `min` sends does. The projection reads it, so the created box's
        // digest is the client's digest of that spec.
        if let Some(io) = table
            .entry("io")
            .or_insert_with(|| toml::Table::new().into())
            .as_table_mut()
        {
            io.entry("pty_enabled")
                .or_insert((box_type == boxes::SESSION_BOX_TYPE).into());
        }
        let client = mfile::projection::project(&table, &facts).digest();
        // The expanded spec has no `v` yet. The typed spec that `min`
        // sends carries it, and the daemon refuses a spec without it. `v`
        // is outside the projection, so the daemon's digest is unchanged.
        let mut wire = serde_json_lenient::to_value(&table).expect("the spec encodes as JSON");
        wire["v"] = serde_json_lenient::json!(mfile::spec::BOX_SPEC_VERSION);
        cases.push((name.clone(), wire, client.clone(), client));
    }
    assert!(cases.len() >= 2, "the golden file holds specs to compare");

    let config_for = |digest: &str| {
        let mut config = unnamed_config();
        config.set_client_projection_digest(digest.to_owned());
        config
    };

    for (n, (name, wire, client, golden)) in cases.iter().enumerate() {
        // Each box asks for a name of its own: the specs share a project,
        // so their derived names can collide (BOX-211).
        let mut config = config_for(client);
        config.name = Some(format!("golden-{n}"));
        let id = mngr
            .create_box_with_spec(config, Some(wire.clone()), None, None)
            .await
            .unwrap_or_else(|e| panic!("{name}: equal digests create the box: {e}"));
        let record = mngr
            .get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the record is filed");
        assert_eq!(
            (
                record
                    .attrs
                    .get(CLIENT_PROJECTION_DIGEST_ATTR)
                    .map(String::as_str),
                record
                    .attrs
                    .get(DAEMON_PROJECTION_DIGEST_ATTR)
                    .map(String::as_str),
            ),
            (Some(golden.as_str()), Some(golden.as_str())),
            "{name}: the record stores both digests, equal to the client's"
        );
    }

    // A client digest of another vector's spec is refused.
    let mut refused = 0;
    for (name, wire, _, golden) in &cases {
        for (other, _, other_digest, _) in &cases {
            if other_digest == golden {
                continue;
            }
            let before = mngr.list_boxes(None).await.unwrap().len();
            let error = mngr
                .create_box_with_spec(config_for(other_digest), Some(wire.clone()), None, None)
                .await
                .expect_err("differing digests refuse the create");
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{name} vs {other}");
            assert!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<ProjectionDigestRefusal>())
                    .is_some(),
                "{name} vs {other}: the refusal is the digest mismatch: {error}"
            );
            assert_eq!(
                mngr.list_boxes(None).await.unwrap().len(),
                before,
                "{name} vs {other}: a refused create files no record"
            );
            let logged = log.contents();
            assert!(
                logged.lines().any(|line| {
                    line.contains("the client's projection digest differs from the daemon's")
                        && line.contains(&format!("client_projection_digest=\"{other_digest}\""))
                        && line.contains(&format!("daemon_projection_digest=\"{golden}\""))
                }),
                "{name} vs {other}: the log names both digests:\n{logged}"
            );
            refused += 1;
        }
    }
    assert!(refused > 0, "the vectors include differing digests");
}

/// A stopped box with one `exited` event, so its first end: the manager
/// over `state` and `cache` that holds it, and its id.
async fn ended_box(state: &TempDir, cache: &TempDir) -> (BoxManagerHandle, BoxId) {
    use boxes::core::record::{RecordState, StopEnding};

    let mngr = manager_over(state.path(), cache.path()).await;
    let id = create_active_box_with(&mngr, rooted_config("build", "/p")).await;
    drop(mngr);
    set_record_state(
        state.path(),
        id,
        RecordState::Stopped(StopEnding::Signalled {
            signal: libc::SIGTERM,
        }),
    )
    .await;
    write_exited_event(state.path(), id, std::time::SystemTime::now()).await;
    (manager_over(state.path(), cache.path()).await, id)
}

/// The report of `path` for `end`, copied, with one file.
fn export_report(id: BoxId, end: u64, path: &str) -> minimald_rpc::ReportExportRequest {
    minimald_rpc::ReportExportRequest {
        id,
        end,
        path: path.to_string(),
        copied: true,
        files: vec![minimald_rpc::ExportedFileReport {
            path: path.to_string(),
            size: 9,
            sha256: "ab".repeat(32),
        }],
    }
}

/// The `file_exported` events on the record of box `id`.
async fn file_exported_events(mngr: &BoxManagerHandle, id: BoxId) -> Vec<BoxEvent> {
    mngr.box_events(id)
        .await
        .unwrap()
        .read_new()
        .unwrap()
        .into_iter()
        .filter(|event| event.kind == BoxEventType::FileExported)
        .collect()
}

/// BOX-198, BOX-195: the daemon grants each export of an end to one
/// command, refuses it to every other command while it is held and after
/// it is reported, and grants it again at the box's next end. A report
/// appends one `file_exported` event, and only the holder can report.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_claim_granted_once_for_each_end() {
    let (state, cache) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (mngr, id) = ended_box(&state, &cache).await;
    let paths = |list: &[&str]| list.iter().map(|p| p.to_string()).collect::<Vec<_>>();

    let first = std::sync::Arc::new(());
    let claim = mngr
        .claim_exports(
            id,
            &paths(&["a.txt", "dist"]),
            &std::sync::Arc::downgrade(&first),
        )
        .await
        .unwrap();
    assert_eq!(claim.end, 1);
    assert_eq!(claim.granted, paths(&["a.txt", "dist"]));
    assert!(claim.refused.is_empty());
    // The box's record holds each grant before any report.
    let entries = mngr.export_claim_entries(id).await.unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| (entry.box_id, entry.end, entry.path.as_str()))
            .collect::<Vec<_>>(),
        [(id, 1, "a.txt"), (id, 1, "dist")]
    );
    assert_eq!(entries[0].connection, entries[1].connection);
    assert!(file_exported_events(&mngr, id).await.is_empty());

    // A second command that waits on the same end gets only what is free.
    let second = std::sync::Arc::new(());
    let claim = mngr
        .claim_exports(
            id,
            &paths(&["a.txt", "dist", "c.txt"]),
            &std::sync::Arc::downgrade(&second),
        )
        .await
        .unwrap();
    assert_eq!(claim.granted, paths(&["c.txt"]));
    assert_eq!(claim.refused, paths(&["a.txt", "dist"]));

    // Only the holder reports an export.
    let refused = mngr
        .report_export(
            &export_report(id, 1, "a.txt"),
            &std::sync::Arc::downgrade(&second),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::PermissionDenied, "{refused}");
    assert!(file_exported_events(&mngr, id).await.is_empty());

    let event = mngr
        .report_export(
            &export_report(id, 1, "a.txt"),
            &std::sync::Arc::downgrade(&first),
        )
        .await
        .unwrap();
    assert_eq!(event.kind, BoxEventType::FileExported);
    assert_eq!(event.data[export_data::PATH], "a.txt");
    assert_eq!(event.data[export_data::COPIED], true);
    assert_eq!(event.data[export_data::END], 1);
    assert_eq!(
        event.data[export_data::FILES],
        serde_json_lenient::json!([{"path": "a.txt", "size": 9, "sha256": "ab".repeat(32)}])
    );
    assert_eq!(file_exported_events(&mngr, id).await, [event]);
    // A second report of the same export is refused.
    let again = mngr
        .report_export(
            &export_report(id, 1, "a.txt"),
            &std::sync::Arc::downgrade(&first),
        )
        .await
        .unwrap_err();
    assert_eq!(again.kind(), ErrorKind::PermissionDenied, "{again}");

    // A claims file that cannot be read fails the report with its I/O
    // error, not with a refusal: the claim can still be held.
    let claims = super::export_claims_path(&mngr.box_events(id).await.unwrap().object);
    let aside = claims.with_extension("aside");
    std::fs::rename(&claims, &aside).unwrap();
    std::fs::create_dir(&claims).unwrap();
    let unreadable = mngr
        .report_export(
            &export_report(id, 1, "dist"),
            &std::sync::Arc::downgrade(&first),
        )
        .await
        .unwrap_err();
    assert_ne!(
        unreadable.kind(),
        ErrorKind::PermissionDenied,
        "{unreadable}"
    );
    std::fs::remove_dir(&claims).unwrap();
    std::fs::rename(&aside, &claims).unwrap();
    mngr.report_export(
        &export_report(id, 1, "dist"),
        &std::sync::Arc::downgrade(&first),
    )
    .await
    .unwrap();

    // A reported export stays refused for this end, even after its
    // command is gone.
    drop(first);
    let third = std::sync::Arc::new(());
    let claim = mngr
        .claim_exports(id, &paths(&["a.txt"]), &std::sync::Arc::downgrade(&third))
        .await
        .unwrap();
    assert_eq!(claim.refused, paths(&["a.txt"]));

    // The box's next end is claimed afresh.
    write_exited_event(state.path(), id, std::time::SystemTime::now()).await;
    let claim = mngr
        .claim_exports(id, &paths(&["a.txt"]), &std::sync::Arc::downgrade(&third))
        .await
        .unwrap();
    assert_eq!(claim.end, 2);
    assert_eq!(claim.granted, paths(&["a.txt"]));

    // A box that has not ended grants nothing.
    let running = create_active_box_with(&mngr, rooted_config("dev", "/p")).await;
    let error = mngr
        .claim_exports(
            running,
            &paths(&["a.txt"]),
            &std::sync::Arc::downgrade(&third),
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput, "{error}");
    assert_eq!(error.to_string(), "the box has not ended");
}

/// BOX-202: when the connection that holds a claim ends, each export it did
/// not report is granted to the next command, and each export it reported
/// stays refused, also after the daemon restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_claim_released_for_unreported_exports_on_disconnect() {
    let (state, cache) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (mngr, id) = ended_box(&state, &cache).await;
    let paths = |list: &[&str]| list.iter().map(|p| p.to_string()).collect::<Vec<_>>();

    let killed = std::sync::Arc::new(());
    let claim = mngr
        .claim_exports(
            id,
            &paths(&["a.txt", "b.txt"]),
            &std::sync::Arc::downgrade(&killed),
        )
        .await
        .unwrap();
    assert_eq!(claim.granted, paths(&["a.txt", "b.txt"]));
    mngr.report_export(
        &export_report(id, claim.end, "a.txt"),
        &std::sync::Arc::downgrade(&killed),
    )
    .await
    .unwrap();
    // The command is killed mid-copy: its connection's liveness ends.
    drop(killed);

    let next = std::sync::Arc::new(());
    let claim = mngr
        .claim_exports(
            id,
            &paths(&["a.txt", "b.txt"]),
            &std::sync::Arc::downgrade(&next),
        )
        .await
        .unwrap();
    assert_eq!(claim.granted, paths(&["b.txt"]));
    assert_eq!(claim.refused, paths(&["a.txt"]));
    drop(next);

    // The record keeps the report across a daemon restart, which starts
    // with no claim in memory.
    drop(mngr);
    let mngr = manager_over(state.path(), cache.path()).await;
    let after = std::sync::Arc::new(());
    let claim = mngr
        .claim_exports(id, &paths(&["a.txt"]), &std::sync::Arc::downgrade(&after))
        .await
        .unwrap();
    assert_eq!(claim.refused, paths(&["a.txt"]));

    // A claim that an earlier daemon run wrote holds nothing, even when
    // its connection id is live on this run.
    let connection = super::export_claims()
        .find(&std::sync::Arc::downgrade(&after))
        .unwrap();
    let reader = mngr.box_events(id).await.unwrap();
    super::append_export_claims(
        &reader.object,
        &[super::ExportClaimEntry {
            box_id: id,
            end: claim.end,
            path: "c.txt".to_string(),
            connection,
            boot: "an earlier run".to_string(),
        }],
    )
    .unwrap();
    let other = std::sync::Arc::new(());
    let claim = mngr
        .claim_exports(id, &paths(&["c.txt"]), &std::sync::Arc::downgrade(&other))
        .await
        .unwrap();
    assert_eq!(claim.granted, paths(&["c.txt"]));
}

/// An unnamed task create of the project `project` and the entry `entry`,
/// through the path the create RPC takes. It answers the id and what the
/// reply says about the name.
async fn derived_create(
    mngr: &BoxManagerHandle,
    project: &str,
    entry: &str,
) -> (BoxId, CreatedName) {
    let mut config = unnamed_config();
    config.project_name = Some(project.to_string());
    let (id, _fact, created) = mngr
        .create_box_reporting_fact(config, Some(task_spec(entry, None)), false, None, None)
        .await
        .expect("a derived name is never refused");
    (id, created)
}

/// The name not taken of `created`, with the id of its holder.
fn held_by(created: &CreatedName) -> (String, BoxId) {
    match &created.not_taken {
        Some(NotTakenName {
            name,
            reason: boxes::box_name::DerivedNameTaken::Held(holder),
            ..
        }) => (name.clone(), holder.id),
        other => panic!("the create names a held name: {other:?}"),
    }
}

/// BOX-163, BOX-211: two creates of one project with no name give `web`
/// and `web-1`. The second is not refused, and says it did not get `web`,
/// and which box has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taken_derived_name_gets_smallest_free_number() {
    let (_state, _cache, mngr) = manager().await;
    let (web, created) = derived_create(&mngr, "web", "default").await;
    assert_eq!(created.name.as_deref(), Some("web"));
    assert_eq!(created.not_taken, None);

    let (second, created) = derived_create(&mngr, "web", "default").await;
    assert_eq!(created.name.as_deref(), Some("web-1"));
    assert_eq!(record_name(&mngr, second).await.as_deref(), Some("web-1"));
    assert_eq!(held_by(&created), ("web".to_string(), web));
    // BOX-228: the store's derived-name step files the stamped record, so
    // `web-1` keeps where its name came from.
    let record = stored_record(&mngr, second).await;
    assert_eq!(record.name_origin, boxes::NameOrigin::Derived);
    assert_eq!(record.project_name.as_deref(), Some("web"));
    assert_eq!(record.entry.as_deref(), Some("default"));

    let (_, created) = derived_create(&mngr, "web", "default").await;
    assert_eq!(created.name.as_deref(), Some("web-2"));
    assert_eq!(held_by(&created), ("web".to_string(), web));
}

/// A stopped box keeps its name: a derived create walks past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taken_derived_name_gets_smallest_free_number_past_a_stopped_holder() {
    let (state, _cache, mngr) = manager().await;
    let (web, _) = derived_create(&mngr, "web", "lint").await;
    set_record_state(
        state.path(),
        web,
        boxes::core::record::RecordState::Stopped(boxes::core::record::StopEnding::AtDaemonStart),
    )
    .await;
    let (_, created) = derived_create(&mngr, "web", "lint").await;
    assert_eq!(created.name.as_deref(), Some("web-lint-1"));
    let Some(NotTakenName {
        reason: boxes::box_name::DerivedNameTaken::Held(holder),
        ..
    }) = &created.not_taken
    else {
        panic!("the create names the stopped holder: {created:?}");
    };
    assert_eq!(holder.id, web);
    assert_eq!(holder.state_word(), "stopped");
}

/// A reserved or box-id-form derived name walks on to `<name>-1`, and the
/// create says why it did not get the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taken_derived_name_gets_smallest_free_number_past_reserved_and_box_id_form() {
    let (_state, _cache, mngr) = manager().await;
    let (_, created) = derived_create(&mngr, "localhost", "default").await;
    assert_eq!(created.name.as_deref(), Some("localhost-1"));
    let not_taken = created.not_taken.expect("the create names `localhost`");
    assert_eq!(not_taken.name, "localhost");
    assert_eq!(
        not_taken.reason,
        boxes::box_name::DerivedNameTaken::Reserved
    );

    let id_form = "0190a5b2-7c3d-7e4f-8a1b-2c3d4e5f6a7b";
    let (_, created) = derived_create(&mngr, id_form, "default").await;
    assert_eq!(created.name, Some(format!("{id_form}-1")));
    assert_eq!(
        created.not_taken.map(|n| n.reason),
        Some(boxes::box_name::DerivedNameTaken::BoxIdForm)
    );
}

/// A 63-octet derived name that is taken is cut to keep its number whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taken_derived_name_gets_smallest_free_number_fitted_to_63() {
    let (_state, _cache, mngr) = manager().await;
    let project = "p".repeat(63);
    let (_, created) = derived_create(&mngr, &project, "default").await;
    assert_eq!(created.name.as_deref(), Some(project.as_str()));
    let (_, created) = derived_create(&mngr, &project, "default").await;
    let name = created.name.expect("the box has a name");
    assert_eq!(name, format!("{}-1", "p".repeat(61)));
    assert_eq!(name.len(), boxes::box_name::BOX_NAME_MAX);
}

/// A create that fails before its first run deletes its record, so the
/// derived name it took is free for the next create.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taken_derived_name_gets_smallest_free_number_freed_after_a_failed_create() {
    let (_state, _cache, mngr) = manager().await;
    let (web, _) = derived_create(&mngr, "web", "default").await;
    let (failed, created) = derived_create(&mngr, "web", "default").await;
    assert_eq!(created.name.as_deref(), Some("web-1"));
    assert!(
        mngr.delete_box_if_unfinalized(failed)
            .await
            .unwrap()
            .is_some(),
        "the failed create's box is destroyed"
    );
    let (_, created) = derived_create(&mngr, "web", "default").await;
    assert_eq!(
        created.name.as_deref(),
        Some("web-1"),
        "`web-1` is free again"
    );
    assert_eq!(held_by(&created), ("web".to_string(), web));
}

/// The record of box `id`, as the store keeps it.
async fn stored_record(mngr: &BoxManagerHandle, id: BoxId) -> boxes::Record {
    mngr.get_record(BoxKeyPredicate::Id(id))
        .await
        .unwrap()
        .expect("the created record is filed")
}

/// The path of box `id`'s `record.json` under the state directory `state`.
fn record_file(state: &std::path::Path, id: BoxId) -> std::path::PathBuf {
    let dir = boxes::store::BoxDir::find(&daemon_abs(state), &id)
        .unwrap()
        .expect("the box has a directory");
    dir.log_path()
        .as_utf8_path()
        .parent()
        .expect("the log sits in the box directory")
        .join("record.json")
        .into_std_path_buf()
}

/// The record keeps where its name came from. A request's name is written
/// and a derived name is derived. A rename makes it written, and a record
/// that predates the field reads as written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_keeps_name_origin_written_or_derived() {
    let (_state, _cache, mngr) = manager().await;

    let derived = mngr
        .create_box_with_spec(unnamed_config(), Some(task_spec("lint", None)), None, None)
        .await
        .unwrap();
    let record = stored_record(&mngr, derived).await;
    assert_eq!(record.name.as_deref(), Some("proj-lint"));
    assert_eq!(record.name_origin, boxes::NameOrigin::Derived);
    assert_eq!(record.project_name.as_deref(), Some("proj"));
    assert_eq!(record.entry.as_deref(), Some("lint"));

    let written = mngr
        .create_box_with_spec(
            named_config("given"),
            Some(task_spec("lint", None)),
            None,
            None,
        )
        .await
        .unwrap();
    let record = stored_record(&mngr, written).await;
    assert_eq!(record.name.as_deref(), Some("given"));
    assert_eq!(record.name_origin, boxes::NameOrigin::Written);
    assert_eq!(record.project_name.as_deref(), Some("proj"));
    assert_eq!(record.entry.as_deref(), Some("lint"));

    // A rename through the actor makes the name one a person wrote.
    rename_box(&mngr, derived, "renamed").await;
    let record = stored_record(&mngr, derived).await;
    assert_eq!(record.name.as_deref(), Some("renamed"));
    assert_eq!(record.name_origin, boxes::NameOrigin::Written);
    assert_eq!(
        record.entry.as_deref(),
        Some("lint"),
        "a rename keeps the entry"
    );

    // The record writes the origin, and one without it reads as written.
    let text = serde_json_lenient::to_string(&record).unwrap();
    assert!(text.contains(r#""name_origin":"written""#), "{text}");
    let mut value: serde_json_lenient::Value = serde_json_lenient::from_str(&text).unwrap();
    let object = value.as_object_mut().unwrap();
    object.insert("name_origin".into(), "derived".into());
    let back: boxes::Record = serde_json_lenient::from_value(value.clone()).unwrap();
    assert_eq!(back.name_origin, boxes::NameOrigin::Derived);
    let object = value.as_object_mut().unwrap();
    object.remove("name_origin");
    object.remove("project_name");
    object.remove("entry");
    let legacy: boxes::Record = serde_json_lenient::from_value(value).unwrap();
    assert_eq!(legacy.name_origin, boxes::NameOrigin::Written);
    assert_eq!(legacy.project_name, None);
    assert_eq!(legacy.entry, None);
}

/// BOX-158: the listing returns each retained record with its project
/// name, its entry and its name origin, beside its state and project root.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_returns_every_retained_record_with_state_project_and_entry() {
    let (_state, _cache, mngr) = manager().await;
    let derived = mngr
        .create_box_with_spec(unnamed_config(), Some(task_spec("lint", None)), None, None)
        .await
        .unwrap();
    let mut config = unnamed_config();
    config.project_name = Some("web".to_string());
    let declared = mngr
        .create_box_with_spec(config, Some(task_spec("check", None)), None, None)
        .await
        .unwrap();
    let written = mngr
        .create_box_with_spec(named_config("given"), None, None, None)
        .await
        .unwrap();
    let renamed = mngr
        .create_box_with_spec(unnamed_config(), Some(task_spec("fmt", None)), None, None)
        .await
        .unwrap();
    rename_box(&mngr, renamed, "mine").await;

    let listing = mngr.list_boxes(None).await.unwrap();
    assert_eq!(listing.len(), 4, "{listing:?}");
    let entry = |id| listing.iter().find(|entry| entry.box_id == id).unwrap();
    for (id, name, project, box_entry, origin) in [
        (
            derived,
            "proj-lint",
            "proj",
            Some("lint"),
            boxes::NameOrigin::Derived,
        ),
        (
            declared,
            "web-check",
            "web",
            Some("check"),
            boxes::NameOrigin::Derived,
        ),
        (written, "given", "proj", None, boxes::NameOrigin::Written),
        (
            renamed,
            "mine",
            "proj",
            Some("fmt"),
            boxes::NameOrigin::Written,
        ),
    ] {
        let entry = entry(id);
        assert_eq!(entry.name.as_deref(), Some(name), "{entry:?}");
        assert_eq!(entry.project_name.as_deref(), Some(project), "{entry:?}");
        assert_eq!(entry.entry.as_deref(), box_entry, "{entry:?}");
        assert_eq!(entry.name_origin, origin, "{entry:?}");
        assert_eq!(entry.state, "pending", "{entry:?}");
        assert!(entry.project_root.is_some(), "{entry:?}");
    }

    // BOX-159: a read returns the same three fields.
    let shown = mngr.show_box(declared).await.unwrap().expect("retained");
    assert_eq!(shown.record.project_name.as_deref(), Some("web"));
    assert_eq!(shown.record.entry.as_deref(), Some("check"));
    assert_eq!(shown.record.name_origin, boxes::NameOrigin::Derived);
}

/// BOX-158, BOX-159: a record that predates the name fields lists and
/// reads with no project name and no entry, and its name as written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_record_lists_and_reads_missing_name_fields_as_absent() {
    let (state, cache, mngr) = manager().await;
    // A pending record does not outlive a restart, so the box is active.
    let mut config = rooted_config("old", "/home/dev/proj");
    config.name = None;
    let id = create_active_box_with(&mngr, config).await;
    drop(mngr);

    let path = record_file(state.path(), id);
    let text = std::fs::read_to_string(&path).unwrap();
    let mut value: serde_json_lenient::Value = serde_json_lenient::from_str(&text).unwrap();
    let object = value.as_object_mut().unwrap();
    // A box filed with no spec has no entry to write.
    assert!(object.remove("entry").is_none());
    for key in ["name_origin", "project_name"] {
        assert!(object.remove(key).is_some(), "the record wrote `{key}`");
    }
    std::fs::write(&path, serde_json_lenient::to_vec(&value).unwrap()).unwrap();

    let mngr = manager_over(state.path(), cache.path()).await;
    let listing = mngr.list_boxes(None).await.unwrap();
    assert_eq!(listing.len(), 1, "the legacy record lists: {listing:?}");
    let listed = &listing[0];
    assert_eq!(listed.box_id, id);
    assert_eq!(listed.name.as_deref(), Some("proj"));
    assert_eq!(listed.state, "stopped", "the restart stopped the box");
    assert_eq!(listed.project_name, None);
    assert_eq!(listed.entry, None);
    assert_eq!(listed.name_origin, boxes::NameOrigin::Written);

    let shown = mngr.show_box(id).await.unwrap().expect("retained");
    assert_eq!(shown.record, *listed);
}

/// Rewrites box `id`'s `record.json` under `state` with only the keys a
/// Minimal 0.7 record carries: `project_path`, and none of `project_root`,
/// `project_name`, `entry`, `box_type`, `parent` or `name_origin`.
fn rewrite_as_v07_record(state: &std::path::Path, id: BoxId) {
    const V07_KEYS: [&str; 15] = [
        "id",
        "name",
        "username",
        "project_path",
        "network",
        "policy",
        "status",
        "hooks_enabled",
        "box_addresses",
        "task_addresses",
        "box_id",
        "host_ip_enforcement",
        "host_row_bound",
        "bound_ports",
        "attrs",
    ];
    let path = record_file(state, id);
    let text = std::fs::read_to_string(&path).unwrap();
    let mut value: serde_json_lenient::Value = serde_json_lenient::from_str(&text).unwrap();
    let object = value.as_object_mut().unwrap();
    object.retain(|key, _| V07_KEYS.contains(&key.as_str()));
    assert!(object.contains_key("project_path"), "{object:?}");
    std::fs::write(&path, serde_json_lenient::to_vec(&value).unwrap()).unwrap();
}

/// #3936: the daemon start completes the record of a box that Minimal 0.7
/// created. The project root is the record's project path, the project
/// name is the root directory's name, a session's entry is `default`, and
/// a task's entry is the declared task its `task-<stem>-<hex>` name maps
/// back to. The record says a release before 0.8 created it. A second
/// start changes nothing, and the box lists in its project's scoped
/// listing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_completes_record_of_box_from_0_7() {
    let (state, cache, mngr) = manager().await;
    let project = TempDir::new().unwrap();
    let root = HostAbsPath::try_new(project.path().to_str().unwrap()).unwrap();
    std::fs::write(
        project.path().join("minimal.toml"),
        "[tasks.check_all]\ncommand = \"true\"\n[tasks.build]\ncommand = \"true\"\n",
    )
    .unwrap();
    let in_project = |name: &str| {
        let mut config = sample_config();
        config.name = Some(name.to_string());
        config.project_path = root.clone();
        config.project_root = None;
        config
    };
    let session = create_active_box_with(&mngr, in_project("webapp")).await;
    let task = create_active_box_with(&mngr, in_project("task-check-all-9c1e")).await;
    let unmatched = create_active_box_with(&mngr, in_project("task-lint-0b3d")).await;
    // A box that already has a root is left as it is.
    let rooted =
        create_active_box_with(&mngr, rooted_config("rooted", "/home/dev/elsewhere")).await;
    drop(mngr);
    for id in [session, task, unmatched] {
        rewrite_as_v07_record(state.path(), id);
    }
    // The rooted box keeps its root but loses its project name and entry.
    let path = record_file(state.path(), rooted);
    let text = std::fs::read_to_string(&path).unwrap();
    let mut value: serde_json_lenient::Value = serde_json_lenient::from_str(&text).unwrap();
    let object = value.as_object_mut().unwrap();
    object.remove("project_name");
    object.remove("entry");
    std::fs::write(&path, serde_json_lenient::to_vec(&value).unwrap()).unwrap();

    let mngr = manager_over(state.path(), cache.path()).await;
    let project_name = boxes::box_name::project_name_of_dir(root.as_str());
    for (id, entry) in [
        (session, Some("default")),
        (task, Some("check_all")),
        (unmatched, None),
    ] {
        let record = stored_record(&mngr, id).await;
        assert_eq!(record.project_root.as_ref(), Some(&root), "{record:?}");
        assert_eq!(record.project_name.as_deref(), Some(project_name.as_str()));
        assert_eq!(record.entry.as_deref(), entry, "{record:?}");
        assert!(record.created_before_0_8, "{record:?}");
        // Every 0.7 box keeps the type BOX-003 gave it, task boxes included.
        // It has no stored spec, so it has a terminal: a launch of it
        // starts its login shell on one.
        assert_eq!(
            record.box_type.as_deref(),
            Some(boxes::SESSION_BOX_TYPE),
            "{record:?}"
        );
        let listed = mngr.list_boxes(None).await.unwrap();
        let listing = listed.iter().find(|listing| listing.box_id == id).unwrap();
        assert!(listing.pty_enabled, "{listing:?}");
        assert_eq!(record.name_origin, boxes::NameOrigin::Written);
        let shown = mngr.show_box(id).await.unwrap().expect("retained");
        assert_eq!(shown.record.project_root.as_ref(), Some(&root));
        assert_eq!(
            shown.record.project_name.as_deref(),
            Some(project_name.as_str())
        );
        assert_eq!(shown.record.entry.as_deref(), entry);
        assert!(shown.created_before_0_8);
    }
    let record = stored_record(&mngr, rooted).await;
    assert_eq!(
        record.project_root,
        Some(HostAbsPath::try_new("/home/dev/elsewhere").unwrap())
    );
    assert_eq!(
        record.project_name, None,
        "a record with a root is left alone"
    );
    assert_eq!(record.entry, None, "a record with a root is left alone");
    assert!(!record.created_before_0_8);
    let shown = mngr.show_box(rooted).await.unwrap().expect("retained");
    assert!(!shown.created_before_0_8);

    // The scoped listing in the project's root lists the upgraded boxes.
    let scoped: Vec<_> = mngr
        .list_boxes(Some(&root))
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.box_id)
        .collect();
    let mut expected = vec![session, task, unmatched];
    expected.sort();
    assert_eq!(scoped, expected);
    drop(mngr);

    // A second start changes nothing.
    let files = |ids: &[BoxId]| -> Vec<String> {
        ids.iter()
            .map(|id| std::fs::read_to_string(record_file(state.path(), *id)).unwrap())
            .collect()
    };
    let all = [session, task, unmatched, rooted];
    let before = files(&all);
    let mngr = manager_over(state.path(), cache.path()).await;
    assert_eq!(files(&all), before, "a second start writes no record");
    drop(mngr);
}

/// A listing shows a terminal for a stored spec that is not JSON, so an
/// attach reaches the launch that reports it. A resume's check still reads
/// such a spec as one with no terminal.
#[test]
fn stored_spec_that_is_not_json_lists_with_a_terminal() {
    let not_json: &[u8] = b"not json";
    assert!(listed_box_has_pty(Some(not_json)));
    assert!(!box_has_pty(Some(not_json)));
    let no_terminal: &[u8] = br#"{"io": {"pty_enabled": false}}"#;
    assert!(!listed_box_has_pty(Some(no_terminal)));
    assert!(listed_box_has_pty(Some(
        br#"{"io": {"pty_enabled": true}}"#
    )));
    assert!(listed_box_has_pty(None));
}

/// A record filed with no stored spec has a terminal after a daemon start,
/// whatever type it was filed under: an earlier build filed a box with no
/// spec as `task` when its create said so, and every launch of a box with
/// no spec starts its login shell on a terminal. The record keeps its type.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_with_no_stored_spec_has_a_terminal_whatever_its_type() {
    let (state, cache, mngr) = manager().await;
    let mut ids = Vec::new();
    for box_type in [boxes::SESSION_BOX_TYPE, boxes::TASK_BOX_TYPE] {
        let id = create_active_box_with(&mngr, named_config(box_type)).await;
        ids.push((id, box_type));
    }
    drop(mngr);
    for (id, box_type) in &ids {
        let path = record_file(state.path(), *id);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json_lenient::Value = serde_json_lenient::from_str(&text).unwrap();
        value["box_type"] = (*box_type).into();
        std::fs::write(&path, serde_json_lenient::to_vec(&value).unwrap()).unwrap();
    }

    let mngr = manager_over(state.path(), cache.path()).await;
    let listed = mngr.list_boxes(None).await.unwrap();
    for (id, box_type) in ids {
        assert_eq!(mngr.get_box_spec(id).await.unwrap(), Some(None));
        let entry = listed.iter().find(|entry| entry.box_id == id).unwrap();
        assert_eq!(entry.box_type.as_deref(), Some(box_type), "{entry:?}");
        assert!(entry.pty_enabled, "{entry:?}");
        let shown = mngr.show_box(id).await.unwrap().expect("retained");
        assert!(shown.record.pty_enabled, "{:?}", shown.record);
    }
}

/// BOX-164: the name fields are the daemon's. A create request that asserts
/// them in its attributes does not set them, and a record file written into
/// the box's project directory, as a process in the box can, changes
/// nothing the listing returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn box_process_cannot_write_name_origin_project_name_or_entry() {
    let (_state, _cache, mngr) = manager().await;
    let project = TempDir::new().unwrap();
    let mut config = named_config("given");
    config.project_path = HostAbsPath::try_new(project.path().to_str().unwrap()).unwrap();
    config.project_root = Some(config.project_path.clone());
    for (key, value) in [
        ("name_origin", "derived"),
        ("project_name", "forged"),
        ("entry", "forged"),
    ] {
        config.attrs.insert(key.to_string(), value.to_string());
    }
    let id = mngr
        .create_box_with_spec(config, Some(task_spec("lint", None)), None, None)
        .await
        .unwrap();
    let project_name = boxes::box_name::project_name_of_dir(project.path().to_str().unwrap());

    let forged = serde_json_lenient::json!({
        "id": id.to_string(),
        "name": "given",
        "name_origin": "derived",
        "project_name": "forged",
        "entry": "forged",
    });
    std::fs::write(
        project.path().join("record.json"),
        serde_json_lenient::to_vec(&forged).unwrap(),
    )
    .unwrap();

    let listing = mngr.list_boxes(None).await.unwrap();
    let listed = listing.iter().find(|entry| entry.box_id == id).unwrap();
    assert_eq!(listed.name_origin, boxes::NameOrigin::Written);
    assert_eq!(listed.project_name.as_deref(), Some(project_name.as_str()));
    assert_eq!(listed.entry.as_deref(), Some("lint"));
    let record = stored_record(&mngr, id).await;
    assert_eq!(record.name_origin, boxes::NameOrigin::Written);
    assert_eq!(record.project_name.as_deref(), Some(project_name.as_str()));
    assert_eq!(record.entry.as_deref(), Some("lint"));
}

/// #4279: a stop of a box whose create is still in flight is refused at
/// each stage of the create, and leaves the create to finish: while the
/// record is `pending`, while it is `materializing`, and while its
/// finalize is queued on the box. The refusal says the box is still being
/// created. The box then comes up `running` with no ending recorded, and a
/// stop after the create stops it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stop_during_create_is_refused_and_leaves_the_create_to_finish() {
    use boxes::core::record::{RecordState, StopEnding};

    let (_state, _cache, mngr) = manager().await;
    let state_of = |mngr: BoxManagerHandle, id: BoxId| async move {
        mngr.get_record(BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the box keeps its record")
            .state()
            .unwrap()
    };
    let refused_stop = |mngr: BoxManagerHandle, id: BoxId| async move {
        let refused = mngr
            .stop_box(id, false)
            .await
            .expect_err("a box still being created is not stopped");
        assert_eq!(refused.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            refused.to_string(),
            format!(
                "Box `{id}` is still being created, so it was not stopped. \
                 Run `min box stop {id}` again once `min ls` shows it running."
            )
        );
    };

    // Pending: created, its loadout not configured yet.
    let id = mngr.create_session(sample_config(), None).await.unwrap();
    assert_eq!(state_of(mngr.clone(), id).await, RecordState::Pending);
    refused_stop(mngr.clone(), id).await;
    assert_eq!(state_of(mngr.clone(), id).await, RecordState::Pending);

    // Materializing: composed, its uploads and finalize still to come.
    let handle = box_handle(&mngr, id).await;
    assert!(
        handle
            .configure_loadout(WireContribution::default())
            .await
            .expect("an empty loadout configures")
            .is_none()
    );
    assert_eq!(state_of(mngr.clone(), id).await, RecordState::Materializing);
    refused_stop(mngr.clone(), id).await;
    assert_eq!(state_of(mngr.clone(), id).await, RecordState::Materializing);

    // The finalize is queued on the box: the stop does not wait for it,
    // and does not take the box from under it.
    let release = handle.hold_for_test().await;
    let finalize = crate::traced::spawn({
        let handle = handle.clone();
        async move { handle.finalize().await }
    });
    handle.until_queued(1).await;
    refused_stop(mngr.clone(), id).await;
    release.send(()).expect("the actor is held");
    finalize
        .await
        .unwrap()
        .expect("the finalize the stops were refused around succeeds");

    // The create finished: the box runs, and no refused stop ended it.
    assert_eq!(state_of(mngr.clone(), id).await, RecordState::Running);
    let mut reader = mngr.box_events(id).await.unwrap();
    let kinds: Vec<_> = reader
        .read_new()
        .unwrap()
        .into_iter()
        .map(|event| event.kind)
        .collect();
    assert!(
        !kinds.contains(&BoxEventType::Exited),
        "a refused stop records no ending: {kinds:?}"
    );

    // A stop once the create has finished stops the box.
    let answer = mngr.stop_box(id, false).await.expect("a running box stops");
    assert_eq!(answer, StopAnswer::Stopped(StopEnding::AtDaemonStart));
    assert!(matches!(
        state_of(mngr.clone(), id).await,
        RecordState::Stopped(_)
    ));
    // Nothing of the box is left busy, so the host stops without --force.
    mngr.shutdown(false)
        .await
        .expect("a stopped box does not block an unforced shutdown");
}

/// Writes each file of the 0.8.0 fixture under `state`, at the path the
/// fixture names relative to the `sessions` directory.
fn write_records_0_8(state: &std::path::Path) {
    let fixture: serde_json_lenient::Value =
        serde_json_lenient::from_str(include_str!("testdata/records_0_8.json")).unwrap();
    let sessions = state.join("sessions");
    for (rel, text) in fixture["files"].as_object().unwrap() {
        let path = sessions.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text.as_str().unwrap()).unwrap();
    }
}

/// A daemon starts over the box records that release 0.8.0 wrote, and
/// lists and shows each box with its name, type, project, entry and
/// state. The running record has no process after the restart, so the
/// start records it as stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_box_records_written_by_0_8() {
    struct Expected {
        name: &'static str,
        box_type: &'static str,
        entry: &'static str,
        state: &'static str,
        reason: Option<&'static str>,
        exit_code: Option<i32>,
        signal: Option<i32>,
    }
    let expected = [
        Expected {
            name: "webapp",
            box_type: "session",
            entry: "default",
            state: "stopped",
            reason: Some("stopped"),
            exit_code: None,
            signal: None,
        },
        Expected {
            name: "notes",
            box_type: "session",
            entry: "default",
            state: "stopped",
            reason: Some("stopped"),
            exit_code: None,
            signal: Some(15),
        },
        Expected {
            name: "task-build-3f2a",
            box_type: "task",
            entry: "build",
            state: "exited",
            reason: Some("exit"),
            exit_code: Some(0),
            signal: None,
        },
        Expected {
            name: "task-check-all-9c1e",
            box_type: "task",
            entry: "check_all",
            state: "exited",
            reason: Some("timeout"),
            exit_code: None,
            signal: None,
        },
    ];
    let state = TempDir::new().unwrap();
    let cache = TempDir::new().unwrap();
    write_records_0_8(state.path());
    let mngr = manager_over(state.path(), cache.path()).await;

    let listed = mngr.list_boxes(None).await.unwrap();
    let names: Vec<_> = listed.iter().map(|entry| entry.name.as_deref()).collect();
    assert_eq!(
        names,
        expected.iter().map(|e| Some(e.name)).collect::<Vec<_>>(),
        "the listing of the 0.8.0 records"
    );
    let root = HostAbsPath::try_new("/home/alice/proj").unwrap();
    for (entry, want) in listed.iter().zip(&expected) {
        let name = want.name;
        assert_eq!(
            entry.box_type.as_deref(),
            Some(want.box_type),
            "{name}: box_type"
        );
        assert_eq!(
            entry.project_root.as_ref(),
            Some(&root),
            "{name}: project_root"
        );
        assert_eq!(
            entry.project_name.as_deref(),
            Some("proj"),
            "{name}: project_name"
        );
        assert_eq!(entry.entry.as_deref(), Some(want.entry), "{name}: entry");
        assert_eq!(
            entry.name_origin,
            boxes::NameOrigin::Written,
            "{name}: name_origin"
        );
        assert_eq!(entry.state, want.state, "{name}: state");
        assert_eq!(entry.reason.as_deref(), want.reason, "{name}: reason");
        assert_eq!(entry.exit_code, want.exit_code, "{name}: exit_code");
        assert_eq!(entry.signal, want.signal, "{name}: signal");

        let shown = mngr
            .show_box(entry.box_id)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{name}: show finds the box"));
        assert_eq!(shown.record, *entry, "{name}: show and list agree");
    }
    assert_eq!(
        mngr.list_boxes(Some(&root)).await.unwrap().len(),
        expected.len(),
        "the project's listing of the 0.8.0 records"
    );
}
