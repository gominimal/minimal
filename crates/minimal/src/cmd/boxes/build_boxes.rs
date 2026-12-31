//! Makes a box's build table on this machine, from the project's upstreams at its own pins, and
//! hands it to the host side at creation. On a VM-backed host the table goes to the VM host daemon
//! on the control socket, which the guest cannot write. A box asks by spec hash alone, so nothing
//! it changes later reaches the table. Nothing here stops an activation.

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use minimald_rpc::{
    BoxControlReply, BoxControlRequest, BuildGrant, BuildGrantTable, Errorable,
    FileBuildTableRequest, PrepareBuildBoxes, PrepareBuildBoxesRequest, PrepareBuildBoxesResponse,
};

use crate::GlobalArgs;

/// The host's control socket takes request lines of at most 64 KiB.
const FILING_BYTES: usize = 48 * 1024;

/// A whole registry recurses past a runtime thread's stack.
const EVALUATION_STACK: usize = 128 * 1024 * 1024;

/// How long a start waits for the evaluation once it needs the table, at `PrepareBuildBoxes`. The
/// evaluation starts at the beginning of the activation, so the upload and the compose run beside it
/// first. One that has to fetch an upstream can take longer. The box then gets no table and nothing
/// files one later.
const EVALUATION_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

pub(crate) struct BuildBoxActivation {
    pub(crate) session_id: boxes::SessionId,
    pub(crate) control_sock: Option<PathBuf>,
    pub(crate) task_addresses: Vec<std::net::Ipv4Addr>,
    pub(crate) network: boxes::NetworkMode,
    /// The evaluation [`BuildTableEvaluation::start`] began earlier in the activation.
    pub(crate) build_table: BuildTableEvaluation,
}

pub(crate) async fn prepare_build_boxes(
    client: &mut minimal_client::Client,
    activation: BuildBoxActivation,
) {
    prepare_build_boxes_with(activation, async |request| {
        client.oneshot_rpc::<PrepareBuildBoxes>(request).await
    })
    .await;
}

async fn prepare_build_boxes_with(
    activation: BuildBoxActivation,
    send: impl AsyncFnOnce(
        PrepareBuildBoxesRequest,
    ) -> anyhow::Result<Errorable<PrepareBuildBoxesResponse>>,
) {
    let (table, _outcome) = activation.build_table.table(EVALUATION_BOUND).await;
    let table = hand_over(
        activation.control_sock.as_deref(),
        activation.session_id,
        activation.network == boxes::NetworkMode::NoNet,
        table,
    )
    .await;
    let prepared = send(PrepareBuildBoxesRequest {
        session_id: activation.session_id,
        task_addresses: activation.task_addresses,
        table,
    })
    .await;
    match prepared {
        Ok(Errorable::Ok(_)) => {}
        Ok(Errorable::Err { error }) => {
            tracing::info!(%error, "the daemon did not take the box's build table");
        }
        Err(error) => tracing::info!(error = %format!("{error:#}"), "could not reach the daemon"),
    }
}

/// How a box's build-table evaluation ended. It is the `outcome` of the `build_table` span and of
/// the line logged when the table is collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TableOutcome {
    /// The project evaluated, and the table is its grants.
    Evaluated,
    /// A box with no network gets no table, and nothing is evaluated.
    NoNetwork,
    /// The evaluation failed or ended without a table. The table is empty.
    Failed,
    /// The evaluation was not done within the bound. The table is empty.
    TimedOut,
}

impl TableOutcome {
    const fn name(self) -> &'static str {
        match self {
            Self::Evaluated => "evaluated",
            Self::NoNetwork => "no_network",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
        }
    }
}

struct Evaluated {
    table: anyhow::Result<BuildGrantTable>,
    took: std::time::Duration,
}

enum Evaluating {
    NoNetwork,
    Running(tokio::sync::oneshot::Receiver<Evaluated>),
    Unstarted(anyhow::Error),
}

/// The evaluation of a box's build table, on a thread of its own from the start of the activation
/// until the table is collected at `PrepareBuildBoxes`. Neither the upload nor the compose is
/// waited on: the evaluation reads the project on this machine, not the session's workspace. A
/// timed-out evaluation still runs to its end on its thread, and its table is dropped.
pub(crate) struct BuildTableEvaluation {
    evaluating: Evaluating,
    span: tracing::Span,
}

impl BuildTableEvaluation {
    /// Starts evaluating the project at `project_dir` for the target the box builds for, so the
    /// table's hashes are the ones the box asks with.
    pub(crate) fn start(
        global: &GlobalArgs,
        project_dir: &Path,
        network: boxes::NetworkMode,
    ) -> Self {
        let mut config = mctx::ConfigBuilder::new().with_repo_dir(project_dir);
        if let Some(dir) = &global.minimal_dir {
            config = config.with_state_dir(dir).with_cache_dir(dir);
        }
        let config = config.build().context("configuring the evaluation");
        Self::start_with(network, move || evaluate_table(config?))
    }

    fn start_with(
        network: boxes::NetworkMode,
        evaluate: impl FnOnce() -> anyhow::Result<BuildGrantTable> + Send + 'static,
    ) -> Self {
        let span = tracing::info_span!(
            "build_table",
            outcome = tracing::field::Empty,
            grants = tracing::field::Empty,
            evaluation_ms = tracing::field::Empty,
            waited_ms = tracing::field::Empty,
        );
        if network == boxes::NetworkMode::NoNet {
            return Self {
                evaluating: Evaluating::NoNetwork,
                span,
            };
        }
        let started = std::time::Instant::now();
        let (send, evaluated) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("build-table".to_string())
            .stack_size(EVALUATION_STACK)
            .spawn(move || {
                let table = evaluate();
                drop(send.send(Evaluated {
                    table,
                    took: started.elapsed(),
                }));
            });
        let evaluating = match spawned {
            Ok(_) => Evaluating::Running(evaluated),
            Err(error) => {
                Evaluating::Unstarted(anyhow::Error::from(error).context("starting the evaluation"))
            }
        };
        Self { evaluating, span }
    }

    /// The table, waiting for the evaluation at most `bound` from now. A table the evaluation could
    /// not make, or did not make in time, is empty, and the box's builds follow its own rules.
    pub(crate) async fn table(self, bound: std::time::Duration) -> (BuildGrantTable, TableOutcome) {
        use tracing::Instrument as _;
        let Self { evaluating, span } = self;
        let waiting = std::time::Instant::now();
        let (table, outcome, took) = match evaluating {
            Evaluating::NoNetwork => (BuildGrantTable::new(), TableOutcome::NoNetwork, None),
            Evaluating::Unstarted(error) => {
                span.in_scope(|| {
                    tracing::info!(
                        outcome = TableOutcome::Failed.name(),
                        error = %format!("{error:#}"),
                        "could not evaluate the project's packages"
                    );
                });
                (BuildGrantTable::new(), TableOutcome::Failed, None)
            }
            Evaluating::Running(evaluated) => {
                match tokio::time::timeout(bound, evaluated)
                    .instrument(span.clone())
                    .await
                {
                    Ok(Ok(Evaluated {
                        table: Ok(table),
                        took,
                    })) => (table, TableOutcome::Evaluated, Some(took)),
                    Ok(Ok(Evaluated {
                        table: Err(error),
                        took,
                    })) => {
                        span.in_scope(|| {
                            tracing::info!(
                                outcome = TableOutcome::Failed.name(),
                                error = %format!("{error:#}"),
                                "could not evaluate the project's packages"
                            );
                        });
                        (BuildGrantTable::new(), TableOutcome::Failed, Some(took))
                    }
                    Ok(Err(_closed)) => {
                        span.in_scope(|| {
                            tracing::info!(
                                outcome = TableOutcome::Failed.name(),
                                "the evaluation of the project's packages ended without a table"
                            );
                        });
                        (BuildGrantTable::new(), TableOutcome::Failed, None)
                    }
                    Err(_elapsed) => {
                        // Loud, as the box's builds then follow its own rules rather than their
                        // grants. The start goes on regardless.
                        span.in_scope(|| {
                            tracing::warn!(
                                outcome = TableOutcome::TimedOut.name(),
                                bound = ?bound,
                                "the evaluation of the project's packages took too long; the \
                                 box's builds follow its own rules"
                            );
                        });
                        (BuildGrantTable::new(), TableOutcome::TimedOut, None)
                    }
                }
            }
        };
        let waited_ms = waiting.elapsed().as_millis();
        span.record("outcome", outcome.name());
        span.record("grants", table.len());
        span.record("waited_ms", waited_ms);
        if let Some(took) = took {
            span.record("evaluation_ms", took.as_millis());
        }
        span.in_scope(|| {
            tracing::info!(
                outcome = outcome.name(),
                grants = table.len(),
                evaluation_ms = took.map(|took| took.as_millis()),
                waited_ms,
                "made the box's build table"
            );
        });
        (table, outcome)
    }
}

/// The row a host-address box's builds attach under, asked of the VM host daemon from the start of
/// the activation ([`crate::hold_requester_build_row`]) and collected with the build table.
pub(crate) struct RequesterBuildRow(tokio::task::JoinHandle<Vec<std::net::Ipv4Addr>>);

impl RequesterBuildRow {
    pub(crate) fn start(
        control_sock: Option<PathBuf>,
        session_id: boxes::SessionId,
        network: boxes::NetworkMode,
        declared: Option<boxes::EgressPolicy>,
        opt_out: bool,
    ) -> Self {
        use tracing::Instrument as _;
        Self(tokio::spawn(
            async move {
                crate::hold_requester_build_row(
                    control_sock.as_deref(),
                    session_id,
                    network,
                    declared.as_ref(),
                    opt_out,
                )
                .await
            }
            .instrument(tracing::info_span!("hold_build_row")),
        ))
    }

    /// The row's task addresses, or none when it was not registered.
    pub(crate) async fn task_addresses(self) -> Vec<std::net::Ipv4Addr> {
        self.0.await.unwrap_or_else(|error| {
            tracing::info!(%error, "the registration of the row of the box's builds did not finish");
            Vec::new()
        })
    }
}

/// Registers a row for the box's builds when the daemon reports it has none. The VM host daemon
/// takes the row's rules from those it holds for the box, and no table is filed. The box's own
/// rules are admitted first, as an attach does, because a VM host daemon that restarted holds none
/// for the box and refuses the row without them.
pub(crate) async fn register_missing_build_row(
    host: &crate::cmd::list::LocalHost,
    box_id: boxes::SessionId,
) {
    if host.provider != crate::cmd::list::LOCAL_MINVMD_PROVIDER {
        return;
    }
    let mut client = match super::address::box_host_client(host).await {
        Ok(client) => client,
        Err(error) => {
            tracing::info!(error = %format!("{error:#}"), "could not reach the daemon");
            return;
        }
    };
    let shown = match client
        .oneshot_rpc::<minimald_rpc::ShowBox>(minimald_rpc::ShowBoxRequest { id: box_id })
        .await
    {
        Ok(Errorable::Ok(shown)) => shown,
        Ok(Errorable::Err { error }) => {
            tracing::info!(%error, "could not read the box");
            return;
        }
        Err(error) => {
            tracing::info!(error = %format!("{error:#}"), "could not reach the daemon");
            return;
        }
    };
    register_missing_build_row_with(
        super::vm_host::control_sock_beside(&host.sock).as_deref(),
        box_id,
        &shown,
        async || admit_box_rules(&host.sock, box_id).await,
        async |request| client.oneshot_rpc::<PrepareBuildBoxes>(request).await,
    )
    .await;
}

async fn admit_box_rules(sock: &Path, box_id: boxes::SessionId) {
    match super::vm_host::attached_box_record(sock, box_id).await {
        Ok(record) => {
            super::vm_host::rehold_held_name_before_attach(
                paths::HostKind::Minvmd,
                sock,
                box_id,
                record.as_ref(),
            )
            .await;
        }
        Err(error) => tracing::info!(
            error = %format!("{error:#}"),
            "could not read the box's record to admit its rules"
        ),
    }
}

async fn register_missing_build_row_with(
    control_sock: Option<&Path>,
    box_id: boxes::SessionId,
    shown: &minimald_rpc::ShowBoxResponse,
    admit: impl AsyncFnOnce(),
    send: impl AsyncFnOnce(
        PrepareBuildBoxesRequest,
    ) -> anyhow::Result<Errorable<PrepareBuildBoxesResponse>>,
) -> bool {
    let (true, Some(sock)) = (shown.missing_build_row, control_sock) else {
        return false;
    };
    admit().await;
    let request = BoxControlRequest::RegisterBuildRow(minimald_rpc::RegisterBuildRowRequest {
        session_id: box_id,
    });
    let asked = minimal_client::box_registration::control_request_with_vm_host(sock, request);
    let task_addresses =
        match tokio::time::timeout(minimal_client::box_registration::BOX_CONTROL_TIMEOUT, asked)
            .await
        {
            Ok(Ok(BoxControlReply::Registered(registered))) => registered.task_addresses,
            Ok(Ok(BoxControlReply::Error { error })) => {
                tracing::info!(
                    box_id = %box_id,
                    "the VM host daemon registered no row for the box's builds: {error}"
                );
                return false;
            }
            Ok(Ok(reply)) => {
                tracing::info!(
                    box_id = %box_id,
                    ?reply,
                    "the VM host daemon registered no row for the box's builds"
                );
                return false;
            }
            Ok(Err(error)) => {
                tracing::info!(
                    box_id = %box_id,
                    error = %format!("{error:#}"),
                    "could not register the row of the box's builds"
                );
                return false;
            }
            Err(_elapsed) => {
                tracing::info!(
                    box_id = %box_id,
                    "the VM host daemon did not answer the registration of the row of the box's \
                     builds in time"
                );
                return false;
            }
        };
    if task_addresses.is_empty() {
        return false;
    }
    tracing::info!(box_id = %box_id, "registered the row of the box's builds");
    match send(PrepareBuildBoxesRequest {
        session_id: box_id,
        task_addresses,
        table: None,
    })
    .await
    {
        Ok(Errorable::Ok(_)) => {}
        Ok(Errorable::Err { error }) => {
            tracing::info!(%error, "the daemon did not take the addresses of the box's builds");
        }
        Err(error) => tracing::info!(error = %format!("{error:#}"), "could not reach the daemon"),
    }
    true
}

async fn hand_over(
    control_sock: Option<&Path>,
    session_id: boxes::SessionId,
    no_network: bool,
    table: BuildGrantTable,
) -> Option<BuildGrantTable> {
    match control_sock {
        Some(sock) if no_network => {
            file_no_network_with_vm_host(sock, session_id).await;
            None
        }
        Some(sock) => {
            file_with_vm_host(
                sock,
                session_id,
                table,
                minimal_client::box_registration::BOX_CONTROL_TIMEOUT,
            )
            .await;
            None
        }
        None => Some(table),
    }
}

fn evaluate_table(config: mctx::Config) -> anyhow::Result<BuildGrantTable> {
    let mut ctx = mctx::Context::new(config).map_err(|e| anyhow::anyhow!("{e}"))?;
    let graph = ctx
        .graph_from_all_packages_with_target(common::Target::of_a_box())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(op::build_box::build_grant_table(&graph)
        .into_iter()
        .map(|(hash, grant)| {
            let grant = BuildGrant {
                sources: grant.sources,
                internet: grant.internet,
            };
            (hash, grant)
        })
        .collect())
}

async fn file_with_vm_host(
    sock: &Path,
    session_id: boxes::SessionId,
    table: BuildGrantTable,
    bound: std::time::Duration,
) {
    let deadline = tokio::time::Instant::now() + bound;
    for table in filings(table) {
        let request = BoxControlRequest::FileBuildTable(FileBuildTableRequest {
            session_id,
            table,
            no_network: false,
        });
        let filed = minimal_client::box_registration::control_request_with_vm_host(sock, request);
        match tokio::time::timeout_at(deadline, filed).await {
            Ok(Ok(BoxControlReply::BuildTable { .. })) => {}
            Ok(Ok(reply)) => {
                tracing::info!(?reply, "the VM host daemon did not take a build table");
            }
            Ok(Err(error)) => {
                tracing::info!(error = %format!("{error:#}"), "could not file a build table");
            }
            Err(_elapsed) => {
                tracing::info!(
                    bound = ?bound,
                    "the VM host daemon did not answer the build table filing in time"
                );
                return;
            }
        }
    }
}

async fn file_no_network_with_vm_host(sock: &Path, session_id: boxes::SessionId) {
    let request = BoxControlRequest::FileBuildTable(FileBuildTableRequest {
        session_id,
        table: BuildGrantTable::new(),
        no_network: true,
    });
    let filed = minimal_client::box_registration::control_request_with_vm_host(sock, request);
    match tokio::time::timeout(minimal_client::box_registration::BOX_CONTROL_TIMEOUT, filed).await {
        Ok(Ok(BoxControlReply::BuildTable { .. })) => {}
        Ok(Ok(reply)) => tracing::info!(?reply, "the VM host daemon did not take the box's mode"),
        Ok(Err(error)) => {
            tracing::info!(error = %format!("{error:#}"), "could not file the box's mode");
        }
        Err(_elapsed) => tracing::info!("the VM host daemon did not answer the box's mode in time"),
    }
}

fn filings(table: BuildGrantTable) -> Vec<BuildGrantTable> {
    let mut filings = Vec::new();
    let mut part = BuildGrantTable::new();
    let mut bytes = 0;
    for (hash, grant) in table {
        let size = hash.len()
            + 64
            + grant
                .sources
                .iter()
                .map(|source| source.len() + 3)
                .sum::<usize>();
        if bytes + size > FILING_BYTES && !part.is_empty() {
            filings.push(std::mem::take(&mut part));
            bytes = 0;
        }
        bytes += size;
        part.insert(hash, grant);
    }
    if !part.is_empty() {
        filings.push(part);
    }
    filings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_table_files_under_the_request_line_limit() {
        let table: BuildGrantTable = (0..4000)
            .map(|at| {
                let grant = BuildGrant {
                    sources: vec![format!("https://downloads.example.org/{at}/pkg.tar.gz")],
                    internet: false,
                };
                (format!("{at:064x}"), grant)
            })
            .collect();
        let parts = filings(table.clone());
        assert!(parts.len() > 1);
        for part in &parts {
            let request = BoxControlRequest::FileBuildTable(FileBuildTableRequest {
                session_id: boxes::SessionId::mint(),
                table: part.clone(),
                no_network: false,
            });
            let line = serde_json_lenient::to_string(&request).unwrap();
            assert!(line.len() < 64 * 1024, "{}", line.len());
        }
        let joined: BuildGrantTable = parts.into_iter().flatten().collect();
        assert_eq!(joined, table);
    }

    /// A stand-in evaluation that runs only once the test lets it, and says when it has started.
    fn held_evaluation(
        table: anyhow::Result<BuildGrantTable>,
    ) -> (
        BuildTableEvaluation,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (started, has_started) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let evaluation = BuildTableEvaluation::start_with(boxes::NetworkMode::HostNet, move || {
            let _ = started.send(());
            let _ = released.recv();
            table
        });
        (evaluation, has_started, release)
    }

    #[tokio::test]
    async fn the_evaluation_runs_before_the_table_is_asked_for() {
        // An evaluation longer than the bound, started well before the table is asked for: it is
        // done by then only if it ran beside the work in between, as it does beside the upload and
        // the compose.
        let evaluation = BuildTableEvaluation::start_with(boxes::NetworkMode::HostNet, || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            Ok(one_grant())
        });
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let (table, outcome) = evaluation
            .table(std::time::Duration::from_millis(100))
            .await;
        assert_eq!(outcome, TableOutcome::Evaluated);
        assert_eq!(table, one_grant());
    }

    #[tokio::test]
    async fn the_bound_counts_from_when_the_table_is_asked_for() {
        // An evaluation that has already run longer than the bound still gets the whole bound once
        // the start asks for its table.
        let bound = std::time::Duration::from_secs(1);
        let (evaluation, has_started, release) = held_evaluation(Ok(one_grant()));
        has_started
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the evaluation starts on its own");
        tokio::time::sleep(bound + std::time::Duration::from_millis(500)).await;
        let late = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let _ = release.send(());
        });
        let (table, outcome) = evaluation.table(bound).await;
        late.join().unwrap();
        assert_eq!(outcome, TableOutcome::Evaluated);
        assert_eq!(table, one_grant());
    }

    #[tokio::test]
    async fn an_evaluation_past_its_bound_leaves_an_empty_table() {
        let bound = std::time::Duration::from_millis(50);
        let (evaluation, _has_started, release) = held_evaluation(Ok(one_grant()));
        let started = std::time::Instant::now();
        let (table, outcome) = evaluation.table(bound).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(outcome, TableOutcome::TimedOut);
        assert!(table.is_empty(), "{table:?}");
        // The evaluation runs to its end on its own thread, and its table goes nowhere.
        let _ = release.send(());
    }

    #[tokio::test]
    async fn a_failed_evaluation_leaves_an_empty_table() {
        let bound = std::time::Duration::from_secs(30);
        let failing = BuildTableEvaluation::start_with(boxes::NetworkMode::HostNet, || {
            Err(anyhow::anyhow!("no graph"))
        });
        let (table, outcome) = failing.table(bound).await;
        assert_eq!(outcome, TableOutcome::Failed);
        assert!(table.is_empty());

        let panicking = BuildTableEvaluation::start_with(boxes::NetworkMode::HostNet, || {
            panic!("the evaluation dies")
        });
        let (table, outcome) = panicking.table(bound).await;
        assert_eq!(
            outcome,
            TableOutcome::Failed,
            "a dead evaluation ends the wait"
        );
        assert!(table.is_empty());
    }

    #[tokio::test]
    async fn a_box_with_no_network_evaluates_nothing() {
        let evaluated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran = std::sync::Arc::clone(&evaluated);
        let evaluation = BuildTableEvaluation::start_with(boxes::NetworkMode::NoNet, move || {
            ran.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(one_grant())
        });
        let (table, outcome) = evaluation.table(std::time::Duration::from_secs(5)).await;
        assert_eq!(outcome, TableOutcome::NoNetwork);
        assert!(table.is_empty());
        assert!(
            !evaluated.load(std::sync::atomic::Ordering::SeqCst),
            "a `none` box's project is not evaluated"
        );

        let own_ip =
            BuildTableEvaluation::start_with(boxes::NetworkMode::OwnIp, || Ok(one_grant()));
        assert_eq!(
            own_ip.table(std::time::Duration::from_secs(30)).await,
            (one_grant(), TableOutcome::Evaluated)
        );
    }

    fn one_grant() -> BuildGrantTable {
        [(
            "1".repeat(64),
            BuildGrant {
                sources: vec!["https://downloads.example.org/a.tar.gz".to_string()],
                internet: false,
            },
        )]
        .into()
    }

    async fn fake_vm_host(
        sock: &Path,
        reply: BoxControlReply,
    ) -> std::sync::Arc<std::sync::Mutex<Vec<BoxControlRequest>>> {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::UnixListener::bind(sock).unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = std::sync::Arc::clone(&seen);
        let reply = serde_json_lenient::to_string(&reply).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut lines = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                if lines.read_line(&mut line).await.is_err() {
                    return;
                }
                kept.lock()
                    .unwrap()
                    .push(serde_json_lenient::from_str(line.trim()).unwrap());
                let mut writer = lines.into_inner();
                drop(writer.write_all(format!("{reply}\n").as_bytes()).await);
            }
        });
        seen
    }

    #[tokio::test]
    async fn the_table_goes_to_the_vm_host_or_to_the_daemon() {
        let id = boxes::SessionId::mint();
        assert_eq!(
            hand_over(None, id, false, one_grant()).await,
            Some(one_grant())
        );

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let seen = fake_vm_host(&sock, BoxControlReply::BuildTable { build_table: true }).await;
        assert_eq!(hand_over(Some(&sock), id, false, one_grant()).await, None);
        let seen = seen.lock().unwrap();
        let [BoxControlRequest::FileBuildTable(filed)] = seen.as_slice() else {
            panic!("one filing: {seen:?}");
        };
        assert_eq!(filed.session_id, id);
        assert_eq!(filed.table, one_grant());
    }

    #[tokio::test]
    async fn an_unreachable_vm_host_files_nothing_and_the_start_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("absent.sock");
        assert_eq!(
            hand_over(Some(&sock), boxes::SessionId::mint(), false, one_grant()).await,
            None
        );
    }

    #[tokio::test]
    async fn a_silent_vm_host_holds_the_filing_only_to_its_bound() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("silent.sock");
        let listener = tokio::net::UnixListener::bind(&sock).unwrap();
        let held = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                open.push(stream);
            }
        });
        let started = std::time::Instant::now();
        file_with_vm_host(
            &sock,
            boxes::SessionId::mint(),
            one_grant(),
            std::time::Duration::from_millis(100),
        )
        .await;
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        held.abort();
    }

    #[tokio::test]
    async fn a_host_address_box_holds_a_build_row_on_its_own_rules() {
        let id = boxes::SessionId::mint();
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let addresses = vec![std::net::Ipv4Addr::new(192, 168, 127, 40)];
        let seen = fake_vm_host(
            &sock,
            BoxControlReply::Registered(minimald_rpc::RegisteredBox {
                switch_address: std::net::Ipv4Addr::new(192, 168, 127, 39),
                loopback_address: std::net::Ipv4Addr::new(127, 0, 0, 39),
                box_id: boxes::BoxId::mint(),
                task_addresses: addresses.clone(),
            }),
        )
        .await;
        let hold = |sock: Option<&Path>, mode, declared: Option<boxes::EgressPolicy>| {
            let sock = sock.map(Path::to_path_buf);
            async move {
                crate::hold_requester_build_row(sock.as_deref(), id, mode, declared.as_ref(), false)
                    .await
            }
        };
        let listed = boxes::EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(vec!["downloads.example.org".to_string()]),
            allow_protocols: None,
            deny_subnets: None,
        };

        assert!(
            hold(None, boxes::NetworkMode::HostNet, Some(listed.clone()))
                .await
                .is_empty()
        );
        assert!(
            hold(Some(&sock), boxes::NetworkMode::OwnIp, Some(listed.clone()))
                .await
                .is_empty()
        );
        assert!(
            hold(
                Some(&sock),
                boxes::NetworkMode::HostNet,
                Some(boxes::EgressPolicy::deny_all())
            )
            .await
            .is_empty()
        );
        assert!(seen.lock().unwrap().is_empty(), "nothing to register");

        assert_eq!(
            hold(
                Some(&sock),
                boxes::NetworkMode::HostNet,
                Some(listed.clone())
            )
            .await,
            addresses
        );
        let registered = seen.lock().unwrap().clone();
        let [BoxControlRequest::Register(request)] = registered.as_slice() else {
            panic!("one registration: {registered:?}");
        };
        assert_eq!(request.name, minimald_rpc::requester_build_row_name(id));
        assert_eq!(request.egress, Some(listed.clone()));
        assert!(!request.host_ip);

        let absent = dir.path().join("absent.sock");
        assert!(
            hold(Some(&absent), boxes::NetworkMode::HostNet, Some(listed))
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_box_with_no_network_files_no_table() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let seen = fake_vm_host(&sock, BoxControlReply::BuildTable { build_table: true }).await;
        let id = boxes::SessionId::mint();
        assert_eq!(hand_over(Some(&sock), id, true, one_grant()).await, None);
        let seen = seen.lock().unwrap();
        let [BoxControlRequest::FileBuildTable(filed)] = seen.as_slice() else {
            panic!("one filing: {seen:?}");
        };
        assert_eq!(filed.session_id, id);
        assert!(filed.no_network);
        assert!(filed.table.is_empty(), "no table is filed");
    }

    #[test]
    fn an_empty_table_files_nothing() {
        assert!(filings(BuildGrantTable::new()).is_empty());
    }

    /// Packages come from a directory upstream, so evaluation reaches no network.
    fn fixture_project() -> tempfile::TempDir {
        let packages = Path::new(env!("CARGO_MANIFEST_DIR")).join("../mctx/testdata/fakepkgs");
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("minimal.toml"),
            format!("[upstream]\ndir = {:?}\n", packages.display().to_string()),
        )
        .unwrap();
        project
    }

    fn activation(
        control_sock: Option<PathBuf>,
        network: boxes::NetworkMode,
        build_table: BuildTableEvaluation,
    ) -> BuildBoxActivation {
        BuildBoxActivation {
            session_id: boxes::SessionId::mint(),
            control_sock,
            task_addresses: vec![std::net::Ipv4Addr::new(192, 168, 127, 40)],
            network,
            build_table,
        }
    }

    fn global_in(state: &Path) -> GlobalArgs {
        GlobalArgs {
            minimal_dir: Some(state.to_path_buf()),
            ..GlobalArgs::default()
        }
    }

    #[tokio::test]
    async fn the_table_is_the_projects_own_evaluation() {
        let bound = std::time::Duration::from_secs(120);
        let state = tempfile::tempdir().unwrap();
        let global = global_in(state.path());
        let project = fixture_project();
        let (table, outcome) =
            BuildTableEvaluation::start(&global, project.path(), boxes::NetworkMode::HostNet)
                .table(bound)
                .await;
        assert_eq!(outcome, TableOutcome::Evaluated, "the project evaluates");
        assert!(table.is_empty(), "{table:?}");

        std::fs::write(project.path().join("minimal.toml"), "[upstream\n").unwrap();
        let (table, outcome) =
            BuildTableEvaluation::start(&global, project.path(), boxes::NetworkMode::HostNet)
                .table(bound)
                .await;
        assert_eq!(outcome, TableOutcome::Failed);
        assert!(table.is_empty());
    }

    #[tokio::test]
    async fn the_daemon_gets_the_addresses_and_the_native_table() {
        let sent = std::sync::Mutex::new(Vec::new());
        let stand_in = || {
            async |request: PrepareBuildBoxesRequest| {
                sent.lock().unwrap().push(request);
                Ok(Errorable::Ok(PrepareBuildBoxesResponse {}))
            }
        };
        let evaluated =
            || BuildTableEvaluation::start_with(boxes::NetworkMode::HostNet, || Ok(one_grant()));

        let native = activation(None, boxes::NetworkMode::HostNet, evaluated());
        let id = native.session_id;
        prepare_build_boxes_with(native, stand_in()).await;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let filed = fake_vm_host(&sock, BoxControlReply::BuildTable { build_table: true }).await;
        let on_vm = activation(Some(sock), boxes::NetworkMode::HostNet, evaluated());
        let on_vm_id = on_vm.session_id;
        prepare_build_boxes_with(on_vm, stand_in()).await;

        let sent = sent.lock().unwrap();
        let [native, on_vm] = sent.as_slice() else {
            panic!("two requests: {sent:?}");
        };
        assert_eq!(native.session_id, id);
        assert_eq!(
            native.task_addresses,
            [std::net::Ipv4Addr::new(192, 168, 127, 40)]
        );
        assert_eq!(native.table, Some(one_grant()));
        assert_eq!(on_vm.table, None, "the VM host daemon has the table");
        let filed = filed.lock().unwrap();
        let [BoxControlRequest::FileBuildTable(filing)] = filed.as_slice() else {
            panic!("one filing: {filed:?}");
        };
        assert_eq!(filing.session_id, on_vm_id);
        assert_eq!(filing.table, one_grant());
    }

    #[tokio::test(start_paused = true)]
    async fn a_timed_out_evaluation_still_prepares_the_box() {
        // A start the evaluation keeps past its bound goes on: the daemon gets the box's addresses
        // and an empty table, so the box's builds follow its own rules.
        let (release, released) = std::sync::mpsc::channel::<()>();
        let held = BuildTableEvaluation::start_with(boxes::NetworkMode::HostNet, move || {
            let _ = released.recv();
            Ok(one_grant())
        });
        let sent = std::sync::Mutex::new(Vec::new());
        prepare_build_boxes_with(
            activation(None, boxes::NetworkMode::HostNet, held),
            async |request: PrepareBuildBoxesRequest| {
                sent.lock().unwrap().push(request);
                Ok(Errorable::Ok(PrepareBuildBoxesResponse {}))
            },
        )
        .await;
        let _ = release.send(());
        let sent = sent.lock().unwrap();
        let [request] = sent.as_slice() else {
            panic!("one request: {sent:?}");
        };
        assert_eq!(request.table, Some(BuildGrantTable::new()));
        assert_eq!(
            request.task_addresses,
            [std::net::Ipv4Addr::new(192, 168, 127, 40)]
        );
    }

    #[tokio::test]
    async fn the_build_row_is_registered_before_it_is_collected() {
        let id = boxes::SessionId::mint();
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let addresses = vec![std::net::Ipv4Addr::new(192, 168, 127, 41)];
        let seen = fake_vm_host(
            &sock,
            BoxControlReply::Registered(minimald_rpc::RegisteredBox {
                switch_address: std::net::Ipv4Addr::new(192, 168, 127, 39),
                loopback_address: std::net::Ipv4Addr::new(127, 0, 0, 39),
                box_id: boxes::BoxId::mint(),
                task_addresses: addresses.clone(),
            }),
        )
        .await;
        let declared = boxes::EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(vec!["downloads.example.org".to_string()]),
            allow_protocols: None,
            deny_subnets: None,
        };
        let row = RequesterBuildRow::start(
            Some(sock),
            id,
            boxes::NetworkMode::HostNet,
            Some(declared.clone()),
            false,
        );
        // The registration goes ahead while the activation does other work.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while seen.lock().unwrap().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the row is registered without being awaited"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(row.task_addresses().await, addresses);
        let registered = seen.lock().unwrap().clone();
        let [BoxControlRequest::Register(request)] = registered.as_slice() else {
            panic!("one registration: {registered:?}");
        };
        assert_eq!(request.name, minimald_rpc::requester_build_row_name(id));
        assert_eq!(request.egress, Some(declared));

        let no_host = RequesterBuildRow::start(
            None,
            boxes::SessionId::mint(),
            boxes::NetworkMode::HostNet,
            None,
            false,
        );
        assert!(no_host.task_addresses().await.is_empty());
    }

    fn shown(id: boxes::SessionId, missing: bool) -> minimald_rpc::ShowBoxResponse {
        let mut shown: minimald_rpc::ShowBoxResponse = serde_json_lenient::from_str(&format!(
            r#"{{"record":{{"box_id":"{id}","state":"running","project_root":"/project"}}}}"#
        ))
        .unwrap();
        shown.missing_build_row = missing;
        shown
    }

    #[tokio::test]
    async fn a_box_with_no_build_row_registers_one_at_its_start() {
        let id = boxes::SessionId::mint();
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        let addresses = vec![std::net::Ipv4Addr::new(192, 168, 127, 40)];
        let seen = fake_vm_host(
            &sock,
            BoxControlReply::Registered(minimald_rpc::RegisteredBox {
                switch_address: std::net::Ipv4Addr::new(192, 168, 127, 39),
                loopback_address: std::net::Ipv4Addr::new(127, 0, 0, 39),
                box_id: boxes::BoxId::mint(),
                task_addresses: addresses.clone(),
            }),
        )
        .await;
        let sent = std::sync::Mutex::new(Vec::new());
        let stand_in = || {
            async |request: PrepareBuildBoxesRequest| {
                sent.lock().unwrap().push(request);
                Ok(Errorable::Ok(PrepareBuildBoxesResponse {}))
            }
        };

        let admitted = std::sync::Mutex::new(Vec::new());
        let admit = || async || admitted.lock().unwrap().push(seen.lock().unwrap().len());

        assert!(
            !register_missing_build_row_with(
                Some(&sock),
                id,
                &shown(id, false),
                admit(),
                stand_in()
            )
            .await
        );
        assert!(
            !register_missing_build_row_with(None, id, &shown(id, true), admit(), stand_in()).await
        );
        assert!(sent.lock().unwrap().is_empty());
        assert!(seen.lock().unwrap().is_empty());
        assert!(
            admitted.lock().unwrap().is_empty(),
            "a box with a row, or on a host with no VM, admits nothing"
        );

        assert!(
            register_missing_build_row_with(Some(&sock), id, &shown(id, true), admit(), stand_in())
                .await
        );
        assert_eq!(
            *admitted.lock().unwrap(),
            [0],
            "the box's rules are admitted once, before the row is asked for (#3938)"
        );
        assert_eq!(
            *seen.lock().unwrap(),
            [BoxControlRequest::RegisterBuildRow(
                minimald_rpc::RegisterBuildRowRequest { session_id: id }
            )],
            "the VM host daemon is asked by box alone, and no table is filed"
        );
        let sent = sent.lock().unwrap();
        let [request] = sent.as_slice() else {
            panic!("one request: {sent:?}");
        };
        assert_eq!(request.session_id, id);
        assert_eq!(request.task_addresses, addresses);
        assert_eq!(request.table, None, "the daemon gets no table");
    }

    #[tokio::test]
    async fn no_build_row_without_the_vm_hosts_rules() {
        let id = boxes::SessionId::mint();
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("control.sock");
        fake_vm_host(
            &sock,
            BoxControlReply::Error {
                error: "no rules".to_string(),
            },
        )
        .await;
        let sent = std::sync::Mutex::new(Vec::new());
        let stand_in = async |request: PrepareBuildBoxesRequest| {
            sent.lock().unwrap().push(request);
            Ok(Errorable::Ok(PrepareBuildBoxesResponse {}))
        };
        assert!(
            !register_missing_build_row_with(
                Some(&sock),
                id,
                &shown(id, true),
                async || {},
                stand_in
            )
            .await
        );
        assert!(sent.lock().unwrap().is_empty());
    }
}
