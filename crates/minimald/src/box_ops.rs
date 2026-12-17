//! Build, check and materialize side-ops of a session, which stream updates to subscribers.

use std::{io::ErrorKind::NotFound, sync::Arc};

use futures::StreamExt as _;
use mctx::{Context, PackageSelection};
use op::Runnable as _;
use orchestrator::BuildEvent;
use tokio::{
    sync::{
        Mutex,
        mpsc::{self, error::TrySendError},
    },
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::box_actor::WeakBoxHandle;

#[derive(Debug, Clone)]
pub enum BuildOutcome {
    Success,
    Failed(String),
    Cancelled,
}

#[derive(Debug, Clone)]
pub enum BuildUpdate {
    Event(BuildEvent),
    Finished(BuildOutcome),
}

#[derive(Debug, Clone)]
pub enum CheckOutcome {
    /// `failed` is set when any checker returned [`CheckVerdict::Fail`](check::CheckVerdict::Fail).
    Completed {
        failed: bool,
    },
    Failed(String),
    Cancelled,
}

/// `Checked` delivery is best-effort (see [`Sink::try_send`]), so a slow subscriber can miss
/// one. The `failed` flag on [`CheckOutcome::Completed`] is tallied from every result regardless
/// of delivery, so a dropped update never turns a failing run into a passing one.
#[derive(Debug, Clone)]
pub enum CheckUpdate {
    Checked {
        object: check::CheckObj,
        results: Vec<check::CheckResult>,
    },
    Finished(CheckOutcome),
}

impl CheckUpdate {
    /// [`CheckUpdate::Finished`] renders nothing. Its outcome goes through
    /// [`CheckOutcome::summarize`], which also carries the exit status.
    pub fn render(&self) -> Vec<String> {
        let Self::Checked { object, results } = self else {
            return vec![];
        };
        let mut lines = vec![String::new(), object.to_string()];
        for check in results {
            lines.push(format!("{}...{}", check.check, check.verdict));
            lines.extend(check.err.iter().map(|err| format!("\t{err}")));
        }
        lines
    }
}

impl CheckOutcome {
    /// `None` is a channel that closed without a terminal update. Status 0 is the only success,
    /// 1 is a failure and 130 a cancellation, as on the build path.
    pub fn summarize(outcome: Option<&Self>) -> (u32, String) {
        match outcome {
            Some(Self::Completed { failed: false }) => (0, "check finished".to_string()),
            Some(Self::Completed { failed: true }) => (1, "some checks failed".to_string()),
            Some(Self::Failed(e)) => (1, format!("check failed: {e}")),
            Some(Self::Cancelled) => (130, "check cancelled".to_string()),
            None => (1, "check ended without reporting an outcome".to_string()),
        }
    }
}

#[derive(Debug, Clone)]
pub enum MaterializeOutcome {
    /// `mode` is the source file's unix mode for a [`RawFile`](op::OutputSpec::RawFile) output.
    /// The byte stream carries no mode, so a subscriber landing the bytes in a file must reapply
    /// it.
    Completed {
        bytes: u64,
        mode: Option<u32>,
    },
    /// Any chunks already delivered are a partial artifact and must be discarded.
    Failed(String),
    Cancelled,
}

/// `Chunk` is delivered reliably ([`Sink::send`]) and backpressures the assembly, since a dropped
/// chunk is a corrupt artifact. `Event` is best-effort ([`Sink::try_send`]).
#[derive(Debug, Clone)]
pub enum MaterializeUpdate {
    Event(op::MaterializeEvent),
    Chunk(Vec<u8>),
    Finished(MaterializeOutcome),
}

impl MaterializeUpdate {
    /// `Chunk` renders nothing, and `Finished` goes through [`MaterializeOutcome::summarize`].
    pub fn render(&self) -> Vec<String> {
        match self {
            Self::Event(event) => vec![event.render()],
            Self::Chunk(_) | Self::Finished(_) => vec![],
        }
    }
}

impl MaterializeOutcome {
    pub fn summarize(outcome: Option<&Self>) -> (u32, String) {
        match outcome {
            Some(Self::Completed { bytes, .. }) => (
                0,
                format!("materialized {}", size::Size::from_bytes(*bytes)),
            ),
            Some(Self::Failed(e)) => (1, format!("materialize failed: {e}")),
            Some(Self::Cancelled) => (130, "materialize cancelled".to_string()),
            None => (
                1,
                "materialize ended without reporting an outcome".to_string(),
            ),
        }
    }
}

#[derive(Debug)]
pub(crate) enum Sink<T> {
    Structured(mpsc::Sender<T>),
}

impl<T> Sink<T> {
    /// A full or disconnected sink drops the update rather than blocking the op.
    pub fn try_send(&self, u: T) -> Result<(), TrySendError<T>> {
        match self {
            Self::Structured(s) => s.try_send(u),
        }
    }

    /// Awaits channel capacity, so the update is not dropped under backpressure. Errors only if
    /// the subscriber has gone away.
    pub async fn send(&self, u: T) -> Result<(), mpsc::error::SendError<T>> {
        match self {
            Self::Structured(s) => s.send(u).await,
        }
    }
}

pub(crate) type BuildSink = Sink<BuildUpdate>;
pub(crate) type CheckSink = Sink<CheckUpdate>;
pub(crate) type MaterializeSink = Sink<MaterializeUpdate>;

#[derive(Debug)]
struct Inner<T> {
    sinks: Vec<Sink<T>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckOpts {
    pub packages: bool,
    pub stacks: bool,
    pub fix: bool,
    pub filter_names: Vec<String>,
    pub skip_checkers: Vec<String>,
}

impl CheckOpts {
    /// Every bare word is an object-name filter, and with no kind flag every kind is checked.
    ///
    /// A token that starts with a dash and is not a known flag is an error. As a filter it would
    /// match no object, so the run would check nothing and report success.
    pub fn from_args(args: &str) -> Result<Self, String> {
        let (mut packages, mut stacks, mut fix) = (false, false, false);
        let mut filter_names = Vec::new();

        for token in args.split_whitespace() {
            match token {
                "--packages" => packages = true,
                "--stacks" => stacks = true,
                "--fix" => fix = true,
                // Any leading dash, not just `--`: no real package or stack directory is named
                // that way.
                flag if flag.starts_with('-') => {
                    return Err(format!(
                        "unknown flag `{flag}` \
                         (expected --packages, --profiles, --stacks, or --fix)"
                    ));
                }
                name => filter_names.push(name.to_string()),
            }
        }

        if !packages && !stacks {
            (packages, stacks) = (true, true);
        }

        Ok(Self {
            packages,
            stacks,
            fix,
            filter_names,
            // No flag exposes this yet; checkers are skipped by name only from
            // `mip check --skip`.
            skip_checkers: vec![],
        })
    }
}

/// Runs on the blocking assembly thread, hence `blocking_send`. A full channel stalls the
/// assembly instead of buffering an unbounded amount of image in the daemon.
struct ChunkWriter {
    tx: mpsc::Sender<Vec<u8>>,
}

impl std::io::Write for ChunkWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tx.blocking_send(buf.to_vec()).map_err(|_| {
            // Stops the assembly rather than grinding out an image nobody
            // will receive.
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "materialize stream has no receiver",
            )
        })?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Returning when every subscriber has gone drops `byte_rx`, so the next [`ChunkWriter`] write
/// fails with `BrokenPipe` and unwinds the assembly. Otherwise the artifact would be built in
/// full for nobody.
async fn pump_materialize(
    inner: Arc<Mutex<Inner<MaterializeUpdate>>>,
    mut byte_rx: mpsc::Receiver<Vec<u8>>,
    mut event_rx: futures::channel::mpsc::UnboundedReceiver<op::MaterializeEvent>,
) {
    loop {
        tokio::select! {
            // Bytes win a tie; progress can wait a turn.
            biased;
            Some(chunk) = byte_rx.recv() => {
                let inner = inner.lock().await;
                let mut delivered = false;
                for sink in &inner.sinks {
                    // Waits for capacity on a live subscriber; errors at once
                    // on one that is gone.
                    delivered |= sink
                        .send(MaterializeUpdate::Chunk(chunk.clone()))
                        .await
                        .is_ok();
                }
                if !delivered {
                    tracing::debug!("materialize stream has no subscribers left, stopping");
                    return;
                }
            }
            Some(event) = event_rx.next() => {
                let inner = inner.lock().await;
                for sink in &inner.sinks {
                    let _ = sink.try_send(MaterializeUpdate::Event(event.clone()));
                }
            }
            else => break,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterializeOpts {
    pub output_name: String,
    /// Overrides the output's own architecture, as `mip materialize --arch`.
    pub arch: Option<String>,
}

#[derive(Debug)]
#[allow(dead_code)]
enum Op {
    Build {
        packages: Vec<String>,
        rebuild: bool,
        /// Interior mutability. Users MUST NEVER block while holding
        /// the lock: get in, read/update data, get out.
        inner: Arc<Mutex<Inner<BuildUpdate>>>,
    },
    Check {
        opts: CheckOpts,
        /// Interior mutability. Users MUST NEVER block while holding
        /// the lock: get in, read/update data, get out.
        inner: Arc<Mutex<Inner<CheckUpdate>>>,
    },
    Materialize {
        opts: MaterializeOpts,
        /// Interior mutability. Users MUST NEVER block while holding
        /// the lock: get in, read/update data, get out.
        inner: Arc<Mutex<Inner<MaterializeUpdate>>>,
    },
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct SideOp {
    id: uuid::Uuid,
    box_handle: WeakBoxHandle,

    op: Op,

    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

/// Bounds the wait on a subscriber's terminal update, because shutdown would otherwise hang.
const FINISH_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

async fn finish<T: Clone>(inner: &Mutex<Inner<T>>, update: T) {
    let sinks = {
        let mut inner = inner.lock().await;
        std::mem::take(&mut inner.sinks)
    };
    for sink in &sinks {
        let _ = tokio::time::timeout(FINISH_SEND_TIMEOUT, sink.send(update.clone())).await;
    }
    // `sinks` dropped here → each receiver observes the close.
}

impl SideOp {
    pub fn id(&self) -> &uuid::Uuid {
        &self.id
    }

    pub(crate) async fn shutdown(self) {
        self.cancel.cancel();
        if let Err(e) = self.handle.await {
            tracing::warn!(error = %e, "sop shutdown unexpected error on join");
        }
    }

    /// Only the box actor may call this.
    pub(crate) async fn spawn_build(
        box_handle: WeakBoxHandle,
        box_name: String,
        rebuild: bool,
        pkgs: Vec<String>,
        ctx: Context,
        buffer: usize,
    ) -> Result<(Self, mpsc::Receiver<BuildUpdate>), std::io::Error> {
        let (tx, rx) = mpsc::channel(buffer);
        let sop = Self::new_build(
            box_handle,
            box_name,
            rebuild,
            pkgs,
            ctx,
            vec![BuildSink::Structured(tx)],
        )
        .await?;
        Ok((sop, rx))
    }

    async fn new_build(
        box_handle: WeakBoxHandle,
        box_name: String,
        rebuild: bool,
        pkgs: Vec<String>,
        ctx: Context,
        sinks: Vec<BuildSink>,
    ) -> Result<Self, std::io::Error> {
        // `graph_from_all_packages` is CPU-heavy, run on blocking pool.
        let (ctx, graph_result) = crate::traced::spawn_blocking(move || {
            let mut ctx = ctx;
            let r = ctx.graph_from_all_packages().map_err(|e| e.to_string());

            (ctx, r)
        })
        .await
        .map_err(std::io::Error::other)?;
        let mut graph = graph_result.map_err(std::io::Error::other)?;
        graph.top_levels = pkgs
            .as_bsrs(&graph)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        let cancel = CancellationToken::new();
        let inner = Arc::new(Mutex::new(Inner { sinks }));

        let handle = {
            let build_cancel = cancel.clone();
            let cancel_flag = cancel.clone();
            let pump_inner = inner.clone();
            let build_inner = inner.clone();
            crate::traced::spawn(async move {
                let mut ctx = ctx;
                let (log_tx, mut log_rx) = futures::channel::mpsc::unbounded::<BuildEvent>();

                let pump = crate::traced::spawn(async move {
                    while let Some(event) = log_rx.next().await {
                        let inner = pump_inner.lock().await;
                        for sink in &inner.sinks {
                            let _ = sink.try_send(BuildUpdate::Event(event.clone()));
                        }
                    }
                });

                // `mctx::Error` holds nickel `Rc`s and is `!Send`, so reduce it to a string
                // right away, and nothing non-`Send` is held across the `pump.await` below.
                let build_err = match ctx
                    .build_graph_with_cancel(&graph, rebuild, Some(log_tx), build_cancel)
                    .await
                {
                    Ok(()) => None,
                    Err(e) => {
                        tracing::warn!("session build failed: {e}");
                        Some(e.to_string())
                    }
                };
                drop(pump.await);

                // A build that returned `Ok` is a success even if the token was cancelled
                // afterwards, such as by a `shutdown` racing the `pump.await` drain.
                // Cancellation only reclassifies an errored build, whose error is fallout from
                // tearing the build down.
                let outcome = match build_err {
                    None => BuildOutcome::Success,
                    Some(_) if cancel_flag.is_cancelled() => BuildOutcome::Cancelled,
                    // A build the box refused names the host and the next step.
                    Some(msg) => BuildOutcome::Failed(
                        crate::env::unreachable_source(&msg, &box_name).unwrap_or(msg),
                    ),
                };

                finish(&build_inner, BuildUpdate::Finished(outcome)).await;
            })
        };

        Ok(Self {
            id: uuid::Uuid::now_v7(),
            cancel,
            box_handle,
            op: Op::Build {
                packages: pkgs,
                rebuild,
                inner,
            },
            handle,
        })
    }

    /// Only the box actor may call this.
    pub(crate) async fn spawn_check(
        box_handle: WeakBoxHandle,
        opts: CheckOpts,
        ctx: Context,
        buffer: usize,
    ) -> Result<(Self, mpsc::Receiver<CheckUpdate>), std::io::Error> {
        let (tx, rx) = mpsc::channel(buffer);
        let sop = Self::new_check(box_handle, opts, ctx, vec![CheckSink::Structured(tx)]).await?;
        Ok((sop, rx))
    }

    async fn new_check(
        box_handle: WeakBoxHandle,
        opts: CheckOpts,
        ctx: Context,
        sinks: Vec<CheckSink>,
    ) -> Result<Self, std::io::Error> {
        let dir = ctx
            .minimal_file()
            .dir_path()
            .ok_or(std::io::Error::new(
                NotFound,
                "no minimal.toml in workbench",
            ))?
            .to_path_buf();

        // `graph_from_all_packages` is CPU-heavy, run on blocking pool.
        let (ctx, graph_result) = crate::traced::spawn_blocking(move || {
            let mut ctx = ctx;
            let r = ctx.graph_from_all_packages().map_err(|e| e.to_string());

            (ctx, r)
        })
        .await
        .map_err(std::io::Error::other)?;
        let graph = graph_result.map_err(std::io::Error::other)?;

        let cancel = CancellationToken::new();
        let inner = Arc::new(Mutex::new(Inner { sinks }));

        let handle = {
            let check_cancel = cancel.clone();
            let cancel_flag = cancel.clone();
            let check_opts = opts.clone();
            let check_inner = inner.clone();
            crate::traced::spawn(async move {
                let stream = check::run_checks(
                    (check_opts.packages).then(|| dir.join("packages")),
                    (check_opts.stacks).then(|| dir.join("stacks")),
                    check::CheckCtx::new(
                        check_opts.filter_names,
                        check_opts.skip_checkers,
                        check_opts.fix,
                        Some(Arc::new(tokio::sync::RwLock::new(graph))),
                        ctx.stdlib_dir().to_path_buf(),
                        ctx.local_cache(),
                        ctx.op_tracker(),
                        ctx.daemon_id(),
                    )
                    .with_cancel(check_cancel),
                );

                let mut stream = match stream.map_err(|e| e.to_string()) {
                    Ok(s) => s,
                    Err(msg) => {
                        tracing::warn!("session check failed to start: {msg}");
                        finish(
                            &check_inner,
                            CheckUpdate::Finished(CheckOutcome::Failed(msg)),
                        )
                        .await;
                        return;
                    }
                };

                let mut failed = false;
                let outcome = loop {
                    let Some((object, result)) = stream.next().await else {
                        break CheckOutcome::Completed { failed };
                    };
                    // `check::Error` is `!Send` (nickel `Rc`s), so it must not
                    // outlive this match.
                    let results = match result.map_err(|e| match e {
                        check::Error::Cancelled => None,
                        e => Some(e.to_string()),
                    }) {
                        Ok(results) => results,
                        Err(None) => break CheckOutcome::Cancelled,
                        Err(Some(msg)) => {
                            tracing::warn!("session check failed: {msg}");
                            break CheckOutcome::Failed(msg);
                        }
                    };
                    failed |= results
                        .iter()
                        .any(|r| matches!(r.verdict, check::CheckVerdict::Fail));
                    let inner = check_inner.lock().await;
                    for sink in &inner.sinks {
                        let _ = sink.try_send(CheckUpdate::Checked {
                            object: object.clone(),
                            results: results.clone(),
                        });
                    }
                };
                drop(stream);

                // Classify first: cancelling below would make every `Failed`
                // look like teardown fallout.
                let outcome = match outcome {
                    CheckOutcome::Failed(_) if cancel_flag.is_cancelled() => {
                        CheckOutcome::Cancelled
                    }
                    o => o,
                };

                // Dropping the stream can't reach `StandaloneTestCheck`'s
                // detached task or in-flight blocking checkers; the token can.
                // A `Completed` run has nothing left to stop.
                if !matches!(outcome, CheckOutcome::Completed { .. }) {
                    cancel_flag.cancel();
                }

                finish(&check_inner, CheckUpdate::Finished(outcome)).await;
            })
        };

        Ok(Self {
            id: uuid::Uuid::now_v7(),
            cancel,
            box_handle,
            op: Op::Check { opts, inner },
            handle,
        })
    }

    /// `buffer` bounds the queued updates, and a subscriber that stops draining stalls the
    /// assembly. Only the box actor may call this.
    pub(crate) async fn spawn_materialize(
        box_handle: WeakBoxHandle,
        box_name: String,
        opts: MaterializeOpts,
        ctx: Context,
        buffer: usize,
    ) -> Result<(Self, mpsc::Receiver<MaterializeUpdate>), std::io::Error> {
        let (tx, rx) = mpsc::channel(buffer);
        let sop = Self::new_materialize(
            box_handle,
            box_name,
            opts,
            ctx,
            vec![MaterializeSink::Structured(tx)],
        )
        .await?;
        Ok((sop, rx))
    }

    /// The output is resolved before the op spawns, so a bad name or arch errors to the caller
    /// rather than through a channel it has yet to be handed. The cancel token stops the package
    /// build only, because assembly is not interruptible.
    async fn new_materialize(
        box_handle: WeakBoxHandle,
        box_name: String,
        opts: MaterializeOpts,
        ctx: Context,
        sinks: Vec<MaterializeSink>,
    ) -> Result<Self, std::io::Error> {
        let output = ctx
            .minimal_file()
            .outputs
            .get(&opts.output_name)
            .ok_or_else(|| {
                std::io::Error::new(
                    NotFound,
                    format!("no such output named '{}'", opts.output_name),
                )
            })?
            .clone();

        let target = output
            .target(opts.arch.as_deref())
            .map_err(std::io::Error::other)?;
        let spec = op::OutputSpec::try_from(output.kind.clone())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let top_levels = output.top_levels();

        // Graph construction is CPU-heavy, run on blocking pool.
        let (ctx, graph_result) = crate::traced::spawn_blocking(move || {
            let mut ctx = ctx;
            let r = ctx
                .graph_from_package_names_with_target(top_levels, target)
                .map_err(|e| e.to_string());

            (ctx, r)
        })
        .await
        .map_err(std::io::Error::other)?;
        let graph = graph_result.map_err(std::io::Error::other)?;

        let cancel = CancellationToken::new();
        let inner = Arc::new(Mutex::new(Inner { sinks }));
        let name = opts.output_name.clone();

        let handle = {
            let build_cancel = cancel.clone();
            let cancel_flag = cancel.clone();
            let pump_inner = inner.clone();
            let op_inner = inner.clone();
            crate::traced::spawn(async move {
                let mut ctx = ctx;

                let build_err = match ctx
                    .build_graph_with_cancel(&graph, false, None, build_cancel)
                    .await
                {
                    Ok(()) => None,
                    Err(e) => {
                        tracing::warn!("session materialize build failed: {e}");
                        Some(e.to_string())
                    }
                };
                if let Some(msg) = build_err {
                    let outcome = match cancel_flag.is_cancelled() {
                        true => MaterializeOutcome::Cancelled,
                        false => MaterializeOutcome::Failed(
                            crate::env::unreachable_source(&msg, &box_name).unwrap_or(msg),
                        ),
                    };
                    finish(&op_inner, MaterializeUpdate::Finished(outcome)).await;
                    return;
                }
                if cancel_flag.is_cancelled() {
                    finish(
                        &op_inner,
                        MaterializeUpdate::Finished(MaterializeOutcome::Cancelled),
                    )
                    .await;
                    return;
                }

                let (event_tx, event_rx) =
                    futures::channel::mpsc::unbounded::<op::MaterializeEvent>();
                // Bounded, so a slow subscriber stalls the assembly rather
                // than growing a whole image in memory.
                let (byte_tx, byte_rx) = mpsc::channel::<Vec<u8>>(3);

                let pump = crate::traced::spawn(pump_materialize(pump_inner, byte_rx, event_rx));

                // Assembly blocks its thread, so keep it off the async
                // workers; its internal `rayon` scope needs a runtime entered.
                let cache = ctx.local_cache();
                let ot = ctx.op_tracker();
                let daemon_id = ctx.daemon_id();
                let runtime = tokio::runtime::Handle::current();
                let result = crate::traced::spawn_blocking(move || {
                    let _rt = runtime.enter();
                    let opts = op::Options {
                        cache,
                        graph: &graph,
                        exec_base: "/invalid".into(),
                        ot,
                        daemon_id,
                    };
                    // `tar` writes in small pieces; one send per 512-byte
                    // header would be all overhead. `op::Materialize` flushes.
                    let sink =
                        std::io::BufWriter::with_capacity(4 * 1024, ChunkWriter { tx: byte_tx });
                    futures::executor::block_on(
                        op::Materialize {
                            name,
                            spec,
                            sink: op::Sink::Writer(Box::new(sink)),
                            events: Some(event_tx),
                        }
                        .run(&opts),
                    )
                    .map_err(|e| e.to_string())
                })
                .await;
                let _ = pump.await;

                let outcome = match result {
                    Ok(Ok(report)) => MaterializeOutcome::Completed {
                        bytes: report.bytes,
                        mode: report.mode,
                    },
                    Ok(Err(msg)) => {
                        tracing::warn!("session materialize failed: {msg}");
                        match cancel_flag.is_cancelled() {
                            true => MaterializeOutcome::Cancelled,
                            false => MaterializeOutcome::Failed(msg),
                        }
                    }
                    Err(e) => MaterializeOutcome::Failed(format!("materialize task failed: {e}")),
                };

                finish(&op_inner, MaterializeUpdate::Finished(outcome)).await;
            })
        };

        Ok(Self {
            id: uuid::Uuid::now_v7(),
            cancel,
            box_handle,
            op: Op::Materialize { opts, inner },
            handle,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use check::{CheckObj, CheckResult, CheckVerdict};

    #[test]
    fn check_opts_default_to_every_kind() {
        assert_eq!(
            CheckOpts::from_args("").unwrap(),
            CheckOpts {
                packages: true,
                stacks: true,
                fix: false,
                filter_names: vec![],
                skip_checkers: vec![],
            }
        );
    }

    #[test]
    fn check_opts_kind_flag_excludes_the_others() {
        let opts = CheckOpts::from_args("--packages").unwrap();
        assert!(opts.packages);
        assert!(!opts.stacks, "an explicit --packages excludes stacks");
    }

    #[test]
    fn check_opts_collect_flags_and_filters() {
        let opts = CheckOpts::from_args("uroot --fix  busybox --stacks").unwrap();
        assert_eq!(opts.filter_names, vec!["uroot", "busybox"]);
        assert!(opts.fix);
        assert!(opts.stacks && !opts.packages);
    }

    #[test]
    fn check_opts_reject_unknown_flags() {
        for args in ["--packags", "--fix --stacsk", "-p uroot", "uroot --verbose"] {
            let err = CheckOpts::from_args(args)
                .expect_err("an unrecognized flag must not parse as a filter");
            assert!(
                err.contains("unknown flag"),
                "expected an unknown-flag error for {args:?}, got {err:?}",
            );
        }
    }

    #[test]
    fn check_opts_keep_bare_words_as_filters() {
        let opts = CheckOpts::from_args("some-pkg other.pkg under_score")
            .expect("dashes inside a name are fine");
        assert_eq!(
            opts.filter_names,
            vec!["some-pkg", "other.pkg", "under_score"]
        );
    }

    #[test]
    fn chunk_writer_buffers_small_writes_into_one_chunk() {
        use std::io::Write as _;

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(3);
        let mut w = std::io::BufWriter::with_capacity(4 * 1024, ChunkWriter { tx });
        w.write_all(b"hello ").unwrap();
        w.write_all(b"world").unwrap();
        w.flush().unwrap();
        drop(w);

        let mut chunks = Vec::new();
        while let Some(chunk) = rx.blocking_recv() {
            chunks.push(chunk);
        }
        assert_eq!(
            chunks,
            vec![b"hello world".to_vec()],
            "two small writes under the buffer size must arrive as one chunk"
        );
    }

    #[tokio::test]
    async fn materialize_pump_stops_and_poisons_the_writer_when_nobody_is_left() {
        let (sub_tx, sub_rx) = mpsc::channel::<MaterializeUpdate>(4);
        let inner = Arc::new(Mutex::new(Inner {
            sinks: vec![Sink::Structured(sub_tx)],
        }));
        let (byte_tx, byte_rx) = mpsc::channel::<Vec<u8>>(3);
        let (event_tx, event_rx) = futures::channel::mpsc::unbounded();

        drop(sub_rx);

        let pump = crate::traced::spawn(pump_materialize(inner, byte_rx, event_rx));
        byte_tx.send(vec![1, 2, 3]).await.expect("pump is alive");

        tokio::time::timeout(std::time::Duration::from_secs(5), pump)
            .await
            .expect("the pump must not hang once its subscribers are gone")
            .expect("the pump must not panic");

        assert!(
            byte_tx.send(vec![4]).await.is_err(),
            "the pump's exit must close the byte channel, so the assembly's \
             next write fails instead of continuing"
        );
        drop(event_tx);
    }

    #[test]
    fn chunk_writer_fails_once_the_receiver_is_gone() {
        use std::io::Write as _;

        let (tx, rx) = mpsc::channel::<Vec<u8>>(3);
        drop(rx);

        let err = ChunkWriter { tx }
            .write(b"x")
            .expect_err("a write with no receiver must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn materialize_outcome_summarizes_status_and_message() {
        let (status, message) =
            MaterializeOutcome::summarize(Some(&MaterializeOutcome::Completed {
                bytes: 3_170_893,
                mode: None,
            }));
        assert_eq!((status, message.as_str()), (0, "materialized 3.02 MiB"));

        assert_eq!(
            MaterializeOutcome::summarize(Some(&MaterializeOutcome::Cancelled)).0,
            130
        );
        assert_eq!(
            MaterializeOutcome::summarize(Some(&MaterializeOutcome::Failed("boom".into()))).0,
            1
        );
        assert_eq!(MaterializeOutcome::summarize(None).0, 1);
    }

    #[test]
    fn materialize_update_renders_progress_but_not_the_outcome() {
        assert_eq!(
            MaterializeUpdate::Event(op::MaterializeEvent::Architecture {
                arch: "arm64".to_string()
            })
            .render(),
            vec!["OCI image architecture: arm64".to_string()]
        );
        assert!(
            MaterializeUpdate::Finished(MaterializeOutcome::Completed {
                bytes: 1,
                mode: None
            })
            .render()
            .is_empty()
        );
        assert!(
            MaterializeUpdate::Chunk(vec![0x1f, 0x8b])
                .render()
                .is_empty()
        );
    }

    #[test]
    fn checked_update_renders_heading_then_indented_errors() {
        let lines = CheckUpdate::Checked {
            object: CheckObj::Package("uroot".to_string()),
            results: vec![
                CheckResult {
                    check: "fmt".into(),
                    verdict: CheckVerdict::Pass,
                    err: vec![],
                },
                CheckResult {
                    check: "parse".into(),
                    verdict: CheckVerdict::Fail,
                    err: vec!["build.ncl: bad".to_string()],
                },
            ],
        }
        .render();

        assert_eq!(
            lines,
            vec![
                "".to_string(),
                "package: uroot".to_string(),
                "fmt...Pass".to_string(),
                "parse...Fail".to_string(),
                "\tbuild.ncl: bad".to_string(),
            ]
        );
    }

    #[test]
    fn finished_update_renders_nothing() {
        assert!(
            CheckUpdate::Finished(CheckOutcome::Completed { failed: false })
                .render()
                .is_empty()
        );
    }

    #[test]
    fn only_a_clean_run_summarizes_as_success() {
        let status = |o: CheckOutcome| CheckOutcome::summarize(Some(&o)).0;

        assert_eq!(status(CheckOutcome::Completed { failed: false }), 0);
        assert_eq!(status(CheckOutcome::Completed { failed: true }), 1);
        assert_eq!(status(CheckOutcome::Failed("boom".into())), 1);
        assert_eq!(status(CheckOutcome::Cancelled), 130);
        assert_eq!(CheckOutcome::summarize(None).0, 1);
    }
}
