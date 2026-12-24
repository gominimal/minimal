use std::path::PathBuf;

use crate::{
    Backend, Deliverable, DeliverableInner, DeliverableRef, DeliverableState, Orchestrator,
    SharedHandle, StateHandle,
};
use common::SpecHash;
use common::fetchers::AnyBackend;
use either::Either;
use futures::channel::mpsc;
use graph::{BinProvider, BuildSpecRef, Graph, SubsetInput};
use lcache::{Cache, CacheErr, DirCacheEntry, EntryMeta, LocalDir, MetaInner, PendingDir};
use op::{Runnable, SourceFetcher};
use ot::OpTracker;
use rcache::RemoteCache;
use tokio::sync::{Semaphore, SemaphorePermit};
use tracing::Instrument as _;

use crate::Error;

/// The specific event described by a [BuildEvent].
#[derive(Debug, Clone)]
pub enum BuildEventInner {
    /// A line of text on stdout or stderr. You can identify the build by correlating
    /// the `idx` field in the containing structure with that of an earlier
    /// [BuildEventInner::Start] message.
    Log { is_stderr: bool, line: String },
    /// An indication that a package is being fetched to the local cache.
    Hydrate { name: String, spec_hash: String },
    /// A build of the described package has started.
    Start {
        name: String,
        full_build: bool,
        spec_hash: String,
    },
    /// The build has finished. You can identify the build by correlating
    /// the `idx` field in the containing structure with that of an earlier
    /// [BuildEventInner::Start] message.
    Stop,
}

/// Something that happens during a build run. The `idx` field identifies the build in question.
#[derive(Debug, Clone)]
pub struct BuildEvent {
    pub idx: usize,
    pub inner: BuildEventInner,
}

/// An [`tokio::io::AsyncWrite`] adapter that buffers bytes and sends complete
/// lines as [`BuildLogLine`] items through an [`mpsc::UnboundedSender`].
struct SinkWriter {
    sender: mpsc::UnboundedSender<BuildEvent>,
    idx: usize,
    is_stderr: bool,
    buf: Vec<u8>,
}

impl SinkWriter {
    fn new(sender: mpsc::UnboundedSender<BuildEvent>, idx: usize, is_stderr: bool) -> Self {
        Self {
            sender,
            idx,
            is_stderr,
            buf: Vec::new(),
        }
    }

    fn emit_lines(&mut self) {
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
            let _ = self.sender.unbounded_send(BuildEvent {
                idx: self.idx,
                inner: BuildEventInner::Log {
                    is_stderr: self.is_stderr,
                    line,
                },
            });
            self.buf.drain(..=pos);
        }
    }

    fn emit_remaining(&mut self) {
        if !self.buf.is_empty() {
            let line = String::from_utf8_lossy(&self.buf).into_owned();
            let _ = self.sender.unbounded_send(BuildEvent {
                idx: self.idx,
                inner: BuildEventInner::Log {
                    is_stderr: self.is_stderr,
                    line,
                },
            });
            self.buf.clear();
        }
    }
}

impl tokio::io::AsyncWrite for SinkWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        self.buf.extend_from_slice(buf);
        self.emit_lines();
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        self.emit_remaining();
        std::task::Poll::Ready(Ok(()))
    }
}

impl Drop for SinkWriter {
    fn drop(&mut self) {
        self.emit_remaining();
    }
}

/// Waits for `permits` of the backend's build slots, in a `build.slot_wait`
/// span (fields `permits`, and `available`: the free slots when the wait
/// began), and records the wait in milliseconds as `slot_wait_ms` on the
/// current span, the deliverable's `build` span.
///
/// The wait runs inside the `build` span but before the build's first phase
/// (`build.inputs.hydrate`), so without its own span it shows in a trace as
/// an unlabelled gap at the start of the build; with a busy backend it is
/// most of the span.
async fn acquire_build_slot(sema: &Semaphore, permits: u32) -> SemaphorePermit<'_> {
    let start = std::time::Instant::now();
    let span = tracing::info_span!(
        "build.slot_wait",
        permits,
        available = sema.available_permits(),
    );
    let permit = sema
        .acquire_many(permits)
        .instrument(span)
        .await
        .expect("the build semaphore is never closed");
    tracing::Span::current().record(
        "slot_wait_ms",
        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    );
    permit
}

/// A type which implements [Backend] by building everything locally.
#[derive(Debug)]
pub struct LocalBackend<SF: SourceFetcher + 'static> {
    pub(crate) sf: SF,
    pub(crate) output_base: PathBuf,
    pub(crate) remote_cache: Option<RemoteCache<AnyBackend>>,
    pub(crate) build_semaphore: Semaphore,
    pub(crate) num_concurrent_builds: usize,
    pub(crate) log_sink: Option<mpsc::UnboundedSender<BuildEvent>>,
    pub(crate) ot: Option<OpTracker>,
    pub(crate) cancel: tokio_util::sync::CancellationToken,
    /// The build boxes of the box these builds run for, if any.
    /// Every spec build this backend schedules runs in one of them.
    pub(crate) build_boxes: Option<std::sync::Arc<dyn op::BuildBoxes>>,
}

impl<SF: SourceFetcher> Backend for LocalBackend<SF> {
    type Artifact = Either<(PendingDir, EntryMeta), DirCacheEntry<LocalDir>>;

    async fn build(
        dr: DeliverableRef,
        bsr: BuildSpecRef,
        spec_hash: SpecHash,
        dependencies: Vec<DeliverableRef>,
        shared_hnd: &mut SharedHandle<Self>,
        state_hnd: &mut StateHandle<Self>,
    ) -> Result<Self::Artifact, Error> {
        let (dep_paths, breaker_build, cost, depended_on_by) = {
            let s = state_hnd.lock().await;
            // Each layer keeps what it is (package, subset outputs, hash), so the sandbox can
            // link it by name: its path is a temporary directory when it was made in this run.
            let dep_paths: Vec<(BuildSpecRef, Vec<String>, SpecHash, PathBuf)> = dependencies
                .into_iter()
                .map(|dr| match s.get(&dr).unwrap() {
                    Deliverable {
                        inner,
                        depended_on_by: _,
                        state: DeliverableState::Complete(a),
                    } => {
                        let path = match a {
                            Either::Left((pd, _meta)) => pd.path().to_path_buf(),
                            Either::Right(c) => c.path().to_path_buf(),
                        };
                        let (bsr, outputs, hash) = match inner {
                            DeliverableInner::Build { bsr, spec_hash, .. }
                            | DeliverableInner::CacheFill { bsr, spec_hash } => {
                                (*bsr, Vec::new(), spec_hash.clone())
                            }
                            DeliverableInner::Subset {
                                subset, spec_hash, ..
                            } => (subset.from, subset.outputs.to_vec(), spec_hash.clone()),
                        };
                        (bsr, outputs, hash, path)
                    }
                    _ => unreachable!(),
                })
                .collect();
            let d = s.get(&dr).unwrap();
            let (breaker_build, cost, depended_on_by) =
                if let DeliverableInner::Build {
                    full_build, cost, ..
                } = d.inner
                {
                    (!full_build, cost, d.depended_on_by)
                } else {
                    unreachable!()
                };
            drop(s);

            (dep_paths, breaker_build, cost, depended_on_by)
        };
        // Dropping the guard hands the lock to the next waiter and wakes it into this worker's
        // LIFO slot, which no other worker steals, so it runs only once this poll returns. What
        // follows (input hydrate, sandbox setup) can run synchronously for seconds to minutes
        // before its first await parks, so yield first: otherwise every build queued on the lock,
        // and every finished build waiting to mark itself complete, waits behind this hydrate.
        tokio::task::yield_now().await;

        let shared_hnd2 = shared_hnd.clone();
        let artifact = async move {
            let shared = shared_hnd2.inner().read().await;
            let permit = acquire_build_slot(
                &shared.backend.build_semaphore,
                cost.min(shared.backend.num_concurrent_builds) as u32,
            )
            .await;
            let log_sink = shared.backend.log_sink.clone();
            let name = shared.graph.get(&bsr).unwrap().name.clone();
            log_sink.as_ref().iter().for_each(|s| {
                s.unbounded_send(BuildEvent {
                    idx: dr.inner_idx(),
                    inner: BuildEventInner::Start {
                        name: name.clone(),
                        full_build: !breaker_build,
                        spec_hash: spec_hash.0.to_hex().to_string(),
                    },
                })
                .ok();
            });
            let override_deps = dep_paths
                .into_iter()
                .map(|(dep, outputs, hash, path)| {
                    let name = op::layer_name(&shared.graph, &dep, Some(&outputs[..]), &hash);
                    (name, path)
                })
                .collect();
            let mut b = op::SpecBuild {
                override_deps: Some(override_deps),
                spec: &bsr,
                remote_fetcher: &shared.backend.sf,
                stdout_writer: log_sink.as_ref().map(
                    |s| -> Box<dyn tokio::io::AsyncWrite + Unpin + Send + Sync> {
                        Box::new(SinkWriter::new(s.clone(), dr.inner_idx(), false))
                    },
                ),
                stderr_writer: log_sink.as_ref().map(
                    |s| -> Box<dyn tokio::io::AsyncWrite + Unpin + Send + Sync> {
                        Box::new(SinkWriter::new(s.clone(), dr.inner_idx(), true))
                    },
                ),
                cancel: shared.backend.cancel.clone(),
                cpu_weight: Some(
                    ((3 * cost + 60 + depended_on_by * cost.max(1) * 25) as u64).min(10000),
                ),
                build_box: shared.backend.build_boxes.as_ref().map(|boxes| {
                    boxes.build_box(
                        &name,
                        op::build_box::declared_packages(&shared.graph, &bsr),
                        &spec_hash,
                        true,
                    )
                }),
                patched: false,
            };

            // The run ends the build box when the build ends, and also when
            // this task is aborted before then.
            let run = op::BuildBoxRun::start(
                shared.backend.build_boxes.clone(),
                b.build_box.clone(),
                &name,
                spec_hash.clone(),
            );
            let res = b
                .run(&op::Options {
                    cache: shared.cache.clone(),
                    graph: &shared.graph,
                    ot: shared.backend.ot.clone(),
                    exec_base: shared.backend.output_base.clone(),
                    daemon_id: shared.daemon_id.clone(),
                })
                .await;
            run.end().await;
            log_sink.as_ref().iter().for_each(|s| {
                s.unbounded_send(BuildEvent {
                    idx: dr.inner_idx(),
                    inner: BuildEventInner::Stop,
                })
                .ok();
            });
            drop(permit);
            drop(shared);
            res.map_err(|e| Error::BuildFailed(name, e))
        }
        .await?;

        {
            let shared = shared_hnd.inner().read().await;
            let build = shared.graph.get(&bsr).unwrap();
            Ok(Either::Left((
                artifact.outputs,
                EntryMeta {
                    breaker_build,
                    inner: MetaInner::Spec(build.name.clone()),
                    origin: Some(build.from.as_ref().clone()),
                    build_ms: Some(artifact.build_ms),
                    ..Default::default()
                },
            )))
        }
    }

    async fn cache_hydrate(
        dr: DeliverableRef,
        bsr: BuildSpecRef,
        spec_hash: SpecHash,
        shared_hnd: &mut SharedHandle<Self>,
        _state_hnd: &mut StateHandle<Self>,
    ) -> Result<Self::Artifact, Error> {
        {
            let s = shared_hnd.inner().read().await;
            let cache_res = s.cache.read_dir(&spec_hash);
            drop(s);
            if let Ok(cd) = cache_res {
                return Ok(Either::Right(cd));
            }
        }

        let shared_hnd2 = shared_hnd.clone();
        async move {
            let shared = shared_hnd2.inner().read().await;
            let sema = shared.fetch_semaphore.acquire().await;
            let res = if let Some(remote_cache) = shared.backend.remote_cache.as_ref() {
                let build = shared.graph.get(&bsr).unwrap();

                let log_sink = shared.backend.log_sink.clone();
                log_sink.as_ref().iter().for_each(|s| {
                    s.unbounded_send(BuildEvent {
                        idx: dr.inner_idx(),
                        inner: BuildEventInner::Hydrate {
                            name: build.name.clone(),
                            spec_hash: spec_hash.0.to_hex().to_string(),
                        },
                    })
                    .ok();
                });

                match remote_cache
                    .materialize(&spec_hash, &shared.cache, build.name.as_str())
                    .await
                {
                    Ok((fetch_time, pending_dir)) => Ok(Either::Left((
                        pending_dir,
                        EntryMeta {
                            inner: MetaInner::Spec(build.name.clone()),
                            fetched: true,
                            fetch_ms: Some(fetch_time.as_millis() as usize),
                            origin: Some(build.from.as_ref().clone()),
                            ..Default::default()
                        },
                    ))),
                    // The index lists an artifact the store no longer has, and rcache has already
                    // logged it. This deliverable is a cache fill with no build to fall back on,
                    // so the spec goes back for a re-plan that treats it as uncached.
                    Err(rcache::Error::NotFound { .. }) => Err(Error::DanglingCacheHit(vec![bsr])),
                    Err(e) => Err(Error::Other(anyhow::anyhow!("{}: {e}", build.name))),
                }
            } else {
                Err(Error::Cache(CacheErr::NotFound))
            };
            drop(sema);
            drop(shared);
            res
        }
        .await
    }

    async fn materialize_subset(
        _dr: DeliverableRef,
        subset: SubsetInput,
        build: DeliverableRef,
        _spec_hash: SpecHash,
        shared_hnd: &mut SharedHandle<Self>,
        state_hnd: &mut StateHandle<Self>,
    ) -> Result<Self::Artifact, Error> {
        let (build_dir, build_bsr) = {
            let deliverable = state_hnd.lock_for_deliverable(&build).await;
            (
                if let DeliverableState::Complete(ref a) = deliverable.state {
                    match a {
                        Either::Left((pd, _meta)) => pd.path().to_path_buf(),
                        Either::Right(cd) => cd.path().to_path_buf(),
                    }
                } else {
                    return Err(Error::Cache(CacheErr::NotFound));
                },
                match deliverable.inner {
                    DeliverableInner::Build { bsr, .. } => bsr,
                    DeliverableInner::CacheFill { bsr, .. } => bsr,
                    _ => unreachable!(),
                },
            )
        };
        // As in build: let the lock's next waiter run before the synchronous subset copy.
        tokio::task::yield_now().await;

        let shared_hnd2 = shared_hnd.clone();
        let subset2 = subset.clone();
        let pending_dir = async move {
            let shared = shared_hnd2.inner().read().await;
            let res = op::SubsetBuild {
                from_dir: Some(build_dir),
                subset: &subset2,
            }
            .run(&op::Options {
                cache: shared.cache.clone(),
                graph: &shared.graph,
                ot: shared.backend.ot.clone(),
                exec_base: shared.backend.output_base.clone(),
                daemon_id: shared.daemon_id.clone(),
            })
            .await;
            drop(shared);
            res
        }
        .await?;

        let shared = shared_hnd.inner().read().await;
        let build_origin = shared.graph.get(&build_bsr).unwrap().from.clone();
        let subset_spec = subset.as_spec(&shared.graph);
        drop(shared);

        Ok(Either::Left((
            pending_dir,
            EntryMeta {
                inner: MetaInner::Subset(subset_spec),
                origin: Some(build_origin.as_ref().clone()),
                ..Default::default()
            },
        )))
    }
}

impl<SF: SourceFetcher> LocalBackend<SF> {
    /// Creates a new orchestrator for local builds.
    #[allow(clippy::too_many_arguments)]
    pub fn new_orchestrator(
        output_base: PathBuf,
        remote_cache: Option<RemoteCache<AnyBackend>>,
        sf: SF,
        num_concurrent_builds: usize,
        graph: Graph,
        cache: Cache<LocalDir>,
        daemon_id: Option<String>,
        log_sink: Option<mpsc::UnboundedSender<BuildEvent>>,
        ot: Option<OpTracker>,
        cancel: tokio_util::sync::CancellationToken,
        build_boxes: Option<std::sync::Arc<dyn op::BuildBoxes>>,
    ) -> Result<Orchestrator<Self>, Error> {
        Ok(Orchestrator {
            backend: LocalBackend::<SF> {
                output_base,
                remote_cache,
                sf,
                log_sink,
                build_semaphore: Semaphore::new(num_concurrent_builds),
                num_concurrent_builds,
                ot,
                cancel,
                build_boxes,
            },
            graph,
            cache,
            daemon_id,
        })
    }

    /// The build boxes every spec build of this backend runs in, if the
    /// builds run for a box.
    pub fn build_boxes(&self) -> Option<&std::sync::Arc<dyn op::BuildBoxes>> {
        self.build_boxes.as_ref()
    }

    /// Executes a local build with the orchestrator.
    pub async fn run_local_build<BP: BinProvider>(
        orch: Orchestrator<Self>,
        bp: BP,
    ) -> (Vec<(PendingDir, EntryMeta)>, Result<(), Error>) {
        let unsafe_skip_double_builds = std::env::var("MINIMAL_SCIENCE_MODE")
            .is_ok_and(|v| v.eq("yeppers"))
            && std::env::var("UNSAFE_SKIP_DOUBLE_BUILDS").is_ok_and(|v| v.eq("1") || v.eq("true"));

        let (built, result) = orch.run(bp).await;
        (
            built
                .into_iter()
                .filter_map(|a| match (unsafe_skip_double_builds, a) {
                    // We don't actually want to store breaker builds, they are just a stepping stone.
                    (
                        false,
                        Either::Left((
                            _pd,
                            EntryMeta {
                                breaker_build: true,
                                ..
                            },
                        )),
                    ) => None,
                    (_, Either::Left((pd, meta))) => Some((pd, meta)),
                    (_, Either::Right(_cache_dir)) => None,
                })
                .collect(),
            result,
        )
    }
}

#[cfg(test)]
mod slot_wait_tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing_subscriber::layer::{Context, SubscriberExt as _};
    use tracing_subscriber::registry::LookupSpan;

    #[derive(Debug, Clone)]
    struct Seen {
        name: &'static str,
        parent: Option<u64>,
        fields: HashMap<&'static str, String>,
        opened: Instant,
        closed: Option<Instant>,
    }

    impl Seen {
        fn life(&self) -> Duration {
            self.closed
                .expect("span closed")
                .duration_since(self.opened)
        }

        fn ms(&self, field: &str) -> u64 {
            self.fields
                .get(field)
                .unwrap_or_else(|| panic!("{field} missing: {self:?}"))
                .parse()
                .unwrap()
        }
    }

    struct FieldsOf<'a>(&'a mut HashMap<&'static str, String>);

    impl Visit for FieldsOf<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name(), format!("{value:?}"));
        }
    }

    /// Every span's name, parent, fields, and creation and close times.
    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<HashMap<u64, Seen>>>);

    impl<S: tracing::Subscriber + for<'a> LookupSpan<'a>> tracing_subscriber::Layer<S> for Recorder {
        fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
            let mut fields = HashMap::new();
            attrs.record(&mut FieldsOf(&mut fields));
            let seen = Seen {
                name: attrs.metadata().name(),
                parent: ctx
                    .span(id)
                    .and_then(|s| s.parent())
                    .map(|p| p.id().into_u64()),
                fields,
                opened: Instant::now(),
                closed: None,
            };
            self.0.lock().unwrap().insert(id.into_u64(), seen);
        }
        fn on_record(&self, id: &Id, values: &Record<'_>, _: Context<'_, S>) {
            if let Some(seen) = self.0.lock().unwrap().get_mut(&id.into_u64()) {
                values.record(&mut FieldsOf(&mut seen.fields));
            }
        }
        fn on_close(&self, id: Id, _: Context<'_, S>) {
            if let Some(seen) = self.0.lock().unwrap().get_mut(&id.into_u64()) {
                seen.closed = Some(Instant::now());
            }
        }
    }

    impl Recorder {
        /// The one span named `name` whose parent is `parent`.
        fn child(&self, parent: u64, name: &str) -> Seen {
            let spans = self.0.lock().unwrap();
            let found: Vec<_> = spans
                .values()
                .filter(|s| s.name == name && s.parent == Some(parent))
                .cloned()
                .collect();
            assert_eq!(found.len(), 1, "one {name} under {parent}: {spans:#?}");
            found[0].clone()
        }

        fn get(&self, id: u64) -> Seen {
            self.0.lock().unwrap()[&id].clone()
        }
    }

    /// The span the orchestrator runs a local build in, as `deliverable_span` makes it.
    fn build_span(package: &str) -> tracing::Span {
        tracing::info_span!(
            "build",
            package,
            spec_hash = "ab12",
            kind = "build",
            slot_wait_ms = tracing::field::Empty,
        )
    }

    /// A build that waits for slots another build holds shows the wait as a
    /// `build.slot_wait` span under its `build` span, lasting until the slots
    /// are freed, and records it as `slot_wait_ms`; a build that finds its
    /// slots free has a short wait of its own.
    #[tokio::test]
    async fn a_build_waiting_for_a_slot_shows_the_wait_in_its_span() {
        // This test's own dispatcher, and interest rebuilt under it, so a
        // parallel test that registered these callsites first cannot leave
        // them disabled here.
        let recorder = Recorder::default();
        let _default =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(recorder.clone()));
        tracing::callsite::rebuild_interest_cache();

        let hold = Duration::from_millis(150);
        let sema = Semaphore::new(4);

        // Uncontended: all four slots free.
        let free = build_span("free");
        let permit = acquire_build_slot(&sema, 2).instrument(free.clone()).await;
        drop(permit);
        let free = free.id().unwrap().into_u64();

        // Contended: another build holds three of the four slots for `hold`,
        // and this one needs two.
        let held = sema.acquire_many(3).await.unwrap();
        let waiter = build_span("waiter");
        let wait = acquire_build_slot(&sema, 2).instrument(waiter.clone());
        let release = async {
            tokio::time::sleep(hold).await;
            drop(held);
        };
        let (permit, ()) = tokio::join!(wait, release);
        assert_eq!(sema.available_permits(), 2, "the waiter holds two slots");
        drop(permit);
        let waiter_id = waiter.id().unwrap().into_u64();
        drop(waiter);

        let wait = recorder.child(waiter_id, "build.slot_wait");
        assert_eq!(wait.fields["permits"], "2");
        assert_eq!(wait.fields["available"], "1");
        assert!(wait.life() >= hold, "the span lasts the wait: {wait:?}");
        let waited = recorder.get(waiter_id).ms("slot_wait_ms");
        assert!(
            waited >= hold.as_millis() as u64 && waited <= wait.life().as_millis() as u64 + 1,
            "slot_wait_ms {waited} against the span's {:?}",
            wait.life()
        );

        let free_wait = recorder.child(free, "build.slot_wait");
        assert_eq!(free_wait.fields["available"], "4");
        let free_ms = recorder.get(free).ms("slot_wait_ms");
        assert!(
            free_ms < waited,
            "an uncontended wait ({free_ms} ms) is shorter than a contended one ({waited} ms)"
        );
    }
}
