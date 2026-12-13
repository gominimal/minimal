//! Housekeeping the daemon runs on its own clock: cache cleaning and trimming the state volume.
//!
//! A clean runs [`op::CleanCache`] with every live session's packages held back. The data volume
//! is mounted without `discard`, so in the microVM each clean is followed by an `FITRIM`
//! ([`guest::trim_state_volume`](crate::guest::trim_state_volume)), and the trim also runs alone
//! every [`TRIM_INTERVAL`]. [`Maintenance::mainloop`] takes requests one at a time, so two cleans
//! never walk the same cache.

use std::io::ErrorKind;
use std::time::Duration;

use futures::StreamExt;
use futures::channel::mpsc as event_chan;
use op::{CleanCache, CleanEvent, CleanReport, StaleKind};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::box_manager::Responder;
use crate::server::ServerStateHandle;

/// Late enough to stay out of daemon startup, early enough that a daemon that restarts often is
/// still cleaned.
const STARTUP_DELAY: Duration = Duration::from_secs(5 * 60);

/// Measured from the end of the last clean whatever asked for it, so an explicit
/// [`clean_now`](MaintenanceHandle::clean_now) pushes the tick out.
const CLEAN_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// Shorter than [`CLEAN_INTERVAL`] so freed extents return to the host promptly.
const TRIM_INTERVAL: Duration = Duration::from_secs(5 * 60);

const UNUSED_FOR: Duration = Duration::from_secs(5 * 24 * 60 * 60);

#[derive(Debug)]
enum MaintenanceMessage {
    CleanNow {
        older_than: Option<Duration>,
        events: Option<event_chan::UnboundedSender<CleanEvent>>,
        responder: Responder<CleanReport>,
    },
}

struct Maintenance {
    state: ServerStateHandle,
    receiver: mpsc::Receiver<MaintenanceMessage>,
    shutdown: CancellationToken,
    #[cfg(test)]
    standalone_trims: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Maintenance {
    async fn mainloop(mut self) {
        let mut next_tick = Instant::now() + STARTUP_DELAY;
        let mut next_trim = Instant::now() + TRIM_INTERVAL;
        loop {
            // A pending shutdown wins over a due clean (`biased`), so the loop
            // never starts one it would have to be aborted out of.
            tokio::select! {
                biased;
                () = self.shutdown.cancelled() => break,
                msg = self.receiver.recv() => match msg {
                    // Every handle is gone, so nothing can ask for a clean
                    // again. Only reachable if the server state was dropped
                    // without cancelling the token.
                    None => break,
                    Some(MaintenanceMessage::CleanNow { older_than, events, responder }) => {
                        let older_than = older_than.unwrap_or(UNUSED_FOR);
                        // A clean is daemon-internal work: give it a span of its own, so the
                        // session-manager messages it sends (List, then GetSession per active
                        // session) are its children instead of a root trace each.
                        let report = tracing::Instrument::instrument(
                            clean(&self.state, older_than, events),
                            tracing::info_span!("maintenance.clean", trigger = "request"),
                        )
                        .await;
                        // The trim finishes before the caller is answered, so a reply means the
                        // space is back on the host's disk too. It runs even when the clean failed.
                        trim_state_volume_if_mounted(&self.state).await;
                        responder.handle(std::future::ready(report)).await;
                        next_tick = Instant::now() + CLEAN_INTERVAL;
                        // The clean just trimmed; reset the standalone trim
                        // timer so it does not fire right after.
                        next_trim = Instant::now() + TRIM_INTERVAL;
                    }
                },
                () = tokio::time::sleep_until(next_tick) => {
                    // Nobody is waiting on this one; `clean` logged the outcome.
                    let _report = tracing::Instrument::instrument(
                        clean(&self.state, UNUSED_FOR, None),
                        tracing::info_span!("maintenance.clean", trigger = "tick"),
                    )
                    .await;
                    trim_state_volume_if_mounted(&self.state).await;
                    next_tick = Instant::now() + CLEAN_INTERVAL;
                    // The clean just trimmed; reset the standalone trim timer
                    // so it does not fire right after.
                    next_trim = Instant::now() + TRIM_INTERVAL;
                }
                () = tokio::time::sleep_until(next_trim) => {
                    #[cfg(test)]
                    self.standalone_trims
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    trim_state_volume_if_mounted(&self.state).await;
                    next_trim = Instant::now() + TRIM_INTERVAL;
                }
            }
        }
        tracing::debug!("maintenance actor stopped");
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MaintenanceHandle {
    sender: mpsc::Sender<MaintenanceMessage>,
    abort: AbortHandle,
}

impl MaintenanceHandle {
    /// Returns only once the reclaim is complete, the `FITRIM` included. Queues behind a clean in
    /// progress, and `events` stays silent until this request's turn (the trim reports to the
    /// log, not through `events`). `NotConnected` once the actor has stopped.
    pub(crate) async fn clean_now(
        &self,
        older_than: Option<Duration>,
        events: Option<event_chan::UnboundedSender<CleanEvent>>,
    ) -> Result<CleanReport, std::io::Error> {
        let (send, recv) = Responder::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(MaintenanceMessage::CleanNow {
                older_than,
                events,
                responder: send,
            })
            .await;
        recv.await.unwrap_or_else(|_| {
            Err(std::io::Error::new(
                ErrorKind::NotConnected,
                "maintenance actor is gone",
            ))
        })
    }

    /// Stops the actor, including a clean in flight. The shutdown token
    /// already ends it between cleans; this covers the mid-clean case.
    pub(crate) fn abort(&self) {
        self.abort.abort();
    }
}

/// A failed clean is logged and the actor carries on.
pub(crate) fn spawn(state: ServerStateHandle, shutdown: CancellationToken) -> MaintenanceHandle {
    let (sender, receiver) = mpsc::channel(8);
    let actor = Maintenance {
        state,
        receiver,
        shutdown,
        #[cfg(test)]
        standalone_trims: Default::default(),
    };
    // Lives until shutdown: a root of its own (see `traced::spawn_detached`).
    let abort = crate::traced::spawn_detached(
        tracing::info_span!(parent: None, "maintenance"),
        actor.mainloop(),
    )
    .abort_handle();

    MaintenanceHandle { sender, abort }
}

/// The `Shutdown` RPC quiesces the state volume before cancelling the token, so a clean that
/// starts just before a shutdown can still be deleting under the mountpoint as it is synced. The
/// deletes are individually journalled, and the mainloop's `biased` select starts no new clean
/// once the token is cancelled.
async fn clean(
    state: &ServerStateHandle,
    older_than: Duration,
    relay: Option<event_chan::UnboundedSender<CleanEvent>>,
) -> Result<CleanReport, std::io::Error> {
    let sessions = state.sessions_manager().await;

    // Everything not in the keep set is a deletion candidate, so a partial answer is unusable: if
    // any session cannot say what it needs, skip the clean.
    let keep = match sessions.needed_packages().await {
        Ok(keep) => keep,
        Err(error) => {
            tracing::warn!(
                %error,
                "skipping cache clean: could not determine what the sessions need",
            );
            return Err(error);
        }
    };

    let daemon_ctx = state.daemon_context().await;
    let cache = daemon_ctx.local_cache();
    let (tx, rx) = event_chan::unbounded();
    let renderer = crate::traced::spawn(log_events(rx, relay));

    let op = CleanCache {
        older_than,
        keep,
        sweep: vec![
            (StaleKind::Sandbox, daemon_ctx.builds_base_dir()),
            (StaleKind::Task, daemon_ctx.tasks_base_dir()),
            (StaleKind::TempDir, daemon_ctx.cache_base_dir().join("temp")),
        ],
        // Never sweep this daemon's own live sandboxes and task dirs: they
        // carry its id where another process's would carry a pid.
        daemon_id: daemon_ctx.daemon_id(),
        events: Some(tx),
    };

    // Walking the cache and unlinking trees is blocking work. Dropping `op` closes the event
    // stream, so the renderer finishes. The error is rendered inside because `op::Error` is
    // large, and only its message crosses back.
    let result =
        crate::traced::spawn_blocking(move || op.run(&cache).map_err(|e| e.to_string())).await;
    let _ = renderer.await;

    match result {
        Ok(Ok(report)) => {
            tracing::info!(
                entries = report.entries,
                dirs = report.dirs,
                "cache clean complete",
            );
            Ok(report)
        }
        Ok(Err(error)) => {
            tracing::warn!(%error, "cache clean failed");
            Err(std::io::Error::other(error))
        }
        Err(error) => {
            tracing::error!(%error, "cache clean panicked");
            Err(std::io::Error::other(error))
        }
    }
}

/// A no-op unless the boot path mounted a data volume at the state dir, which means the microVM. A
/// native daemon's state dir is on the user's own filesystem, not this daemon's to discard against.
///
/// Every failure is logged and swallowed, because a trim never affects correctness. `Unsupported`
/// logs at debug, or it would warn every [`TRIM_INTERVAL`].
///
/// Unbounded, because a deadline would report success over extents still undiscarded. A trim in
/// flight when the `Shutdown` RPC quiesces the volume walks a filesystem being synced and
/// unmounted, the same window as [`clean`]. [`MaintenanceHandle::abort`] does not stop a `FITRIM`
/// already on the blocking pool, and its open fd makes the quiesce's plain unmount fail `EBUSY`,
/// which the quiesce's lazy detach covers.
#[cfg(target_os = "linux")]
async fn trim_state_volume_if_mounted(state: &ServerStateHandle) {
    if !state.state_volume_mounted().await {
        return;
    }
    let mountpoint = state.minimal_state_dir().await;
    let trim = crate::traced::spawn_blocking(move || {
        crate::guest::trim_state_volume(mountpoint.as_utf8_path().as_str())
    });
    match trim.await {
        // Most standalone trims find nothing new (ext4 skips unchanged
        // groups); an info line for those would repeat every TRIM_INTERVAL.
        Ok(Ok(0)) => tracing::debug!("state volume trimmed; nothing to discard"),
        Ok(Ok(discarded)) => {
            tracing::info!(discarded_bytes = discarded, "state volume trimmed")
        }
        Ok(Err(error)) if error.kind() == ErrorKind::Unsupported => {
            tracing::debug!(%error, "state volume does not support discard; not trimming")
        }
        Ok(Err(error)) => tracing::warn!(%error, "state volume trim failed; space not reclaimed"),
        Err(error) => tracing::warn!(%error, "state volume trim panicked"),
    }
}

/// Nothing to trim off a host that has no guest data volume — `minimald` only
/// mounts one as the microVM's pid-1, and its `FITRIM` is Linux-only.
#[cfg(not(target_os = "linux"))]
async fn trim_state_volume_if_mounted(_state: &ServerStateHandle) {}

/// Mirroring to `relay` is best-effort: a client that hung up mid-clean must not stop the clean or
/// cost the daemon its own record of what was removed.
async fn log_events(
    mut rx: event_chan::UnboundedReceiver<CleanEvent>,
    relay: Option<event_chan::UnboundedSender<CleanEvent>>,
) {
    while let Some(event) = rx.next().await {
        tracing::info!("{}", event.render());
        if let Some(relay) = &relay {
            let _ = relay.unbounded_send(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use common::SpecHash;
    use lcache::{EntryMeta, FileSystem, MetaInner};
    use tempfile::TempDir;

    use super::*;
    use crate::server::ServerStateHandle;

    async fn daemon() -> (TempDir, ServerStateHandle, MaintenanceHandle) {
        let dir = TempDir::new().unwrap();
        let state = ServerStateHandle::new(crate::server::test_config(dir.path()), None)
            .await
            .unwrap();
        let maintenance = spawn(state.clone(), CancellationToken::new());
        (dir, state, maintenance)
    }

    /// A clean judges an entry by its directory's mtime, so that is rewound past the cutoff as well
    /// as the metadata.
    fn write_entry(cache: &mctx::Cache, hash: &SpecHash) {
        let written = std::time::SystemTime::now()
            .checked_sub(2 * UNUSED_FOR)
            .unwrap();
        let w = cache.write_dir(hash).unwrap();
        w.open_write("f").unwrap().write_all(b"x").unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec("test".to_string()),
            fetched: false,
            epoch_millis: written
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
            ..Default::default()
        })
        .unwrap();
        let cold = std::time::SystemTime::now()
            .checked_sub(UNUSED_FOR + Duration::from_secs(60))
            .unwrap();
        std::fs::File::open(cache.entry_path(hash))
            .unwrap()
            .set_modified(cold)
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clean_keeps_what_a_session_needs_and_drops_the_rest() {
        let (_dir, state, maintenance) = daemon().await;

        let mngr = state.sessions_manager().await;
        let _id = crate::box_manager::tests::active_session_needing(&mngr, "sess", "pkg-a").await;
        let needed: Vec<SpecHash> = mngr.needed_packages().await.unwrap().into_iter().collect();
        assert_eq!(needed.len(), 1, "the session needs its one package");

        let cache = state.daemon_context().await.local_cache();
        let cold = SpecHash::from_bytes([9; 32]);
        write_entry(&cache, &needed[0]);
        write_entry(&cache, &cold);

        let report = maintenance.clean_now(None, None).await.unwrap();

        assert_eq!(
            report,
            CleanReport {
                entries: 1,
                dirs: 0
            }
        );
        let left: Vec<SpecHash> = cache.iter_entries().collect();
        assert_eq!(left, vec![needed[0].clone()], "the cold entry should go");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clean_runs_with_no_sessions() {
        let (_dir, state, maintenance) = daemon().await;
        let cache = state.daemon_context().await.local_cache();
        write_entry(&cache, &SpecHash::from_bytes([1; 32]));

        assert_eq!(
            maintenance.clean_now(None, None).await.unwrap(),
            CleanReport {
                entries: 1,
                dirs: 0
            },
        );
        assert_eq!(cache.iter_entries().count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_requests_are_serialized() {
        let (_dir, state, maintenance) = daemon().await;
        let cache = state.daemon_context().await.local_cache();
        write_entry(&cache, &SpecHash::from_bytes([1; 32]));
        write_entry(&cache, &SpecHash::from_bytes([2; 32]));

        let other = maintenance.clone();
        let (first, second) = tokio::join!(
            maintenance.clean_now(None, None),
            other.clean_now(None, None)
        );

        let mut counts = [first.unwrap().entries, second.unwrap().entries];
        counts.sort();
        assert_eq!(
            counts,
            [0, 2],
            "one clean took both entries, the other none"
        );
        assert_eq!(cache.iter_entries().count(), 0);
    }

    /// `STARTUP_DELAY` equals `TRIM_INTERVAL`, so the startup clean wins the biased select and
    /// resets the trim deadline. The state volume is not mounted, so the trim touches no real disk.
    #[tokio::test(start_paused = true)]
    async fn trim_timer_fires_independently_of_clean() {
        let dir = TempDir::new().unwrap();
        let state = ServerStateHandle::new(crate::server::test_config(dir.path()), None)
            .await
            .unwrap();
        let (_sender, receiver) = mpsc::channel(8);
        let shutdown = CancellationToken::new();
        let standalone_trims = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let actor = Maintenance {
            state,
            receiver,
            shutdown: shutdown.clone(),
            standalone_trims: standalone_trims.clone(),
        };
        let task = crate::traced::spawn(actor.mainloop());

        // The paused clock auto-advances while the runtime is idle. Firing within
        // `CLEAN_INTERVAL` of the startup clean is firing on the trim's own cadence.
        let fired_twice = async {
            while standalone_trims.load(std::sync::atomic::Ordering::Relaxed) < 2 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        tokio::time::timeout(CLEAN_INTERVAL, fired_twice)
            .await
            .expect("standalone trim fired twice before the next clean was due");

        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_periodic_clean_runs_in_a_root_span() {
        use tracing::Instrument as _;
        use tracing_subscriber::layer::SubscriberExt as _;
        let log = crate::test_harness::SpanLog::default();
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
        let (_dir, _state, _maintenance) = daemon().instrument(tracing::info_span!("boot")).await;
        let ticked = || !log.find("maintenance.clean", "trigger", "tick").is_empty();
        for _ in 0..20 {
            if ticked() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        let clean = log.one("maintenance.clean", "trigger", "tick");
        let actor = log
            .parent_of(&clean)
            .expect("the clean runs in the actor's span");
        assert_eq!(actor.name, "maintenance");
        assert!(
            actor.parent.is_none(),
            "the actor's span is a root: {actor:?}"
        );
    }

    #[tokio::test]
    async fn a_requested_clean_runs_under_the_maintenance_root() {
        use tracing::Instrument as _;
        use tracing_subscriber::layer::SubscriberExt as _;
        let log = crate::test_harness::SpanLog::default();
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
        let (_dir, _state, maintenance) = daemon().await;
        let request = tracing::info_span!(
            "rpc",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            parent_span_id = tracing::field::Empty,
        );
        let ctx = minimald_rpc::trace::TraceContext::parse_traceparent(
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        );
        crate::exec::adopt_trace(&request, ctx);
        maintenance
            .clean_now(None, None)
            .instrument(request)
            .await
            .unwrap();
        let clean = log.one("maintenance.clean", "trigger", "request");
        let actor = log
            .parent_of(&clean)
            .expect("the clean runs in the actor's span");
        assert_eq!(actor.name, "maintenance");
        assert!(
            actor.parent.is_none(),
            "the actor's span is a root: {actor:?}"
        );
        let list = log.one("sessions.manager.message", "kind", "List");
        assert_ne!(
            list.field("trace_id"),
            Some("0af7651916cd43dd8448eb211c80319c"),
            "the clean's session lookup is not in the caller's trace: {list:?}"
        );
    }
}
