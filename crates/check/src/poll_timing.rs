//! Per-checker timing for [`check_package`](crate::check_package), recorded as fields of its
//! `check_package` span.
//!
//! Graph-based checkers of every in-flight package can be polled on one thread, so a checker that
//! blocks inside its poll stalls all of them. For each one, [`poll_timed`] measures:
//!
//! - `poll`: time spent inside its `poll`, summed over its polls.
//! - `cpu`: CPU time the polling thread used during those polls (`CLOCK_THREAD_CPUTIME_ID`).
//!   `poll` minus `cpu` is time the thread sat blocked. A failed clock read adds no CPU.
//! - `offloaded`: wall and CPU time of work handed to [`spawn_blocking`], excluding time queued in
//!   the blocking pool. Offloaded work holds no async worker.
//!
//! Time from a checker's first poll to its completion is not recorded, because under one driving
//! task it is mostly time other checkers held the thread.
//!
//! File-based checkers run one after another on a single blocking-pool thread. [`time_blocking`]
//! measures each one's `wall` time and that thread's CPU time.
//!
//! Times are rounded down to whole milliseconds, `poll` includes the two clock reads around each
//! poll, and a thread preempted inside a poll counts as blocked. Nothing is measured when the
//! `check_package` span is disabled.
//!
//! # Span fields
//!
//! - `checkers`: `Name=poll/cpu` in milliseconds for each graph-based checker that held the thread
//!   for at least a millisecond, largest `poll` first. It stays within [`ATTRIBUTE_MAX_BYTES`],
//!   and entries that do not fit are dropped from the end and counted as `+N`. Not recorded when
//!   empty.
//! - `checkers_poll_ms`, `checkers_cpu_ms`: `poll` and `cpu` summed over all graph-based checkers.
//! - `checker_top`, `checker_top_poll_ms`, `checker_top_cpu_ms`: the checker with the largest
//!   `poll`, recorded only when that `poll` is at least a millisecond.
//! - `offloaded`: `Name=wall/cpu` in milliseconds for each graph-based checker whose offloaded
//!   work ran for at least a millisecond, longest first. Not recorded when empty.
//! - `offloaded_ms`, `offloaded_cpu_ms`: those summed over all graph-based checkers.
//! - `file_checkers`: `Name=wall/cpu` in milliseconds for every file-based checker that ran, in
//!   run order. Not recorded when none ran.
//! - `file_checkers_ms`, `file_checkers_cpu_ms`: those summed.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The most bytes of a string attribute Cloud Trace keeps. It truncates a longer value mid-entry.
pub(crate) const ATTRIBUTE_MAX_BYTES: usize = 256;

/// Checkers below this are left out of the lists and cannot be `checker_top`.
const SHOWN_MIN: Duration = Duration::from_millis(1);

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PollTiming {
    pub(crate) poll: Duration,
    pub(crate) cpu: Duration,
    pub(crate) offloaded: BlockingTiming,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BlockingTiming {
    pub(crate) wall: Duration,
    pub(crate) cpu: Duration,
}

impl std::ops::AddAssign for BlockingTiming {
    fn add_assign(&mut self, other: Self) {
        self.wall += other.wall;
        self.cpu += other.cpu;
    }
}

tokio::task_local! {
    /// Set by [`poll_timed`] only for the duration of each poll of the future it times.
    static OFFLOADED: Arc<Mutex<BlockingTiming>>;
}

fn thread_cpu() -> Option<Duration> {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_THREAD_CPUTIME_ID)
        .ok()
        .map(Duration::from)
}

fn cpu_between(start: Option<Duration>, end: Option<Duration>) -> Duration {
    match (start, end) {
        (Some(start), Some(end)) => end.saturating_sub(start),
        _ => Duration::ZERO,
    }
}

/// Runs `fut` to completion, polling it as it would be polled bare, and returns its output with
/// how long its polls took. With `measure` false it just awaits `fut` and returns zeros.
pub(crate) async fn poll_timed<F: Future>(measure: bool, fut: F) -> (F::Output, PollTiming) {
    let mut fut = pin!(fut);
    if !measure {
        return (fut.await, PollTiming::default());
    }
    let offloaded = Arc::new(Mutex::new(BlockingTiming::default()));
    let mut timing = PollTiming::default();
    let out = std::future::poll_fn(|cx| {
        let start = Instant::now();
        let cpu_start = thread_cpu();
        let res = OFFLOADED.sync_scope(offloaded.clone(), || fut.as_mut().poll(cx));
        let cpu_end = thread_cpu();
        timing.poll += start.elapsed();
        timing.cpu += cpu_between(cpu_start, cpu_end);
        res
    })
    .await;
    timing.offloaded = *offloaded.lock().unwrap_or_else(PoisonError::into_inner);
    (out, timing)
}

/// [`tokio::task::spawn_blocking`] that adds the time of `f` to the `offloaded` time of the
/// [`poll_timed`] future that called it, if any.
///
/// The time is added before the returned handle resolves.
pub(crate) fn spawn_blocking<F, R>(f: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let Ok(offloaded) = OFFLOADED.try_with(Arc::clone) else {
        return tokio::task::spawn_blocking(f);
    };
    tokio::task::spawn_blocking(move || {
        let (out, timing) = time_blocking(true, f);
        *offloaded.lock().unwrap_or_else(PoisonError::into_inner) += timing;
        out
    })
}

pub(crate) fn time_blocking<T>(measure: bool, f: impl FnOnce() -> T) -> (T, BlockingTiming) {
    if !measure {
        return (f(), BlockingTiming::default());
    }
    let start = Instant::now();
    let cpu_start = thread_cpu();
    let out = f();
    let timing = BlockingTiming {
        cpu: cpu_between(cpu_start, thread_cpu()),
        wall: start.elapsed(),
    };
    (out, timing)
}

/// The last path segment of `C`'s type name, which the span fields use as the checker's name.
pub(crate) fn checker_name<C>(_: &C) -> &'static str {
    let full = std::any::type_name::<C>();
    full.rsplit("::").next().unwrap_or(full)
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn capped_list(entries: impl ExactSizeIterator<Item = String>) -> String {
    let total = entries.len();
    let mut out = String::new();
    for (shown, entry) in entries.enumerate() {
        let sep = if out.is_empty() { "" } else { "," };
        let rest = total - shown - 1;
        // Room for the "+N" that would follow if this were the last entry to fit.
        let tail = if rest == 0 {
            0
        } else {
            format!(",+{rest}").len()
        };
        if out.len() + sep.len() + entry.len() + tail > ATTRIBUTE_MAX_BYTES {
            // The previous entry left room for this.
            out.push_str(&format!("{sep}+{}", total - shown));
            return out;
        }
        out.push_str(sep);
        out.push_str(&entry);
    }
    out
}

fn list_field<T>(
    timings: &[(&str, T)],
    key: impl Fn(&T) -> Duration,
    second: impl Fn(&T) -> Duration,
) -> String {
    let mut shown: Vec<&(&str, T)> = timings
        .iter()
        .filter(|(_, t)| key(t) >= SHOWN_MIN)
        .collect();
    shown.sort_by_key(|(_, t)| std::cmp::Reverse(key(t)));
    capped_list(
        shown
            .into_iter()
            .map(|(name, t)| format!("{name}={}/{}", ms(key(t)), ms(second(t)))),
    )
}

pub(crate) fn graph_checkers_field(timings: &[(&str, PollTiming)]) -> String {
    list_field(timings, |t| t.poll, |t| t.cpu)
}

pub(crate) fn offloaded_field(timings: &[(&str, PollTiming)]) -> String {
    list_field(timings, |t| t.offloaded.wall, |t| t.offloaded.cpu)
}

/// An empty list is not recorded, because it would take one of the attribute slots Cloud Trace
/// gives a span.
fn record_list(span: &tracing::Span, name: &str, list: String) {
    if !list.is_empty() {
        span.record(name, list.as_str());
    }
}

/// Recorded on the span only after the package's check has returned, so that no event written
/// during the check, its error included, shows these fields in a fmt layer.
#[derive(Default)]
pub(crate) struct PackageTimings {
    pub(crate) graph: Option<Vec<(&'static str, PollTiming)>>,
    pub(crate) file: Option<Vec<(&'static str, BlockingTiming)>>,
}

impl PackageTimings {
    pub(crate) fn record(self, span: &tracing::Span) {
        if let Some(graph) = &self.graph {
            record_graph_checkers(span, graph);
        }
        if let Some(file) = &self.file {
            record_file_checkers(span, file);
        }
    }
}

pub(crate) fn record_graph_checkers(span: &tracing::Span, timings: &[(&str, PollTiming)]) {
    if span.is_disabled() {
        return;
    }
    let poll: Duration = timings.iter().map(|(_, t)| t.poll).sum();
    let cpu: Duration = timings.iter().map(|(_, t)| t.cpu).sum();
    record_list(span, "checkers", graph_checkers_field(timings));
    span.record("checkers_poll_ms", ms(poll));
    span.record("checkers_cpu_ms", ms(cpu));
    if let Some((name, top)) = timings
        .iter()
        .max_by_key(|(_, t)| t.poll)
        .filter(|(_, t)| t.poll >= SHOWN_MIN)
    {
        span.record("checker_top", *name);
        span.record("checker_top_poll_ms", ms(top.poll));
        span.record("checker_top_cpu_ms", ms(top.cpu));
    }
    let off_wall: Duration = timings.iter().map(|(_, t)| t.offloaded.wall).sum();
    let off_cpu: Duration = timings.iter().map(|(_, t)| t.offloaded.cpu).sum();
    record_list(span, "offloaded", offloaded_field(timings));
    span.record("offloaded_ms", ms(off_wall));
    span.record("offloaded_cpu_ms", ms(off_cpu));
}

pub(crate) fn record_file_checkers(span: &tracing::Span, timings: &[(&str, BlockingTiming)]) {
    if span.is_disabled() {
        return;
    }
    let wall: Duration = timings.iter().map(|(_, t)| t.wall).sum();
    let cpu: Duration = timings.iter().map(|(_, t)| t.cpu).sum();
    let field = capped_list(
        timings
            .iter()
            .map(|(name, t)| format!("{name}={}/{}", ms(t.wall), ms(t.cpu))),
    );
    record_list(span, "file_checkers", field);
    span.record("file_checkers_ms", ms(wall));
    span.record("file_checkers_cpu_ms", ms(cpu));
}

#[cfg(test)]
pub(crate) mod capture {
    use std::collections::BTreeMap;
    use std::fmt;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    pub(crate) struct SpanFields {
        name: &'static str,
        fields: Arc<Mutex<BTreeMap<String, String>>>,
    }

    impl SpanFields {
        pub(crate) fn named(name: &'static str) -> Self {
            Self {
                name,
                fields: Arc::default(),
            }
        }

        pub(crate) fn get(&self) -> BTreeMap<String, String> {
            self.fields.lock().unwrap().clone()
        }
    }

    struct FieldText<'a>(&'a mut BTreeMap<String, String>);

    impl tracing::field::Visit for FieldText<'_> {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }
    }

    impl<S> tracing_subscriber::Layer<S> for SpanFields
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if attrs.metadata().name() == self.name {
                attrs.record(&mut FieldText(&mut self.fields.lock().unwrap()));
            }
        }

        fn on_record(
            &self,
            id: &tracing::span::Id,
            values: &tracing::span::Record<'_>,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if ctx.span(id).is_some_and(|s| s.name() == self.name) {
                values.record(&mut FieldText(&mut self.fields.lock().unwrap()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("build a runtime")
    }

    struct PolledNTimes<F: FnMut()> {
        left: u32,
        each_poll: F,
    }

    impl<F: FnMut() + Unpin> Future for PolledNTimes<F> {
        type Output = &'static str;
        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            (self.each_poll)();
            self.left -= 1;
            if self.left == 0 {
                return std::task::Poll::Ready("done");
            }
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    }

    fn compute_for(d: Duration) {
        let start = thread_cpu().expect("the thread CPU clock reads");
        let mut x = 0u64;
        while cpu_between(Some(start), thread_cpu()) < d {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
        }
    }

    #[test]
    fn a_poll_blocked_in_a_syscall_is_poll_time_not_cpu_time() {
        let fut = PolledNTimes {
            left: 3,
            each_poll: || std::thread::sleep(Duration::from_millis(15)),
        };
        let (out, t) = runtime().block_on(poll_timed(true, fut));
        assert_eq!(out, "done");
        assert!(t.poll >= Duration::from_millis(45), "{t:?}");
        assert!(t.cpu < t.poll / 2, "sleeping is not computing: {t:?}");
    }

    #[test]
    fn a_poll_that_computes_is_cpu_time() {
        let fut = PolledNTimes {
            left: 2,
            each_poll: || compute_for(Duration::from_millis(15)),
        };
        let (_, t) = runtime().block_on(poll_timed(true, fut));
        assert!(t.cpu >= Duration::from_millis(30), "{t:?}");
        // Wall time is on CLOCK_MONOTONIC, which NTP slews and CPU time is not. Over 30 ms a slew
        // can put the CPU clock microseconds ahead, so the comparison has slack far above that.
        assert!(t.cpu <= t.poll + Duration::from_millis(1), "{t:?}");
    }

    #[derive(Debug, Clone, Copy, Default)]
    struct Seen {
        poll: Duration,
        cpu: Duration,
    }

    /// Awaits `fut`, timing each of its polls from outside. Each window encloses the one
    /// `poll_timed` measures, and both read the same clocks on the same thread, so what
    /// `poll_timed` charges cannot exceed what is seen here unless it counted time outside its own
    /// polls. After the first poll that returns `Pending`, sends on each of `release`.
    async fn polled_from_outside<F: Future>(
        fut: F,
        mut release: Vec<std::sync::mpsc::Sender<()>>,
    ) -> (F::Output, Seen) {
        let mut fut = pin!(fut);
        let mut seen = Seen::default();
        let out = std::future::poll_fn(|cx| {
            let start = Instant::now();
            let cpu_start = thread_cpu().expect("the thread CPU clock reads");
            let res = fut.as_mut().poll(cx);
            seen.cpu += thread_cpu()
                .expect("the thread CPU clock reads")
                .checked_sub(cpu_start)
                .expect("the thread CPU clock runs forward");
            seen.poll += start.elapsed();
            if res.is_pending() {
                for go in release.drain(..) {
                    let _ = go.send(());
                }
            }
            res
        })
        .await;
        (out, seen)
    }

    fn assert_charged_within(name: &str, t: &PollTiming, seen: &Seen) {
        assert!(
            t.poll <= seen.poll && t.cpu <= seen.cpu,
            "{name} was charged {t:?} but its polls took {seen:?}"
        );
    }

    #[test]
    fn work_handed_to_spawn_blocking_is_offloaded_not_poll_time() {
        // Each piece of work waits until the measured future's poll has returned, so it can only
        // have run outside that poll.
        let (go_slept, slept_rx) = std::sync::mpsc::channel();
        let (go_computed, computed_rx) = std::sync::mpsc::channel();
        let let_go =
            |rx: std::sync::mpsc::Receiver<()>| rx.recv_timeout(Duration::from_secs(10)).is_ok();
        let ((out, t), seen) = runtime().block_on(polled_from_outside(
            poll_timed(true, async move {
                let slept = spawn_blocking(move || {
                    let ran_outside = let_go(slept_rx);
                    std::thread::sleep(Duration::from_millis(60));
                    ran_outside
                });
                let computed = spawn_blocking(move || {
                    let ran_outside = let_go(computed_rx);
                    compute_for(Duration::from_millis(30));
                    ran_outside
                });
                (slept.await.unwrap(), computed.await.unwrap())
            }),
            vec![go_slept, go_computed],
        ));
        assert_eq!(
            out,
            (true, true),
            "the work ran only once the poll had returned: {t:?}"
        );
        assert!(t.offloaded.wall >= Duration::from_millis(90), "{t:?}");
        assert!(t.offloaded.cpu >= Duration::from_millis(30), "{t:?}");
        assert!(
            t.offloaded.cpu < Duration::from_millis(60),
            "the sleep is not CPU: {t:?}"
        );
        assert_charged_within("the offloader", &t, &seen);
    }

    #[test]
    fn a_join_of_checkers_charges_each_its_own_time() {
        let quick = || PolledNTimes {
            left: 4,
            each_poll: || {},
        };
        let rt = runtime();
        let (blocker, quick_a, offloader, quick_b) = rt.block_on(async {
            tokio::join!(
                polled_from_outside(
                    poll_timed(
                        true,
                        PolledNTimes {
                            left: 2,
                            each_poll: || {
                                std::thread::sleep(Duration::from_millis(30));
                                compute_for(Duration::from_millis(5));
                            },
                        }
                    ),
                    vec![]
                ),
                polled_from_outside(poll_timed(true, quick()), vec![]),
                polled_from_outside(
                    poll_timed(true, async {
                        spawn_blocking(|| std::thread::sleep(Duration::from_millis(40)))
                            .await
                            .unwrap()
                    }),
                    vec![]
                ),
                polled_from_outside(poll_timed(true, quick()), vec![]),
            )
        });
        let seen = [blocker.1, quick_a.1, offloader.1, quick_b.1];
        let timings = [
            ("Blocker", blocker.0.1),
            ("QuickA", quick_a.0.1),
            ("Offloader", offloader.0.1),
            ("QuickB", quick_b.0.1),
        ];
        for ((name, t), seen) in timings.iter().zip(&seen) {
            assert_charged_within(name, t, seen);
        }

        let fields = capture::SpanFields::named("timed_checkers");
        let subscriber = tracing_subscriber::layer::SubscriberExt::with(
            tracing_subscriber::registry(),
            fields.clone(),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let span = tracing::info_span!(
                "timed_checkers",
                checkers = tracing::field::Empty,
                checkers_poll_ms = tracing::field::Empty,
                checkers_cpu_ms = tracing::field::Empty,
                checker_top = tracing::field::Empty,
                checker_top_poll_ms = tracing::field::Empty,
                checker_top_cpu_ms = tracing::field::Empty,
                offloaded = tracing::field::Empty,
                offloaded_ms = tracing::field::Empty,
                offloaded_cpu_ms = tracing::field::Empty,
            );
            record_graph_checkers(&span, &timings);
        });
        let fields = fields.get();
        let number = |name: &str| -> u64 {
            fields
                .get(name)
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| panic!("no number {name} in {fields:?}"))
        };
        // A sibling preempted inside a poll could outlast the blocker, so which checker is top is
        // tested on fixed timings in `checker_top_is_the_one_that_held_the_thread_longest`.
        assert!(number("checker_top_poll_ms") >= 60, "{fields:?}");
        assert!(number("checker_top_cpu_ms") < 30, "{fields:?}");
        assert!(fields["checkers"].contains("Blocker="), "{fields:?}");
        assert!(number("checkers_poll_ms") >= number("checker_top_poll_ms"));
        assert!(
            fields["offloaded"].starts_with("Offloader=") && !fields["offloaded"].contains(','),
            "only the offloader handed work away: {fields:?}"
        );
        assert!(number("offloaded_ms") >= 40, "{fields:?}");
    }

    #[test]
    fn checker_top_is_the_one_that_held_the_thread_longest() {
        let t = |poll_ms: u64, cpu_ms: u64, offloaded_ms: u64| PollTiming {
            poll: Duration::from_millis(poll_ms),
            cpu: Duration::from_millis(cpu_ms),
            offloaded: BlockingTiming {
                wall: Duration::from_millis(offloaded_ms),
                cpu: Duration::ZERO,
            },
        };
        let fields = capture::SpanFields::named("top_checker");
        let subscriber = tracing_subscriber::layer::SubscriberExt::with(
            tracing_subscriber::registry(),
            fields.clone(),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let span = tracing::info_span!(
                "top_checker",
                checkers = tracing::field::Empty,
                checkers_poll_ms = tracing::field::Empty,
                checkers_cpu_ms = tracing::field::Empty,
                checker_top = tracing::field::Empty,
                checker_top_poll_ms = tracing::field::Empty,
                checker_top_cpu_ms = tracing::field::Empty,
                offloaded = tracing::field::Empty,
                offloaded_ms = tracing::field::Empty,
                offloaded_cpu_ms = tracing::field::Empty,
            );
            record_graph_checkers(
                &span,
                &[
                    ("Computes", t(30, 29, 0)),
                    ("Blocks", t(50, 1, 0)),
                    ("Offloads", t(0, 0, 900)),
                ],
            );
        });
        let fields = fields.get();
        assert_eq!(fields["checker_top"], "Blocks", "{fields:?}");
        assert_eq!(fields["checker_top_poll_ms"], "50", "{fields:?}");
        assert_eq!(fields["checker_top_cpu_ms"], "1", "{fields:?}");
    }

    #[test]
    fn spawn_blocking_counts_only_for_the_measured_future_that_calls_it() {
        fn checker_bug() {
            panic!("a checker bug");
        }
        let rt = runtime();
        let (timed_panic, _) = rt.block_on(poll_timed(true, async {
            spawn_blocking(checker_bug)
                .await
                .expect_err("the closure panicked")
                .is_panic()
        }));
        assert!(timed_panic, "a panic inside a timed poll");
        let untimed_panic = rt.block_on(async {
            spawn_blocking(checker_bug)
                .await
                .expect_err("the closure panicked")
                .is_panic()
        });
        assert!(untimed_panic, "a panic outside any timed poll");

        let sleep = || std::thread::sleep(Duration::from_millis(20));
        let (_, unmeasured) = rt.block_on(poll_timed(false, async {
            spawn_blocking(sleep).await.unwrap()
        }));
        assert_eq!(unmeasured.offloaded.wall, Duration::ZERO, "{unmeasured:?}");
        assert_eq!(unmeasured.poll, Duration::ZERO, "{unmeasured:?}");

        let ((_, measured), ()) = rt.block_on(async {
            tokio::join!(
                poll_timed(true, async {
                    // Work handed away by a task this future spawned is that task's.
                    tokio::spawn(async move { spawn_blocking(sleep).await.unwrap() })
                        .await
                        .unwrap()
                }),
                // A sibling's work is polled outside the measured future.
                async { spawn_blocking(sleep).await.unwrap() },
            )
        });
        assert_eq!(measured.offloaded.wall, Duration::ZERO, "{measured:?}");
        assert_eq!(measured.offloaded.cpu, Duration::ZERO, "{measured:?}");
    }

    #[test]
    fn no_checker_is_top_when_all_were_quick() {
        let quick = PollTiming {
            poll: Duration::from_micros(300),
            ..PollTiming::default()
        };
        let fields = capture::SpanFields::named("quick_checkers");
        let subscriber = tracing_subscriber::layer::SubscriberExt::with(
            tracing_subscriber::registry(),
            fields.clone(),
        );
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let span = tracing::info_span!(
                "quick_checkers",
                checkers = tracing::field::Empty,
                checkers_poll_ms = tracing::field::Empty,
                checkers_cpu_ms = tracing::field::Empty,
                checker_top = tracing::field::Empty,
                checker_top_poll_ms = tracing::field::Empty,
                checker_top_cpu_ms = tracing::field::Empty,
                offloaded = tracing::field::Empty,
                offloaded_ms = tracing::field::Empty,
                offloaded_cpu_ms = tracing::field::Empty,
            );
            record_graph_checkers(&span, &[("A", quick), ("B", quick), ("C", quick)]);
        });
        let fields = fields.get();
        assert!(!fields.contains_key("checker_top"), "{fields:?}");
        assert!(!fields.contains_key("checkers"), "{fields:?}");
        assert!(!fields.contains_key("offloaded"), "{fields:?}");
        assert_eq!(fields["checkers_poll_ms"], "0", "{fields:?}");
    }

    #[test]
    fn the_checkers_field_is_sorted_filtered_and_fits_an_attribute() {
        let t = |poll_us: u64| PollTiming {
            poll: Duration::from_micros(poll_us),
            cpu: Duration::from_micros(poll_us / 2),
            ..PollTiming::default()
        };
        let few = [
            ("Fast", t(400)),
            ("AlmostTwo", t(1_990)),
            ("Slow", t(812_000)),
            ("JustOverOne", t(1_010)),
            ("BarelyTwo", t(1_995)),
        ];
        assert_eq!(
            graph_checkers_field(&few),
            "Slow=812/406,BarelyTwo=1/0,AlmostTwo=1/0,JustOverOne=1/0"
        );

        let names: Vec<String> = (0..20)
            .map(|i| format!("AQuiteLongCheckerName{i:02}"))
            .collect();
        let many: Vec<(&str, PollTiming)> = names
            .iter()
            .zip(1..)
            .map(|(n, i)| (n.as_str(), t(100_000_000 + i)))
            .collect();
        let field = graph_checkers_field(&many);
        assert!(
            field.len() <= ATTRIBUTE_MAX_BYTES,
            "{} bytes: {field}",
            field.len()
        );
        let entries: Vec<&str> = field.split(',').collect();
        let (last, shown) = entries.split_last().expect("not empty");
        let left_out: usize = last
            .strip_prefix('+')
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("ends in a +N count: {field}"));
        assert_eq!(shown.len() + left_out, many.len(), "{field}");
        assert!(shown[0].starts_with("AQuiteLongCheckerName19="), "{field}");
    }
}
