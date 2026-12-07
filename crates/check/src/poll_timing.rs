//! Per-checker timing for [`check_package`](crate::check_package), recorded
//! as fields of its `check_package` span.
//!
//! A sweep checks hundreds of packages, so a span per checker per package
//! would multiply the size of an already large trace. Each package's span
//! instead carries a few fields saying which of its checkers took the time
//! and whether that time was spent computing or blocked.
//!
//! # Who shares a thread
//!
//! [`run_checks`](crate::run_checks) returns one `FuturesUnordered` holding every
//! package's check, of which up to 20 (the [`CheckCtx`](crate::CheckCtx) semaphore) are
//! past the semaphore at once. A caller that drives that stream from one
//! task, as build-servers' res-server does, polls all of them on one thread.
//! Within a package, the graph-based checkers run together in one
//! `tokio::join!`. So while one checker is inside a poll, no checker of any
//! in-flight package makes progress: a checker that blocks inside its poll
//! stalls the whole sweep for that long, not just its own package.
//!
//! # What the numbers mean
//!
//! For each graph-based checker, [`poll_timed`] measures:
//!
//! - `poll`: time spent inside the checker's `poll`, summed over its polls.
//!   This is the time it held the thread, and so stalled every other check
//!   polled by the same task.
//! - `cpu`: CPU time the polling thread used during those polls
//!   (`CLOCK_THREAD_CPUTIME_ID`, read on that thread before and after each
//!   poll). `poll` minus `cpu` is time the thread sat blocked inside the
//!   poll: in a syscall, on a lock, or descheduled. A poll whose clock read
//!   failed adds no CPU, so a failure under-reports rather than inflates.
//! - `offloaded`: for work the checker hands to the blocking pool through
//!   [`spawn_blocking`] (`OutputTypesValid`, `MissingRuntimeDeps`,
//!   `OutputsFreeOfDetbuild`), how long that work ran and the CPU time of the
//!   blocking thread that ran it. Time the work waited in the blocking pool's
//!   queue is not included. Offloaded work holds no async worker, so it
//!   stalls nothing but its own checker; its `wall` minus `cpu` is time that
//!   blocking thread sat blocked (on `lcache`'s lock, say).
//!
//! Time from a checker's first poll to its completion is deliberately not
//! recorded: under a single driving task it is mostly time other packages'
//! checkers held the thread, and says little about the checker itself.
//! `StandaloneTestCheck` runs its tests in a task of its own, under its own
//! `check.standalone_tests` span, which times them.
//!
//! File-based checkers run one after another on a single blocking-pool
//! thread. [`time_blocking`] measures each one's `wall` time and the CPU
//! time of that thread while it ran.
//!
//! None of these numbers are exact. Time is rounded down to whole
//! milliseconds when recorded, `poll` includes the two clock reads around
//! each poll (well under a microsecond each), and a thread preempted inside a
//! poll counts as blocked.
//!
//! Nothing is measured when the `check_package` span is disabled (no
//! subscriber wants it), since nothing would read the numbers: [`poll_timed`]
//! and [`time_blocking`] are both told whether to measure.
//!
//! The fields are recorded on the span only once its package's check has
//! returned (see [`PackageTimings`]), after the error event of a failing
//! check. A fmt layer prints a span's fields as they stand when an event is
//! written, so it shows none of these; the span still carries them when it
//! closes.
//!
//! # Span fields
//!
//! - `checkers`: `Name=poll/cpu` in milliseconds for each graph-based checker
//!   that held the thread for at least a millisecond, largest `poll` first,
//!   e.g. `StandaloneTestCheck=812/95,EnumerateBins=40/3`. It stays within
//!   [`ATTRIBUTE_MAX_BYTES`]; entries that would not fit are dropped from the
//!   end and counted as `+N`. Not recorded when no checker held the thread
//!   that long.
//! - `checkers_poll_ms`, `checkers_cpu_ms`: `poll` and `cpu` summed over all
//!   graph-based checkers, listed or not. Their difference is the time the
//!   package's checkers held the driving thread blocked.
//! - `checker_top`, `checker_top_poll_ms`, `checker_top_cpu_ms`: the
//!   graph-based checker with the largest `poll`, with its numbers, recorded
//!   only when that `poll` is at least a millisecond. A filter on
//!   `checker_top` therefore finds the packages where that checker held the
//!   thread longest and for a measurable time; it does not find packages
//!   where every checker was quick.
//! - `offloaded`: `Name=wall/cpu` in milliseconds for each graph-based checker
//!   whose offloaded work ran for at least a millisecond, longest first. Not
//!   recorded when none did.
//! - `offloaded_ms`, `offloaded_cpu_ms`: those summed over all graph-based
//!   checkers.
//! - `file_checkers`: `Name=wall/cpu` in milliseconds for every file-based
//!   checker that ran, in run order. Not recorded when none ran.
//! - `file_checkers_ms`, `file_checkers_cpu_ms`: those summed.

use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The most bytes of a string attribute Cloud Trace keeps; it truncates a
/// longer value mid-entry.
pub(crate) const ATTRIBUTE_MAX_BYTES: usize = 256;

/// Below this a checker is left out of the `checkers` and `offloaded` lists
/// and can't be `checker_top`: it can't be what made a package slow.
const SHOWN_MIN: Duration = Duration::from_millis(1);

/// What [`poll_timed`] measured for one future.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PollTiming {
    /// Time spent inside the future's `poll`, summed over its polls.
    pub(crate) poll: Duration,
    /// CPU time of the polling thread during those polls.
    pub(crate) cpu: Duration,
    /// Work the future handed to [`spawn_blocking`] while it was polled.
    pub(crate) offloaded: BlockingTiming,
}

/// What [`time_blocking`] measured for one closure, or several summed.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BlockingTiming {
    /// Time the closure ran.
    pub(crate) wall: Duration,
    /// CPU time of the thread that ran it, while it ran.
    pub(crate) cpu: Duration,
}

impl std::ops::AddAssign for BlockingTiming {
    fn add_assign(&mut self, other: Self) {
        self.wall += other.wall;
        self.cpu += other.cpu;
    }
}

tokio::task_local! {
    /// Where [`spawn_blocking`] adds the work it runs: set by [`poll_timed`]
    /// for the duration of each poll of the future it times.
    static OFFLOADED: Arc<Mutex<BlockingTiming>>;
}

/// CPU time the calling thread has used so far, or `None` if the clock
/// could not be read.
fn thread_cpu() -> Option<Duration> {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_THREAD_CPUTIME_ID)
        .ok()
        .map(Duration::from)
}

/// CPU used between two reads of [`thread_cpu`]; zero unless both succeeded.
fn cpu_between(start: Option<Duration>, end: Option<Duration>) -> Duration {
    match (start, end) {
        (Some(start), Some(end)) => end.saturating_sub(start),
        _ => Duration::ZERO,
    }
}

/// Runs `fut` to completion, polling it exactly as it would be polled bare,
/// and returns its output with how long its polls took and what it handed to
/// [`spawn_blocking`] (see the module docs). With `measure` false it just
/// awaits `fut` and returns zeros.
///
/// Dropping the returned future drops `fut`, as dropping `fut` would.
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

/// [`tokio::task::spawn_blocking`], timing `f` with [`time_blocking`] and
/// adding the result to the `offloaded` time of the [`poll_timed`] future
/// that called it, if any. Called from anywhere else it is a plain
/// `spawn_blocking`.
///
/// The time is added before the returned handle resolves, so a checker that
/// awaits the handle has all of it counted by the time it completes.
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

/// Runs `f` on the calling thread and returns its result with how long it
/// ran and the CPU time the thread used meanwhile. With `measure` false it
/// just runs `f` and returns zeros.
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

/// The last path segment of `C`'s type name (`OutputTypesValid` for
/// `check::outputs::OutputTypesValid`): what the span fields call a checker.
pub(crate) fn checker_name<C>(_: &C) -> &'static str {
    let full = std::any::type_name::<C>();
    full.rsplit("::").next().unwrap_or(full)
}

/// Whole milliseconds in `d`, rounded down.
fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Joins `entries` with commas, keeping as many as fit in
/// [`ATTRIBUTE_MAX_BYTES`] together with a `+N` count of those left out.
fn capped_list(entries: impl ExactSizeIterator<Item = String>) -> String {
    let total = entries.len();
    let mut out = String::new();
    for (shown, entry) in entries.enumerate() {
        let sep = if out.is_empty() { "" } else { "," };
        let rest = total - shown - 1;
        // Leave room for the "+N" that would follow if this were the last
        // entry to fit.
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

/// `Name=a/b` in milliseconds for each timing whose `key` is at least
/// [`SHOWN_MIN`], largest `key` first, within [`ATTRIBUTE_MAX_BYTES`].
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

/// The `checkers` field for the graph-based checkers' timings.
pub(crate) fn graph_checkers_field(timings: &[(&str, PollTiming)]) -> String {
    list_field(timings, |t| t.poll, |t| t.cpu)
}

/// The `offloaded` field for the graph-based checkers' timings.
pub(crate) fn offloaded_field(timings: &[(&str, PollTiming)]) -> String {
    list_field(timings, |t| t.offloaded.wall, |t| t.offloaded.cpu)
}

/// Records the list field `name` on `span`, unless it is empty: an empty one
/// would only take one of the attribute slots Cloud Trace gives a span.
fn record_list(span: &tracing::Span, name: &str, list: String) {
    if !list.is_empty() {
        span.record(name, list.as_str());
    }
}

/// What [`check_package`](crate::check_package) measured for one package,
/// kept until its check has returned and then recorded on its span by
/// [`PackageTimings::record`], so that no event written during the check,
/// its error included, shows these fields in a fmt layer.
#[derive(Default)]
pub(crate) struct PackageTimings {
    /// The graph-based checkers' timings, if they ran.
    pub(crate) graph: Option<Vec<(&'static str, PollTiming)>>,
    /// The file-based checkers' timings, if they were reached.
    pub(crate) file: Option<Vec<(&'static str, BlockingTiming)>>,
}

impl PackageTimings {
    /// Records what was measured on `span` (see the module docs).
    pub(crate) fn record(self, span: &tracing::Span) {
        if let Some(graph) = &self.graph {
            record_graph_checkers(span, graph);
        }
        if let Some(file) = &self.file {
            record_file_checkers(span, file);
        }
    }
}

/// Records the graph-based checkers' fields on `span` (see the module docs).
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

/// Records the file-based checkers' fields on `span` (see the module docs).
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

/// A tracing layer that keeps the fields of every span with a given name,
/// as text, for tests that read what a span recorded.
#[cfg(test)]
pub(crate) mod capture {
    use std::collections::BTreeMap;
    use std::fmt;
    use std::sync::{Arc, Mutex};

    /// The fields recorded on spans named `name`, by field name.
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

    /// Returns `Pending` until it has been polled `polls` times, running
    /// `each_poll` inside every poll.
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

    /// Burns about `d` of this thread's CPU.
    fn compute_for(d: Duration) {
        let start = thread_cpu().expect("the thread CPU clock reads");
        let mut x = 0u64;
        while cpu_between(Some(start), thread_cpu()) < d {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
        }
    }

    /// A future that sleeps the thread inside its polls holds the thread for
    /// that long without using CPU: the time shows as `poll`, not `cpu`,
    /// summed over every poll, and the output comes through unchanged.
    #[test]
    fn a_poll_blocked_in_a_syscall_is_poll_time_not_cpu_time() {
        let fut = PolledNTimes {
            left: 3,
            each_poll: || std::thread::sleep(Duration::from_millis(15)),
        };
        let (out, t) = runtime().block_on(poll_timed(true, fut));
        assert_eq!(out, "done");
        // Each poll alone is 15 ms: only their sum reaches 45.
        assert!(t.poll >= Duration::from_millis(45), "{t:?}");
        assert!(t.cpu < t.poll / 2, "sleeping is not computing: {t:?}");
    }

    /// CPU burned inside a poll is attributed to the future that burned it.
    #[test]
    fn a_poll_that_computes_is_cpu_time() {
        let fut = PolledNTimes {
            left: 2,
            each_poll: || compute_for(Duration::from_millis(15)),
        };
        let (_, t) = runtime().block_on(poll_timed(true, fut));
        assert!(t.cpu >= Duration::from_millis(30), "{t:?}");
        // Wall time is on CLOCK_MONOTONIC, which NTP slews; CPU time is not.
        // Over 30 ms a slew can put the CPU clock microseconds ahead, so the
        // comparison gets slack far above that.
        assert!(t.cpu <= t.poll + Duration::from_millis(1), "{t:?}");
    }

    /// Wall and thread-CPU time inside a future's polls, measured by
    /// [`polled_from_outside`].
    #[derive(Debug, Clone, Copy, Default)]
    struct Seen {
        poll: Duration,
        cpu: Duration,
    }

    /// Awaits `fut`, timing each of its polls from outside: when `fut` is a
    /// `poll_timed` future, each window encloses the one `poll_timed` measures,
    /// so the time it charges can't exceed what is seen here unless it counted
    /// time outside its own polls. Both read the same clocks on the same thread,
    /// and those never run backwards, so this holds however the thread is
    /// scheduled. After the first poll that returns `Pending`, sends on each of
    /// `release`: work that waits for that can't have run inside that poll.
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

    /// `t` was charged no time spent outside its own polls.
    fn assert_charged_within(name: &str, t: &PollTiming, seen: &Seen) {
        assert!(
            t.poll <= seen.poll && t.cpu <= seen.cpu,
            "{name} was charged {t:?} but its polls took {seen:?}"
        );
    }

    /// Work handed to [`spawn_blocking`] is counted as the handing future's
    /// offloaded time, with the blocking thread's CPU, and not as time it held
    /// the polling thread.
    #[test]
    fn work_handed_to_spawn_blocking_is_offloaded_not_poll_time() {
        // Each piece of work waits until the measured future's poll has
        // returned, so it can only have run outside that poll; it reports
        // whether it was let go rather than giving up after the timeout.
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
        // The work ran outside the future's polls, and nothing outside them
        // was charged to it, so none of the work is in its poll or CPU time.
        assert_charged_within("the offloader", &t, &seen);
    }

    /// Checkers polled together by one `join!` are each charged their own
    /// time: its quick siblings are not charged for the time the one that
    /// blocks inside its polls held the thread, and the one that hands its
    /// work away shows it under `offloaded`. What is measured reaches the
    /// span's fields.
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
        // The blocker's polls and the offloaded sleep happened outside each
        // sibling's polls, so none of either can be in a sibling's poll or CPU
        // time; and a checker timed from its first poll to its completion
        // would take in the blocker's polls.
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
        // Which checker is top turns on how long each held the thread, which
        // a sibling preempted inside a poll could stretch past the blocker's,
        // so choosing it is tested on fixed timings in
        // `checker_top_is_the_one_that_held_the_thread_longest`. The blocker
        // held the thread for at least 60 ms, so whichever is top did too.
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

    /// `checker_top` names the checker that held the thread longest, by
    /// `poll`: not the one that used the most CPU, nor the one that handed
    /// away the most work; and gives that checker's own numbers.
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

    /// [`spawn_blocking`] behaves as `tokio::task::spawn_blocking` does: a
    /// panic in the closure reaches the awaiting checker as a panic
    /// `JoinError`, timed or not. Its work counts as offloaded only for a
    /// future being measured, and only for work handed away inside that
    /// future's own polls: not under `poll_timed(false, ..)`, not by a sibling
    /// in the same `join!`, not by a task it spawned.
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
                    // Work handed away by a task this future spawned is that
                    // task's.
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

    /// When every checker was quick, no checker is named the top one: a filter
    /// on `checker_top` finds only packages where it held the thread for a
    /// measurable time.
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
        // Empty lists are left off the span rather than recorded empty.
        assert!(!fields.contains_key("checkers"), "{fields:?}");
        assert!(!fields.contains_key("offloaded"), "{fields:?}");
        assert_eq!(fields["checkers_poll_ms"], "0", "{fields:?}");
    }

    /// The `checkers` field lists the checkers that held the thread, longest
    /// first (by their unrounded time, so two that round to the same
    /// millisecond still come out in order), and never outgrows what Cloud
    /// Trace keeps of an attribute: the ones that don't fit are counted rather
    /// than cut mid-entry.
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
