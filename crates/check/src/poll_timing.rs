//! Per-checker timing for [`check_package`](crate::check_package), recorded
//! as fields of its `check_package` span.
//!
//! A sweep checks hundreds of packages, so a span per checker per package
//! would multiply the size of an already large trace. Each package's span
//! instead carries a few fields saying which of its checkers took the time
//! and whether that time was spent computing or blocked.
//!
//! # What the numbers mean
//!
//! Graph-based checkers run together in one `tokio::join!`, so they share a
//! thread: while one of them is inside a poll, none of the others make
//! progress, and neither does any other task on that worker. For each of
//! them [`poll_timed`] measures:
//!
//! - `poll`: time spent inside the checker's `poll`, summed over its polls.
//!   This is the time it held the thread.
//! - `cpu`: CPU time the polling thread used during those polls
//!   (`CLOCK_THREAD_CPUTIME_ID`, read on that thread before and after each
//!   poll). `poll` minus `cpu` is time the thread sat blocked inside the
//!   poll: in a syscall, on a lock, or descheduled.
//! - `wall`: time from the checker's first poll to its completion. It
//!   includes time other checkers of the same package held the thread and
//!   time the checker waited on something off the thread: a lock, a timer,
//!   or work it handed to `spawn_blocking` or `tokio::spawn`. A checker
//!   whose `wall` is large and `poll` near zero (`MissingRuntimeDeps`,
//!   `OutputsFreeOfDetbuild`, `StandaloneTestCheck`) does its work
//!   elsewhere, and its `wall` bounds that work from above; the CPU used by
//!   the thread it was handed to is not measured.
//!
//! File-based checkers run one after another on a single blocking-pool
//! thread. [`time_blocking`] measures each one's `wall` time and the CPU
//! time of that thread while it ran. Their `wall` is the time the package's
//! check spent on them, since nothing else of this package runs meanwhile.
//!
//! None of these numbers are exact. Time is rounded down to whole
//! milliseconds when recorded, `poll` includes the two clock reads around
//! each poll (well under a microsecond each), and a thread preempted inside a
//! poll counts as blocked.
//!
//! # Span fields
//!
//! - `checkers`: `Name=poll/cpu/wall` in milliseconds for each graph-based
//!   checker that held the thread or ran for at least a millisecond, largest
//!   `poll` first, e.g.
//!   `OutputTypesValid=812/95/815,EnumerateBins=40/3/41,MissingRuntimeDeps=0/0/230`.
//!   It stays within [`ATTRIBUTE_MAX_BYTES`]; entries that would not fit are
//!   dropped from the end and counted as `+N`.
//! - `checkers_poll_ms`, `checkers_cpu_ms`: `poll` and `cpu` summed over all
//!   graph-based checkers, shown or not. Their difference is the time the
//!   package's checkers held a worker thread blocked.
//! - `checker_top`, `checker_top_poll_ms`, `checker_top_cpu_ms`: the
//!   graph-based checker with the largest `poll`, with its numbers, so one
//!   filter on `checker_top` finds every package a given checker dominated.
//! - `file_checkers`: `Name=wall/cpu` in milliseconds for every file-based
//!   checker that ran, in run order.
//! - `file_checkers_ms`, `file_checkers_cpu_ms`: those summed.

use std::future::Future;
use std::pin::pin;
use std::time::{Duration, Instant};

/// The most bytes of a string attribute Cloud Trace keeps; it truncates a
/// longer value mid-entry.
pub(crate) const ATTRIBUTE_MAX_BYTES: usize = 256;

/// A checker below this in both `poll` and `wall` is left out of the
/// `checkers` field: it can't be what made a package slow.
const SHOWN_MIN: Duration = Duration::from_millis(1);

/// What [`poll_timed`] measured for one future.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PollTiming {
    /// Time spent inside the future's `poll`, summed over its polls.
    pub(crate) poll: Duration,
    /// CPU time of the polling thread during those polls.
    pub(crate) cpu: Duration,
    /// Time from the first poll to the poll that returned `Ready`.
    pub(crate) wall: Duration,
}

/// What [`time_blocking`] measured for one closure.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct BlockingTiming {
    /// Time the closure ran.
    pub(crate) wall: Duration,
    /// CPU time of the calling thread while it ran.
    pub(crate) cpu: Duration,
}

/// CPU time the calling thread has used so far.
fn thread_cpu() -> Duration {
    // The clock exists on every platform this crate builds for; a failure
    // would read as zero CPU in a diagnostic field rather than fail a check.
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_THREAD_CPUTIME_ID)
        .map(Duration::from)
        .unwrap_or_default()
}

/// Runs `fut` to completion, polling it exactly as it would be polled bare,
/// and returns its output with how long its polls took (see the module docs).
///
/// Dropping the returned future drops `fut`, as dropping `fut` would.
pub(crate) async fn poll_timed<F: Future>(fut: F) -> (F::Output, PollTiming) {
    let mut fut = pin!(fut);
    let mut timing = PollTiming::default();
    let mut first_poll: Option<Instant> = None;
    let out = std::future::poll_fn(|cx| {
        let start = Instant::now();
        let first = *first_poll.get_or_insert(start);
        let cpu_start = thread_cpu();
        let res = fut.as_mut().poll(cx);
        let cpu_end = thread_cpu();
        let end = Instant::now();
        timing.poll += end.saturating_duration_since(start);
        timing.cpu += cpu_end.saturating_sub(cpu_start);
        if res.is_ready() {
            timing.wall = end.saturating_duration_since(first);
        }
        res
    })
    .await;
    (out, timing)
}

/// Runs `f` on the calling thread and returns its result with how long it
/// ran and the CPU time the thread used meanwhile.
pub(crate) fn time_blocking<T>(f: impl FnOnce() -> T) -> (T, BlockingTiming) {
    let start = Instant::now();
    let cpu_start = thread_cpu();
    let out = f();
    let timing = BlockingTiming {
        cpu: thread_cpu().saturating_sub(cpu_start),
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

/// The `checkers` field for the graph-based checkers' timings.
pub(crate) fn graph_checkers_field(timings: &[(&str, PollTiming)]) -> String {
    let mut shown: Vec<&(&str, PollTiming)> = timings
        .iter()
        .filter(|(_, t)| t.poll >= SHOWN_MIN || t.wall >= SHOWN_MIN)
        .collect();
    shown.sort_by(|(_, a), (_, b)| b.poll.cmp(&a.poll).then(b.wall.cmp(&a.wall)));
    capped_list(
        shown
            .into_iter()
            .map(|(name, t)| format!("{name}={}/{}/{}", ms(t.poll), ms(t.cpu), ms(t.wall))),
    )
}

/// Records the graph-based checkers' fields on `span` (see the module docs).
pub(crate) fn record_graph_checkers(span: &tracing::Span, timings: &[(&str, PollTiming)]) {
    let poll: Duration = timings.iter().map(|(_, t)| t.poll).sum();
    let cpu: Duration = timings.iter().map(|(_, t)| t.cpu).sum();
    span.record("checkers", graph_checkers_field(timings).as_str());
    span.record("checkers_poll_ms", ms(poll));
    span.record("checkers_cpu_ms", ms(cpu));
    if let Some((name, top)) = timings.iter().max_by_key(|(_, t)| t.poll) {
        span.record("checker_top", *name);
        span.record("checker_top_poll_ms", ms(top.poll));
        span.record("checker_top_cpu_ms", ms(top.cpu));
    }
}

/// Records the file-based checkers' fields on `span` (see the module docs).
pub(crate) fn record_file_checkers(span: &tracing::Span, timings: &[(&str, BlockingTiming)]) {
    let wall: Duration = timings.iter().map(|(_, t)| t.wall).sum();
    let cpu: Duration = timings.iter().map(|(_, t)| t.cpu).sum();
    let field = capped_list(
        timings
            .iter()
            .map(|(name, t)| format!("{name}={}/{}", ms(t.wall), ms(t.cpu))),
    );
    span.record("file_checkers", field.as_str());
    span.record("file_checkers_ms", ms(wall));
    span.record("file_checkers_cpu_ms", ms(cpu));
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

    /// A future that sleeps the thread inside its polls holds the thread for
    /// that long without using CPU: the time shows as `poll`, not `cpu`,
    /// summed over every poll, and the output comes through unchanged.
    #[test]
    fn a_poll_blocked_in_a_syscall_is_poll_time_not_cpu_time() {
        let fut = PolledNTimes {
            left: 3,
            each_poll: || std::thread::sleep(Duration::from_millis(15)),
        };
        let (out, t) = runtime().block_on(poll_timed(fut));
        assert_eq!(out, "done");
        // Each poll alone is 15 ms: only their sum reaches 45.
        assert!(t.poll >= Duration::from_millis(45), "{t:?}");
        assert!(t.cpu < t.poll / 2, "sleeping is not computing: {t:?}");
        assert!(t.wall >= t.poll, "{t:?}");
    }

    /// CPU burned inside a poll is attributed to the future that burned it.
    #[test]
    fn a_poll_that_computes_is_cpu_time() {
        let fut = PolledNTimes {
            left: 2,
            each_poll: || {
                let start = thread_cpu();
                let mut x = 0u64;
                while thread_cpu().saturating_sub(start) < Duration::from_millis(15) {
                    x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
                }
            },
        };
        let (_, t) = runtime().block_on(poll_timed(fut));
        assert!(t.cpu >= Duration::from_millis(30), "{t:?}");
        assert!(t.poll >= t.cpu, "{t:?}");
    }

    /// A future waiting off the thread (a timer here; `spawn_blocking` work
    /// alike) holds the thread for almost none of its wall time.
    #[test]
    fn waiting_off_the_thread_is_wall_time_not_poll_time() {
        // Built inside the runtime: a timer needs one to register with.
        let (_, t) = runtime()
            .block_on(async { poll_timed(tokio::time::sleep(Duration::from_millis(50))).await });
        assert!(t.wall >= Duration::from_millis(50), "{t:?}");
        assert!(t.poll < Duration::from_millis(10), "{t:?}");
    }

    /// The `checkers` field lists the checkers that took time, slowest poll
    /// first, and never outgrows what Cloud Trace keeps of an attribute: the
    /// ones that don't fit are counted rather than cut mid-entry.
    #[test]
    fn the_checkers_field_is_sorted_filtered_and_fits_an_attribute() {
        let t = |poll_ms: u64, wall_ms: u64| PollTiming {
            poll: Duration::from_millis(poll_ms),
            cpu: Duration::from_millis(poll_ms / 2),
            wall: Duration::from_millis(wall_ms),
        };
        let quick = [
            ("Fast", t(0, 0)),
            ("Offloaded", t(0, 230)),
            ("Slow", t(812, 815)),
        ];
        assert_eq!(
            graph_checkers_field(&quick),
            "Slow=812/406/815,Offloaded=0/0/230"
        );

        let names: Vec<String> = (0..20)
            .map(|i| format!("AQuiteLongCheckerName{i:02}"))
            .collect();
        let many: Vec<(&str, PollTiming)> = names
            .iter()
            .zip(1..)
            .map(|(n, i)| (n.as_str(), t(100_000 + i, 200_000)))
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
