//! Actor mailboxes and blocking-pool calls that carry the caller's trace.
//!
//! A message carries the caller's trace ids, never its `Span`: a queued `Span` would hold the
//! caller's span open until the message is handled. Use these wrappers instead of `tokio::spawn`
//! and `tokio::task::spawn_blocking` in this crate. A test enforces it.

use minimald_rpc::trace::TraceContext;
use tokio::sync::mpsc;

/// `tokio::spawn` that runs the task in the caller's current span, for work that ends with its
/// request. A bare spawned task has no current span, so its spans become roots of their own
/// traces. A task that outlives its request takes [`spawn_detached`].
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a bare tokio spawn belongs: this is the wrapper the lint sends everyone to"
)]
pub fn spawn<F>(f: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(tracing::Instrument::instrument(f, tracing::Span::current()))
}

/// `tokio::spawn` for a task that outlives its request. The task runs in `root`, which follows
/// from the caller's current span and is not its child, because a parent would stay open for the
/// task's whole life.
///
/// `root` must be a root span (`parent: None`). Debug builds assert this.
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a bare tokio spawn belongs: this is the wrapper the lint sends everyone to"
)]
pub fn spawn_detached<F>(root: tracing::Span, f: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(tracing::Instrument::instrument(f, detach(root)))
}

/// Links `root` to the caller's current span and returns it, for a caller that starts several
/// long-lived tasks under one root. `root` must be a root span.
pub fn detach(root: tracing::Span) -> tracing::Span {
    debug_assert!(
        !has_parent(&root),
        "a detached task's span must be a root (`parent: None`)"
    );
    root.follows_from(tracing::Span::current());
    // A root takes its own sampling decision: under an opted-out request it
    // records nothing, as the request does.
    mlog::otel::inherit_opt_out(&root);
    root
}

/// Whether the subscriber knows `span` to have a parent. False for a
/// disabled span and under a subscriber without a span registry.
fn has_parent(span: &tracing::Span) -> bool {
    use tracing_subscriber::registry::LookupSpan as _;
    let Some(id) = span.id() else {
        return false;
    };
    tracing::dispatcher::get_default(|d| {
        d.downcast_ref::<tracing_subscriber::Registry>()
            .and_then(|r| r.span(&id))
            .is_some_and(|s| s.parent().is_some())
    })
}

/// `tokio::task::spawn_blocking` with the caller's current span entered on the pool thread, which
/// has no span of its own.
#[expect(
    clippy::disallowed_methods,
    reason = "the one place a bare tokio spawn belongs: this is the wrapper the lint sends everyone to"
)]
pub fn spawn_blocking<F, R>(f: F) -> tokio::task::JoinHandle<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || span.in_scope(f))
}

/// The current span's trace context, for a message to carry: the nearest remembered context, else
/// with export on the span's own OTel ids.
pub(crate) fn caller_context() -> Caller {
    let current = tracing::Span::current();
    // The ids the enclosing request adopted come first: they are the trace the sender belongs to
    // whether or not the export records the current span. A span opened with `parent: None` holds
    // the trace id it was given at creation, and a span the export filter drops has no ids.
    if let Some(ctx) = remembered_context(&current) {
        return Some(ctx);
    }
    if mlog::otel::exporting() {
        return mlog::otel::align(&current, None)
            .map(|(trace_id, span_id, flags)| TraceContext::from_parts(trace_id, span_id, flags));
    }
    None
}

#[derive(Clone, Copy)]
struct Remembered(TraceContext);

/// Notes `ctx` as `span`'s trace context for [`caller_context`] to find from inside it. A no-op
/// for a disabled span or under a subscriber without a span registry.
pub(crate) fn remember(span: &tracing::Span, ctx: TraceContext) {
    use tracing_subscriber::registry::LookupSpan as _;
    let Some(id) = span.id() else {
        return;
    };
    tracing::dispatcher::get_default(|d| {
        if let Some(s) = d
            .downcast_ref::<tracing_subscriber::Registry>()
            .and_then(|r| r.span(&id))
        {
            s.extensions_mut().replace(Remembered(ctx));
        }
    });
}

fn remembered_context(span: &tracing::Span) -> Caller {
    use tracing_subscriber::registry::LookupSpan as _;
    let id = span.id()?;
    tracing::dispatcher::get_default(|d| {
        let s = d
            .downcast_ref::<tracing_subscriber::Registry>()?
            .span(&id)?;
        s.scope()
            .find_map(|s| s.extensions().get::<Remembered>().map(|r| r.0))
    })
}

pub(crate) fn channel<T>(capacity: usize) -> (Sender<T>, Receiver<T>) {
    let (tx, rx) = mpsc::channel(capacity);
    (Sender(tx), Receiver(rx))
}

/// The trace context a message was sent from, `None` when the sender ran in no traced span.
pub(crate) type Caller = Option<TraceContext>;

pub(crate) struct Sender<T>(mpsc::Sender<(T, Caller)>);

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> std::fmt::Debug for Sender<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("traced::Sender").finish()
    }
}

impl<T> Sender<T> {
    pub(crate) async fn send(&self, msg: T) -> Result<(), mpsc::error::SendError<T>> {
        self.0
            .send((msg, caller_context()))
            .await
            .map_err(|e| mpsc::error::SendError(e.0.0))
    }

    /// For a sender that knows its message's trace better than the current span does (the
    /// daemon's own boot work, sent from no span).
    #[cfg(target_os = "linux")]
    pub(crate) async fn send_from(
        &self,
        msg: T,
        caller: Caller,
    ) -> Result<(), mpsc::error::SendError<T>> {
        self.0
            .send((msg, caller))
            .await
            .map_err(|e| mpsc::error::SendError(e.0.0))
    }

    pub(crate) fn try_send(&self, msg: T) -> Result<(), mpsc::error::TrySendError<T>> {
        self.0
            .try_send((msg, caller_context()))
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full((m, _)) => mpsc::error::TrySendError::Full(m),
                mpsc::error::TrySendError::Closed((m, _)) => mpsc::error::TrySendError::Closed(m),
            })
    }

    pub(crate) fn downgrade(&self) -> WeakSender<T> {
        WeakSender(self.0.downgrade())
    }

    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.0.max_capacity() - self.0.capacity()
    }
}

pub(crate) struct WeakSender<T>(mpsc::WeakSender<(T, Caller)>);

impl<T> Clone for WeakSender<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> std::fmt::Debug for WeakSender<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("traced::WeakSender").finish()
    }
}

impl<T> WeakSender<T> {
    pub(crate) fn upgrade(&self) -> Option<Sender<T>> {
        self.0.upgrade().map(Sender)
    }
}

pub(crate) struct Receiver<T>(mpsc::Receiver<(T, Caller)>);

impl<T> std::fmt::Debug for Receiver<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("traced::Receiver").finish()
    }
}

impl<T> Receiver<T> {
    /// The handler opens its span as a root (`parent: None`) and adopts the context with
    /// [`crate::exec::adopt_trace`], so the span is the sender's child.
    pub(crate) async fn recv(&mut self) -> Option<(T, Caller)> {
        self.0.recv().await
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}

#[cfg(test)]
mod tests {
    use tracing::Instrument as _;

    #[tokio::test]
    async fn a_message_carries_its_senders_context_not_its_span() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(RecordFields);
        let _g = tracing::subscriber::set_default(subscriber);
        let (tx, mut rx) = super::channel::<u8>(1);
        let sender = tracing::info_span!(
            "rpc",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            parent_span_id = tracing::field::Empty,
        );
        let sender_id = sender.id().unwrap();
        crate::exec::adopt_trace(&sender, None);
        let sent_from = super::remembered_context(&sender).expect("adopt_trace remembers");
        async { tx.send(7).await.unwrap() }.instrument(sender).await;
        assert!(
            !is_open(&sender_id),
            "a queued message does not hold its sender's span open"
        );

        let (msg, caller) = rx.recv().await.unwrap();
        assert_eq!(msg, 7);
        assert_eq!(caller, Some(sent_from));
        let handler = tracing::info_span!(
            parent: None,
            "session.message",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            parent_span_id = tracing::field::Empty,
        );
        crate::exec::adopt_trace(&handler, caller);
        let handled = super::remembered_context(&handler).unwrap();
        assert_eq!(handled.trace_id_hex(), sent_from.trace_id_hex());
        assert_ne!(handled.span_id_hex(), sent_from.span_id_hex());
        assert_eq!(
            fields_of(&handler).get("parent_span_id"),
            Some(&sent_from.span_id_hex()),
            "the handler's span names the sender's span as parent"
        );
    }

    #[tokio::test]
    async fn a_message_from_a_nested_span_carries_the_enclosing_request() {
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry());
        let (tx, mut rx) = super::channel::<u8>(2);
        tx.send(1).await.unwrap();
        assert_eq!(rx.recv().await.unwrap().1, None);

        let request = tracing::info_span!(
            "exec",
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            parent_span_id = tracing::field::Empty,
        );
        crate::exec::adopt_trace(&request, None);
        let ctx = super::remembered_context(&request);
        assert!(ctx.is_some());
        let nested = tracing::info_span!(parent: &request, "checkouts.checkout_of");
        drop(request);
        async { tx.send(2).await.unwrap() }.instrument(nested).await;
        assert_eq!(rx.recv().await.unwrap().1, ctx);
    }

    #[derive(Clone, Default)]
    struct Recorded(std::collections::BTreeMap<String, String>);

    struct RecordFields;

    impl<S> tracing_subscriber::Layer<S> for RecordFields
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_record(
            &self,
            id: &tracing::Id,
            values: &tracing::span::Record<'_>,
            cx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Visit<'a>(&'a mut std::collections::BTreeMap<String, String>);
            impl tracing::field::Visit for Visit<'_> {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.insert(field.name().to_owned(), format!("{value:?}"));
                }
            }
            let span = cx.span(id).unwrap();
            let mut ext = span.extensions_mut();
            if ext.get_mut::<Recorded>().is_none() {
                ext.insert(Recorded::default());
            }
            values.record(&mut Visit(&mut ext.get_mut::<Recorded>().unwrap().0));
        }
    }

    fn fields_of(span: &tracing::Span) -> std::collections::BTreeMap<String, String> {
        use tracing_subscriber::registry::LookupSpan as _;
        let id = span.id().unwrap();
        tracing::dispatcher::get_default(|d| {
            d.downcast_ref::<tracing_subscriber::Registry>()
                .unwrap()
                .span(&id)
                .unwrap()
                .extensions()
                .get::<Recorded>()
                .map(|r| r.0.clone())
                .unwrap_or_default()
        })
    }

    #[derive(Clone, Default)]
    struct Links(std::sync::Arc<std::sync::Mutex<Vec<(tracing::Id, tracing::Id)>>>);

    impl<S> tracing_subscriber::Layer<S> for Links
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        fn on_follows_from(
            &self,
            span: &tracing::Id,
            follows: &tracing::Id,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            self.0.lock().unwrap().push((span.clone(), follows.clone()));
        }
    }

    fn is_open(id: &tracing::Id) -> bool {
        use tracing_subscriber::registry::LookupSpan as _;
        tracing::dispatcher::get_default(|d| {
            d.downcast_ref::<tracing_subscriber::Registry>()
                .unwrap()
                .span(id)
                .is_some()
        })
    }

    #[tokio::test]
    async fn a_detached_task_links_its_caller_and_does_not_hold_it_open() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let links = Links::default();
        let subscriber = tracing_subscriber::registry().with(links.clone());
        let _g = tracing::subscriber::set_default(subscriber);

        let request = tracing::info_span!("request");
        let request_id = request.id().unwrap();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let actor = request.in_scope(|| {
            super::spawn_detached(tracing::info_span!(parent: None, "actor"), async move {
                let current = tracing::Span::current();
                seen_tx
                    .send((current.id(), super::has_parent(&current)))
                    .unwrap();
                release_rx.await.unwrap();
            })
        });
        drop(request);

        let (actor_id, actor_has_parent) = seen_rx.await.unwrap();
        let actor_id = actor_id.expect("the task runs in its root span");
        assert!(!actor_has_parent, "the task's span is a root");
        assert_eq!(
            *links.0.lock().unwrap(),
            vec![(actor_id.clone(), request_id.clone())],
            "the root links the request it was spawned by"
        );
        assert!(
            !is_open(&request_id),
            "the request's span closed while the task lives on"
        );
        assert!(is_open(&actor_id));
        release_tx.send(()).unwrap();
        actor.await.unwrap();
    }

    #[tokio::test]
    async fn a_spawned_task_runs_in_the_callers_span() {
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry());
        let caller = tracing::info_span!("caller");
        let id = caller.id();
        assert!(id.is_some(), "the subscriber records spans");
        let traced = caller
            .in_scope(|| super::spawn(async { tracing::Span::current().id() }))
            .await
            .unwrap();
        assert_eq!(traced, id);
        #[expect(
            clippy::disallowed_methods,
            reason = "the bare call is the failure this wrapper exists for; the test shows it"
        )]
        let bare = caller
            .in_scope(|| tokio::spawn(async { tracing::Span::current().id() }))
            .await
            .unwrap();
        assert_eq!(bare, None, "the bare call loses the caller's span");
    }

    /// The subscriber is layered because a bare `Registry` never frees a closed span (the close is
    /// `Layered::try_close`'s), so [`is_open`] would hold whether or not the task kept the span.
    #[tokio::test]
    async fn a_spawned_task_holds_its_callers_span_open() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let _g = tracing::subscriber::set_default(
            tracing_subscriber::registry().with(tracing_subscriber::layer::Identity::new()),
        );
        let request = tracing::info_span!("request");
        let request_id = request.id().unwrap();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let task = request.in_scope(|| super::spawn(async move { release_rx.await.unwrap() }));
        drop(request);
        tokio::task::yield_now().await;
        assert!(is_open(&request_id), "the task holds the request's span");
        release_tx.send(()).unwrap();
        task.await.unwrap();
        assert!(
            !is_open(&request_id),
            "the request's span closes with the task"
        );
    }

    /// The pool thread sees only the global dispatcher, so this test installs one.
    #[tokio::test(flavor = "multi_thread")]
    async fn blocking_work_runs_in_the_callers_span() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best effort: a telemetry failure is a silent no-op (spec 25 principle 8)"
        )]
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
        let span = tracing::info_span!("caller");
        let id = span.id();
        assert!(
            id.is_some(),
            "the subscriber must be enabled for the test to mean anything"
        );
        let got = async {
            super::spawn_blocking(|| tracing::Span::current().id())
                .await
                .unwrap()
        }
        .instrument(span)
        .await;
        assert_eq!(got, id);
        #[expect(
            clippy::disallowed_methods,
            reason = "the bare call is the failure this wrapper exists for; the test shows it"
        )]
        let bare = async {
            tokio::task::spawn_blocking(|| tracing::Span::current().id())
                .await
                .unwrap()
        }
        .instrument(tracing::info_span!("caller2"))
        .await;
        assert_eq!(bare, None);
    }

    /// The lines of `text` outside `#[cfg(test)] mod x { .. }` blocks, with 0-based line numbers.
    fn outside_test_modules(text: &str) -> Vec<(usize, &str)> {
        let mut out = Vec::new();
        let (mut pending, mut attr_open, mut closing) = (false, 0usize, None::<String>);
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            if let Some(end) = &closing {
                if line == end.as_str() {
                    closing = None;
                }
                continue;
            }
            if t == "#[cfg(test)]" {
                pending = true;
            } else if pending && (attr_open > 0 || t.starts_with("#[")) {
                attr_open += t.matches('[').count();
                attr_open = attr_open.saturating_sub(t.matches(']').count());
            } else if pending
                && (t.starts_with("mod ")
                    || t.starts_with("pub(crate) mod ")
                    || t.starts_with("pub mod "))
            {
                pending = false;
                if t.ends_with('{') {
                    // the module ends at its own indentation's closing brace (rustfmt keeps that
                    // true), which braces inside strings and comments cannot imitate
                    let indent = line.strip_suffix(line.trim_start()).unwrap_or("");
                    closing = Some(format!("{indent}}}"));
                    continue;
                }
            } else if pending {
                pending = false;
            }
            out.push((i, line));
        }
        out
    }

    #[test]
    fn no_direct_tokio_spawn_blocking() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&src, &mut files);
        let mut bad = Vec::new();
        // A module's own `tests.rs` file is test-only, like an inline
        // `#[cfg(test)] mod tests` block that `outside_test_modules` skips.
        // `Path::ends_with` matches whole components, so only that file name.
        for f in files
            .iter()
            .filter(|f| !f.ends_with("traced.rs") && !f.ends_with("tests.rs"))
        {
            let text = std::fs::read_to_string(f).unwrap();
            for (i, line) in outside_test_modules(&text) {
                // An imported bare `spawn` (`use tokio::task::spawn;`, or
                // `spawn,` in a `use tokio::{..}` list) escapes a text
                // check; the crate's clippy `disallowed-methods` names it.
                let direct = line.contains("tokio::task::spawn_blocking")
                    || line.contains("tokio::spawn(")
                    || line.contains("tokio::task::spawn(")
                    || line.contains("use tokio::spawn")
                    || line.contains("use tokio::task::spawn;")
                    || (line.contains("use tokio::task::") && line.contains("spawn_blocking"));
                if direct && !line.trim_start().starts_with("//") {
                    bad.push(format!("{}:{}: {}", f.display(), i + 1, line.trim()));
                }
            }
        }
        assert!(
            bad.is_empty(),
            "use crate::traced::{{spawn, spawn_detached, spawn_blocking}} instead:\n{}",
            bad.join("\n")
        );
    }
}
