//! Gives an exported `error`-only event a log body.
//!
//! `#[tracing::instrument(err)]` logs a failure with `error` as its only field, which the bridge
//! exports with an empty body that a search of log bodies never finds.
//!
//! [`BodyFromError`] marks an event with an `error` field and no `message` field, and
//! [`FillBody`] gives its record the body `<target>::<span name> failed: <error>`, or
//! `<target>: <error>` when no span of the same target applies. Records with a message or with
//! no string `error` attribute are not touched.

use std::cell::Cell;
use std::time::Duration;

use opentelemetry::InstrumentationScope;
use opentelemetry::logs::{AnyValue, LogRecord as _, Severity};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::{LogProcessor, SdkLogRecord};
use tracing::level_filters::LevelFilter;
use tracing::subscriber::Interest;
use tracing::{Dispatch, Event, Metadata, Subscriber, span};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

thread_local! {
    /// The target and span name of the event the bridge is handling. The bridge emits
    /// synchronously, so [`FillBody`] reads it on the same thread.
    static PENDING: Cell<Option<(&'static str, Option<&'static str>)>> = const { Cell::new(None) };
}

fn put(pending: Option<(&'static str, Option<&'static str>)>) {
    // During thread teardown the slot is gone; the record keeps its body.
    PENDING.try_with(|p| p.set(pending)).unwrap_or(());
}

/// Clears [`PENDING`] when the bridge is done, even if it panicked.
struct Reset;

impl Drop for Reset {
    fn drop(&mut self) {
        put(None);
    }
}

/// Wraps the log export layer and records the target and span name of an `error` event with
/// no `message` for [`FillBody`].
pub struct BodyFromError<L>(pub(crate) L);

impl<S, L> Layer<S> for BodyFromError<L>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    L: Layer<S>,
{
    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let metadata = event.metadata();
        let fields = metadata.fields();
        if fields.field("message").is_some() || fields.field("error").is_none() {
            self.0.on_event(event, ctx);
            return;
        }
        // Not `ctx.event_span`: `ctx` looks spans up through the export filter, so a hidden span
        // (a debug `#[instrument(err)]` function's under `info`) gives way to a caller's span.
        // The subscriber's current span ignores per-layer filters. An explicit parent can only
        // be looked up through `ctx`, and when hidden it names nothing.
        let span = if event.is_root() {
            None
        } else if event.is_contextual() {
            ctx.current_span().metadata()
        } else {
            event
                .parent()
                .and_then(|id| ctx.span(id))
                .map(|s| s.metadata())
        };
        // `#[instrument]` gives its span and its `err` event the same target, so a span from
        // another target is a caller's and is not named.
        let span = span
            .filter(|s| s.target() == metadata.target())
            .map(|s| s.name());
        put(Some((metadata.target(), span)));
        let _reset = Reset;
        self.0.on_event(event, ctx);
    }

    fn on_register_dispatch(&self, subscriber: &Dispatch) {
        self.0.on_register_dispatch(subscriber);
    }
    fn on_layer(&mut self, subscriber: &mut S) {
        self.0.on_layer(subscriber);
    }
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        self.0.register_callsite(metadata)
    }
    fn enabled(&self, metadata: &Metadata<'_>, ctx: Context<'_, S>) -> bool {
        self.0.enabled(metadata, ctx)
    }
    fn max_level_hint(&self) -> Option<LevelFilter> {
        self.0.max_level_hint()
    }
    fn event_enabled(&self, event: &Event<'_>, ctx: Context<'_, S>) -> bool {
        self.0.event_enabled(event, ctx)
    }
    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        self.0.on_new_span(attrs, id, ctx);
    }
    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, S>) {
        self.0.on_record(id, values, ctx);
    }
    fn on_follows_from(&self, id: &span::Id, follows: &span::Id, ctx: Context<'_, S>) {
        self.0.on_follows_from(id, follows, ctx);
    }
    fn on_enter(&self, id: &span::Id, ctx: Context<'_, S>) {
        self.0.on_enter(id, ctx);
    }
    fn on_exit(&self, id: &span::Id, ctx: Context<'_, S>) {
        self.0.on_exit(id, ctx);
    }
    fn on_close(&self, id: span::Id, ctx: Context<'_, S>) {
        self.0.on_close(id, ctx);
    }
    fn on_id_change(&self, old: &span::Id, new: &span::Id, ctx: Context<'_, S>) {
        self.0.on_id_change(old, new, ctx);
    }
}

/// The logger's first processor, so later processors see the body it sets.
#[derive(Debug)]
pub(crate) struct FillBody;

impl LogProcessor for FillBody {
    fn emit(&self, record: &mut SdkLogRecord, _scope: &InstrumentationScope) {
        let Some((target, span)) = PENDING.try_with(Cell::get).ok().flatten() else {
            return;
        };
        if record.body().is_some() {
            return;
        }
        let Some(error) = record.attributes_iter().find_map(|(k, v)| match v {
            AnyValue::String(s) if k.as_str() == "error" => Some(s.as_str()),
            _ => None,
        }) else {
            return;
        };
        let body = match span {
            Some(name) => format!("{target}::{name} failed: {error}"),
            None => format!("{target}: {error}"),
        };
        record.set_body(AnyValue::from(body));
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        Ok(())
    }

    /// This processor only edits records that others take.
    fn event_enabled(&self, _level: Severity, _target: &str, _name: Option<&str>) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use opentelemetry::logs::AnyValue;
    use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
    use opentelemetry_sdk::logs::{InMemoryLogExporter, SdkLoggerProvider};
    use tracing::level_filters::LevelFilter;
    use tracing_subscriber::layer::Identity;
    use tracing_subscriber::prelude::*;

    /// Runs `f` under the export stack as `log_layer` builds it and returns each exported
    /// record's body and `error` attribute.
    fn exported(f: impl FnOnce()) -> Vec<(Option<String>, Option<String>)> {
        exported_with(false, f)
    }

    /// [`exported`], and with `debug_elsewhere` another layer admits every level, so debug
    /// spans exist while the export filter hides them.
    fn exported_with(
        debug_elsewhere: bool,
        f: impl FnOnce(),
    ) -> Vec<(Option<String>, Option<String>)> {
        let exporter = InMemoryLogExporter::default();
        let provider = SdkLoggerProvider::builder()
            .with_log_processor(super::FillBody)
            .with_simple_exporter(exporter.clone())
            .build();
        // A `Filtered` layer is typed by the subscriber below it, so each branch builds its own.
        let bridge = || super::BodyFromError(OpenTelemetryTracingBridge::new(&provider));
        if debug_elsewhere {
            let subscriber = tracing_subscriber::registry()
                .with(Identity::new().with_filter(LevelFilter::TRACE))
                .with(bridge().with_filter(LevelFilter::INFO));
            tracing::subscriber::with_default(subscriber, f);
        } else {
            let subscriber =
                tracing_subscriber::registry().with(bridge().with_filter(LevelFilter::INFO));
            tracing::subscriber::with_default(subscriber, f);
        }
        let text = |v: &AnyValue| match v {
            AnyValue::String(s) => s.as_str().to_owned(),
            other => format!("{other:?}"),
        };
        exporter
            .get_emitted_logs()
            .unwrap()
            .iter()
            .map(|l| {
                let error = l
                    .record
                    .attributes_iter()
                    .find(|(k, _)| k.as_str() == "error")
                    .map(|(_, v)| text(v));
                (l.record.body().map(text), error)
            })
            .collect()
    }

    #[tracing::instrument(err)]
    fn fails() -> Result<(), String> {
        Err("disk full".to_owned())
    }

    #[test]
    fn an_instrumented_failure_gets_a_body_from_its_span_and_error() {
        let got = exported(|| {
            assert!(fails().is_err());
            tracing::error!(error = "boom");
        });
        assert_eq!(
            got,
            vec![
                (
                    Some("mlog::otel::body::tests::fails failed: disk full".to_owned()),
                    Some("disk full".to_owned())
                ),
                (
                    Some("mlog::otel::body::tests: boom".to_owned()),
                    Some("boom".to_owned())
                ),
            ]
        );
    }

    #[tracing::instrument(level = "debug", err)]
    fn loads() -> Result<(), String> {
        Err("bad graph".to_owned())
    }

    #[test]
    fn a_span_the_export_filter_hides_is_still_the_one_named() {
        let got = exported_with(true, || {
            let _in = tracing::info_span!("materialize").entered();
            assert!(loads().is_err());
        });
        let alone = exported_with(true, || assert!(loads().is_err()));
        let want = (
            Some("mlog::otel::body::tests::loads failed: bad graph".to_owned()),
            Some("bad graph".to_owned()),
        );
        assert_eq!((got, alone), (vec![want.clone()], vec![want]));
    }

    #[test]
    fn a_span_the_export_filter_admits_names_itself() {
        let got = exported_with(true, || {
            let _in = tracing::info_span!("materialize").entered();
            assert!(fails().is_err());
        });
        assert_eq!(
            got,
            vec![(
                Some("mlog::otel::body::tests::fails failed: disk full".to_owned()),
                Some("disk full".to_owned())
            )]
        );
    }

    #[test]
    fn a_callers_span_from_another_module_is_not_named() {
        let got = exported_with(false, || {
            let _in = tracing::info_span!(target: "op::materialize", "materialize").entered();
            assert!(loads().is_err());
        });
        assert_eq!(
            got,
            vec![(
                Some("mlog::otel::body::tests: bad graph".to_owned()),
                Some("bad graph".to_owned())
            )]
        );
    }

    #[test]
    fn an_explicit_parent_is_named_only_when_admitted() {
        let got = exported_with(true, || {
            let shown = tracing::info_span!("step");
            let hidden = tracing::debug_span!("load");
            let _in = tracing::info_span!("outer").entered();
            tracing::error!(parent: &shown, error = "a");
            tracing::error!(parent: &hidden, error = "b");
        });
        assert_eq!(
            got,
            vec![
                (
                    Some("mlog::otel::body::tests::step failed: a".to_owned()),
                    Some("a".to_owned())
                ),
                (
                    Some("mlog::otel::body::tests: b".to_owned()),
                    Some("b".to_owned())
                ),
            ]
        );
    }

    #[test]
    fn a_message_or_a_missing_error_is_left_alone() {
        let got = exported(|| {
            let _in = tracing::info_span!("step").entered();
            tracing::error!(error = "e", "own message");
            tracing::error!(code = 3);
        });
        assert_eq!(
            got,
            vec![
                (Some("own message".to_owned()), Some("e".to_owned())),
                (None, None),
            ]
        );
    }
}
