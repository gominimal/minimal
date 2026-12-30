//! Span helpers that the VM program and the stop of a VM share.

use minimald_rpc::trace::TraceContext;

/// Marks a span failed (`otel.status_code = ERROR`) when dropped, unless [`ErrorUnlessOk::ok`] was
/// called first, so every early return (`?`, `bail!`) fails it and only the path that reaches the
/// end clears it. The span must declare `otel.status_code`.
pub struct ErrorUnlessOk<'a>(Option<&'a tracing::Span>);

impl<'a> ErrorUnlessOk<'a> {
    /// Arms the guard over `span`.
    #[must_use]
    pub fn new(span: &'a tracing::Span) -> Self {
        Self(Some(span))
    }

    /// Disarms the guard, so the span keeps its status.
    pub fn ok(mut self) {
        self.0 = None;
    }
}

impl Drop for ErrorUnlessOk<'_> {
    fn drop(&mut self) {
        if let Some(span) = self.0 {
            span.record("otel.status_code", "ERROR");
        }
    }
}

/// The current span's context as a W3C `traceparent`, when telemetry is on
/// and the span is exported; `None` otherwise.
#[must_use]
pub fn traceparent() -> Option<String> {
    let (t, s, f) = mlog::otel::align(&tracing::Span::current(), None)?;
    Some(TraceContext::from_parts(t, s, f).traceparent())
}
