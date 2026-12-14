//! Shared plumbing for rendering `codespan-reporting` diagnostics.

use codespan_reporting::term::termcolor::{ColorChoice, StandardStream, WriteColor};

/// Passes a color-aware stderr writer to `write` so it can render a diagnostic.
pub fn report_to_stderr(write: impl FnOnce(&mut dyn WriteColor)) {
    write(&mut StandardStream::stderr(ColorChoice::Auto).lock());
}
