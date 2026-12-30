//! Renders a [`BuildEvent`] stream as lines of text.

use std::collections::HashMap;

use crate::{BuildEvent, BuildEventInner};

/// Severity of a rendered [`BuildLine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildLineKind {
    /// Progress or stdout content.
    Status,
    /// Content originating from a build's stderr.
    Stderr,
}

/// A single rendered line of build output. `text` is fully formatted and already carries the
/// package name where relevant.
#[derive(Debug, Clone)]
pub struct BuildLine {
    pub kind: BuildLineKind,
    pub text: String,
}

/// Folds [`BuildEvent`]s, fed in arrival order, into [`BuildLine`]s.
#[derive(Debug, Default)]
pub struct BuildRenderer {
    /// Build idx to package name, learned from `Start` events.
    names: HashMap<usize, String>,
    verbose: bool,
}

impl BuildRenderer {
    /// Creates a renderer. `verbose` enables per-line build-log output.
    #[must_use]
    pub fn new(verbose: bool) -> Self {
        Self {
            names: HashMap::new(),
            verbose,
        }
    }

    /// Renders one event, or returns `None` when it produces no output.
    pub fn render(&mut self, event: BuildEvent) -> Option<BuildLine> {
        match event.inner {
            BuildEventInner::Start {
                name, full_build, ..
            } => {
                let verb = if full_build { "building" } else { "up-to-date" };
                let text = format!("{verb} {name}");
                self.names.insert(event.idx, name);
                Some(BuildLine {
                    kind: BuildLineKind::Status,
                    text,
                })
            }
            BuildEventInner::Hydrate { name, .. } => Some(BuildLine {
                kind: BuildLineKind::Status,
                text: format!("fetching {name}"),
            }),
            BuildEventInner::Log { is_stderr, line } => {
                if !self.verbose {
                    return None;
                }
                let text = match self.names.get(&event.idx) {
                    Some(name) => format!("{name}: {line}"),
                    None => line,
                };
                let kind = if is_stderr {
                    BuildLineKind::Stderr
                } else {
                    BuildLineKind::Status
                };
                Some(BuildLine { kind, text })
            }
            BuildEventInner::Stop => None,
        }
    }
}
