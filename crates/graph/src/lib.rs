//! The in-memory, semantic graph of software which make up a minimal environment.
use std::collections::HashSet;

use common::{SpecHash, SpecOrigin};
use serde::{Deserialize, Serialize};

/// An error during construction or processing of the dependency graph.
///
/// Left hand-rolled rather than converted to `thiserror`: its only
/// `Display`-like output is the bespoke terminal renderer in [`Error::report_to`],
/// and it has no `Display`/`std::error::Error` impl to reproduce. `thiserror`'s
/// required `#[error("...")]` strings would therefore *introduce* new observable
/// output instead of preserving existing bytes, and the lone `From<decode::Error>`
/// below is not worth a derive on its own.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Error {
    /// An error occurred during decoding.
    Decode(decode::Error),
    /// A subset depended on an output that doesnt exist.
    NoSuchOutput {
        output: String,
        from: (BuildSpecRef, String),
        build: (BuildSpecRef, String),
    },
    /// A package existed that shadowed an existing package.
    ConflictingPackage {
        from: (BuildSpecRef, String),
        build: (BuildSpecRef, String),
    },
    /// A profile with a certain name was requested, but did not exist.
    NoSuchProfile { name: String },
    /// A stack with a certain name was requested, but did not exist.
    NoSuchStack { name: String },
    /// A profile has the same name as a profile in a higher layer, but did not extend it.
    ConflictingProfile { name: String },
    /// A stack has the same name as a stack in a higher layer.
    ConflictingStack { name: String },
    /// A container has the same name as a container in a higher layer.
    ConflictingContainer { name: String },
    /// A package with a certain name was requested, but not found in the graph.
    NoSuchPkg { name: String },
    /// Failed to load the source code for an upstream.
    Fetch(String),
    /// A layer declared a git upstream, but did not lock it to a commit.
    UpstreamNotPinned {
        upstream: String,
        at_layer: SpecOrigin,
    },
    /// A layer loaded on a box's behalf names an upstream or sideload the
    /// box may not follow (see [`BoxScope::check_link`]): `link` as the
    /// layer wrote it, and why. Nothing at the place it names is read.
    LinkRefused { link: String, reason: String },
}

impl Error {
    /// Writes a human-friendly error to the given terminal.
    pub fn report_to(&self, writer: &mut dyn codespan_reporting::term::termcolor::WriteColor) {
        match self {
            Error::Decode(e) => e.report_to(writer),
            Error::NoSuchOutput {
                from,
                output,
                build: _,
            } => writeln!(
                writer,
                "Error: subset referenced output '{}' on '{}' which does not exist",
                output, from.1,
            )
            .unwrap(),
            Error::NoSuchProfile { name } => {
                writeln!(writer, "Error: profile '{}' does not exist", name,).unwrap()
            }
            Error::NoSuchStack { name } => {
                writeln!(writer, "Error: stack '{}' does not exist", name,).unwrap()
            }
            Error::ConflictingProfile { name } => writeln!(
                writer,
                "Error: profile '{}' already exists - if you want to extend it, set 'from_profile'",
                name,
            )
            .unwrap(),
            Error::ConflictingStack { name } => {
                writeln!(writer, "Error: stack '{}' already exists", name,).unwrap()
            }
            Error::ConflictingContainer { name } => {
                writeln!(writer, "Error: container '{}' already exists", name,).unwrap()
            }
            Error::ConflictingPackage { from, .. } => {
                writeln!(writer, "Error: package '{}' already exists", from.1,).unwrap()
            }
            Error::NoSuchPkg { name } => {
                writeln!(writer, "Error: package '{}' does not exist", name,).unwrap()
            }
            Error::Fetch(e) => {
                writeln!(writer, "Error: failed to fetch upstream layer: {}", e).unwrap()
            }
            Error::LinkRefused { link, reason } => writeln!(
                writer,
                "Error: the upstream or sideload '{}' is refused: {}",
                link, reason
            )
            .unwrap(),
            Error::UpstreamNotPinned { upstream, at_layer } => writeln!(
                writer,
                "Error: the layer {:?} declares an upstream '{}' but does not pin it to a commit",
                at_layer, upstream
            )
            .unwrap(),
        }
    }

    /// [`Error::report_to`]'s text with no colour and no leading `Error: `,
    /// for a caller that carries the error on as a message of its own.
    pub fn message(&self) -> String {
        let mut buf = codespan_reporting::term::termcolor::Buffer::no_color();
        self.report_to(&mut buf);
        let text = String::from_utf8_lossy(buf.as_slice());
        let text = text.trim_end();
        text.strip_prefix("Error: ").unwrap_or(text).to_string()
    }

    /// Writes a human-friendly representation of the error to standard out.
    pub fn report_to_stderr(&self) {
        common::report_to_stderr(|w| self.report_to(w));
    }
}

impl From<decode::Error> for Error {
    fn from(e: decode::Error) -> Self {
        Self::Decode(e)
    }
}

/// A reference to some other [BuildSpec] in a [Graph].
#[derive(Debug, Clone, Copy, Hash, Eq, PartialEq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BuildSpecRef(pub(crate) generational_arena::Index);

impl BuildSpecRef {
    /// Returns the index of the BuildSpec in the arena.
    ///
    /// This effectively erases the type and all generation-safety: do not use unless you
    /// know what youre doing.
    pub fn index(&self) -> usize {
        self.0.into_raw_parts().0
    }
}

/// Something which indicates what builds are done + useable from some cache.
pub trait BinProvider: std::fmt::Debug + Send {
    fn exists(&self, bsr: &BuildSpecRef) -> bool;
}

impl BinProvider for () {
    fn exists(&self, _bsr: &BuildSpecRef) -> bool {
        false
    }
}

impl<BP: BinProvider + ?Sized> BinProvider for Box<BP> {
    fn exists(&self, bsr: &BuildSpecRef) -> bool {
        self.as_ref().exists(bsr)
    }
}

impl<BP1: BinProvider, BP2: BinProvider> BinProvider for (BP1, BP2) {
    fn exists(&self, bsr: &BuildSpecRef) -> bool {
        self.0.exists(bsr) || self.1.exists(bsr)
    }
}

impl<BP1: BinProvider, BP2: BinProvider, BP3: BinProvider> BinProvider for (BP1, BP2, BP3) {
    fn exists(&self, bsr: &BuildSpecRef) -> bool {
        self.0.exists(bsr) || self.1.exists(bsr) || self.2.exists(bsr)
    }
}

/// A wrapper for types implementing [BinProvider] that pretends specific specs are never cached.
#[derive(Debug)]
pub struct MaskingBinProvider<BP: BinProvider> {
    p: BP,
    masked: HashSet<BuildSpecRef>,
}

impl<BP: BinProvider> MaskingBinProvider<BP> {
    pub fn new<I: IntoIterator<Item = R>, R: Into<BuildSpecRef>>(provider: BP, mask: I) -> Self {
        Self {
            p: provider,
            masked: mask.into_iter().map(|e| e.into()).collect(),
        }
    }

    pub fn into_inner(self) -> BP {
        self.p
    }
}

impl<BP: BinProvider> BinProvider for MaskingBinProvider<BP> {
    fn exists(&self, bsr: &BuildSpecRef) -> bool {
        if self.masked.contains(bsr) {
            false
        } else {
            self.p.exists(bsr)
        }
    }
}

mod builds;
pub use builds::{
    AttrValue, BuildDep, BuildOutput, BuildSpec, RuntimeDep, SourceFetch, SourceInput, SpecTest,
    SubsetInput,
};

mod env_mapping;
pub use env_mapping::{
    EnvFsMapping, EnvMappingClass, EnvMappingError, EnvMappingErrorKind, EnvMappingKind,
};

mod env_setup;
pub use env_setup::{SetupForPackages, env_var_refusal, is_valid_env_var_name};

// Re-exported so downstream crates can inspect the `Stack` a
// `Graph::stack(name)` lookup returns without pulling in `decode`
// directly.
pub use decode::Stack;

mod graph;
pub use graph::Graph;

mod confine;
mod loader;
pub use confine::{BoxScope, LocalLinks};
pub use loader::{ChainLoader, LayerCache, LayerCacheDir, SourceProvider};

pub mod wire;

mod spec_hasher;
pub use spec_hasher::{ContainerHasher, SpecHasher};

mod planner;
pub use planner::Dep as PlannerDep;
pub use planner::{ExecPlan, PlanErr};

mod transitives;
pub use transitives::Dep as TransitivesDep;
pub use transitives::Transitives;
