//! The bundle's `manifest.json`: what was collected and how it was transformed, what was
//! skipped, and which collectors failed.

use serde::Serialize;

/// How a bundled file's content relates to the original.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Redaction {
    /// Copied verbatim.
    None,
    /// Secret-shaped values masked by key; structure preserved.
    Keys,
    /// Only names/sizes/metadata captured, never contents.
    ListingOnly,
    /// Only the trailing portion of a large file was captured.
    TailCapped,
    /// A streamed source exceeded its cap; only the leading portion was captured.
    Truncated,
    /// Free-text credential scrubbing was applied.
    Scrubbed,
    /// Both [`Self::TailCapped`] and [`Self::Scrubbed`] hold.
    TailCappedScrubbed,
}

/// Top-level manifest, serialized as the bundle's `manifest.json`.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct Manifest {
    /// Bump when the bundle layout changes incompatibly.
    pub schema_version: u32,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Version of the producing binary (CLI or daemon).
    pub version: String,
    /// Wall-clock duration of the whole collection run.
    pub duration_ms: u64,
    /// The project this bundle belongs to.
    pub project: ProjectScope,
    pub collected: Vec<CollectedEntry>,
    pub skipped: Vec<SkippedEntry>,
    pub errors: Vec<CollectorError>,
}

pub const SCHEMA_VERSION: u32 = 1;

/// What project a bundle was collected from.
#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ProjectScope {
    /// No project was resolved, for the reason given.
    Unknown { reason: String },
    /// The bundle is attributable to this project.
    Identified(ProjectIdentity),
}

impl ProjectScope {
    /// The scope a bundle carries until a producer records one.
    pub fn unrecorded() -> Self {
        Self::Unknown {
            reason: "no project scope was recorded by the producer".to_string(),
        }
    }
}

/// The identity of the project a bundle came from.
///
/// It holds no configuration values, because the manifest header is not redacted.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct ProjectIdentity {
    /// The project's directory name.
    pub name: String,
    /// Absolute path of the project root on the producing host.
    pub root: String,
    /// The config file that makes the directory a project, relative to `root`: `minimal.toml` or
    /// `.minimal/minimal.toml`.
    pub config: String,
}

impl ProjectIdentity {
    /// Records a project by name, root, and the config file that defines it.
    pub fn new(
        name: impl Into<String>,
        root: impl Into<String>,
        config: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            root: root.into(),
            config: config.into(),
        }
    }
}

/// One file that made it into the bundle.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct CollectedEntry {
    /// Path relative to the bundle root.
    pub path: String,
    pub redaction: Redaction,
    pub bytes: u64,
}

/// Something deliberately not collected.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct SkippedEntry {
    pub what: String,
    pub reason: String,
}

/// A collector that failed; the bundle carries on without its output.
#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct CollectorError {
    pub collector: String,
    pub error: String,
    pub duration_ms: u64,
}
