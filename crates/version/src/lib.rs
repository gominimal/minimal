//! Version shared by the `min`, `mip`, `minimald` and `minvmd` binaries, derived at build time
//! from `MINIMAL_RELEASE_VERSION`, else `git describe` against `v*` tags, else the workspace
//! `package.version` (see `scheme.rs`).

/// Compact SemVer version shown by `-V`.
pub const VERSION: &str = env!("MINIMAL_VERSION");

/// Verbose version shown by `--version`. It equals [`VERSION`] when a `v*` tag is reachable and
/// adds the commit id when none is.
pub const LONG_VERSION: &str = env!("MINIMAL_LONG_VERSION");

// The derivation is compiled into the build script (`build.rs` includes the
// same file); here it exists only so its unit tests run under `cargo test`.
#[cfg(test)]
mod scheme;
