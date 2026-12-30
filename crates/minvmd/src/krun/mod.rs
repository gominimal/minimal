//! libkrun bindings and safe wrappers.
//!
//! `raw` holds the `extern "C"` declarations and `ctx` the safe wrappers over them. The
//! `unsafe extern "C"` block in `raw` has one `// SAFETY:` comment for the invariants the bindings
//! take from the C ABI. Each call from `ctx` into `raw` has its own `// SAFETY:` comment naming the
//! invariants that wrapper enforces.
//!
//! Compiled only under the `minvmd_libkrun` cfg (macOS always, Linux when libkrun is installed).

mod ctx;
mod raw;

pub use ctx::Context;
pub use raw::{DiskFormat, KernelFormat, LogLevel, SyncMode};
