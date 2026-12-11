//! libkrun bindings and safe wrappers.
//!
//! `raw` holds the `extern "C"` declarations and `ctx` the safe wrappers over them.
//!
//! Compiled only under the `minvmd_libkrun` cfg (macOS always, Linux when libkrun is installed).

mod ctx;
mod raw;

pub use ctx::Context;
pub use raw::{DiskFormat, KernelFormat, LogLevel, SyncMode};
