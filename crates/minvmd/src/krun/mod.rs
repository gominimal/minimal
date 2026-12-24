//! The libkrun VM backend.
//!
//! libkrun 2.x is a Rust library and minvmd links it as one, so this module is safe Rust over
//! libkrun's own types: `ctx` holds [`Context`], which collects a VM's configuration and starts
//! it, and the disk and kernel enums are libkrun's.
//!
//! Compiled only under the `minvmd_libkrun` cfg (the `libkrun` feature on a host libkrun runs on).

mod ctx;

pub use ::krun::{DiskFormat, KernelFormat, SyncMode};
pub use ctx::{Context, KRUN_LOG_ENV, log_directive};
