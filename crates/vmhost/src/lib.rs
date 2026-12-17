//! The VM's saved state and lifecycle states, shared by the VM program and the `min` CLI.
//!
//! The CLI reads and repairs a VM's state through this crate, so it builds without the VM
//! program.

pub mod lifecycle;
pub mod state;
