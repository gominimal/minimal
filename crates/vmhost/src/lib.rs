//! What the `min` CLI shares with the VM program about a VM: its saved state and lifecycle states,
//! the names of the files in its host dir, its saved box names, and the stop of the VM.
//!
//! The CLI reads, repairs and stops a VM through this crate, so it builds without the VM program.

pub mod lifecycle;
pub mod names;
pub mod state;
pub mod stop;
pub mod telemetry;
