//! What the `min` CLI shares with the VM program about a VM: its saved state and lifecycle states,
//! the names of the files in its host dir, its saved box names, the stop of the VM, and the
//! read of the node's collided mirror ports from its control socket.
//!
//! The CLI reads, repairs and stops a VM through this crate, so it builds without the VM program.

pub mod lifecycle;
pub mod mirror;
pub mod names;
pub mod state;
pub mod stop;
pub mod telemetry;
