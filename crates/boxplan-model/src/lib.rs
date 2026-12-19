//! The launch protocol between the daemon, the launcher and the box.
//!
//! The state holds the kernel's own machines (`creds::CredState`,
//! `status::Launch`), and only the kernel's transitions change them
//! (`creds::apply`, `status::observe`). The model adds what no kernel function
//! decides: who is alive, the pipe's queue, the launch's program counter, the
//! program's own moves after the exec, and which action came last. One
//! function, [`step`], is the transition relation for the explorer
//! (`crates/fv-boxplan`) and for Kani (the proofs), so the two read the same code.
//!
//! How a box ends once its daemon is gone, and whether the lock of its id
//! slot outlasts it, is a model of its own ([`ends`]): the launch model
//! ends a box in the step its daemon dies in.
//!
//! The table of expected results is `crates/boxplan/model/expected.tsv`;
//! `crates/fv-boxplan` holds this model to each row: the table's own
//! verdict, the action that breaks it, and its pinned state count.
#![forbid(unsafe_code)]

pub mod design;
pub mod ends;
pub mod explore;
#[cfg(all(kani, feature = "kani-found"))]
mod found;
pub mod launch;
#[cfg(kani)]
mod proofs;
pub mod props;

pub use design::{Design, INSTANCES, Mut, instance};
pub use launch::{Act, S, init, step};
