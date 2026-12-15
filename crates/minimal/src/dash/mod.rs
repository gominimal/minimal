//! `min dash`, the session manager TUI.

pub mod app;
pub mod event;
pub mod filter;
pub mod render;
pub mod rpc;
pub mod state;

pub use app::{DashOptions, run};
