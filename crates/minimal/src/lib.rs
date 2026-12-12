//! The minimal CLI which pairs/talks-with minimald.

// The in-process daemon's async bodies are deep: rustc's default query depth (128)
// overflows computing their layout (`queries overflow the depth limit!`), as the
// daemon crates themselves already declare.
#![recursion_limit = "256"]
mod attach;
pub mod autospawn;
// The SSH client transport lives in the shared `minimal-client` crate (used
// by the TUI as well); re-exported here so internal `crate::client::...`
// paths and downstream users of `minimal::client` keep working.
pub use minimal_client as client;
pub mod client_file;
pub mod completion;
pub mod completions;
pub mod config;
pub mod credential_approval;
pub mod dash;
pub mod diag;
pub mod dirs;
pub mod git_remote;
pub mod human_errors;
pub mod human_output;
pub mod loadouts;
pub(crate) mod mint;
pub mod prompt;
pub mod resolver;
pub mod task;
pub mod theme;
mod thread_reader;
pub(crate) mod trusted_cas;
pub mod update_check;
pub mod zed;

mod cli;
pub use cli::*;

pub(crate) use minimal_client::file_upload;

pub(crate) mod cmd;
pub use cmd::*;

#[cfg(test)]
mod tests;
