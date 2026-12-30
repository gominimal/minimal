//! Operations that create or refresh a project's `minimal.toml` and its checkouts.
//!
//! They run against a [`ProjectEnv`], which `mctx` implements.

use std::path::Path;

use common::Target;
use graph::Graph;
use mfile::LinkConfig;

use crate::Error;

mod init;
mod update;

pub use init::{InitPlan, InitProject};
pub use update::{RevChange, UpdateProject, UpdateReport};

/// The project checkout, `minimal.toml`, and VCS and graph machinery a [`ProjectOp`] runs against.
pub trait ProjectEnv {
    /// Root of the project checkout being configured.
    fn repo_dir(&self) -> &Path;

    /// The project's `minimal.toml`, or `None` during a fresh `init`.
    fn minimal_file(&self) -> Option<&mfile::File>;

    /// Resolves `branch` of `repo` to its current commit, fetching as needed.
    fn checkout_branch(&mut self, repo: &str, branch: &str) -> Result<String, Error>;

    /// Updates every known checkout.
    fn update_checkouts(&mut self) -> Result<(), Error>;

    /// Updates only the checkout `remote`, so an unreachable remote cannot gate the operation.
    fn update_checkout(&mut self, remote: &str) -> Result<(), Error>;

    /// Builds the package graph from the upstream `link`.
    fn graph_from_chain(&mut self, link: LinkConfig, target: Target) -> Result<Graph, Error>;

    /// Drops any cached remote index so the next operation fetches afresh.
    fn invalidate_remote_index(&mut self);
}

/// An operation that creates or refreshes a project's `minimal.toml` and its checkouts.
pub trait ProjectOp {
    type Result: Sized;

    /// Run the operation against the given [`ProjectEnv`].
    fn run<E: ProjectEnv>(&mut self, env: &mut E) -> Result<Self::Result, Error>;
}
