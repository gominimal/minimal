//! [`ProjectSetup`]: the `mctx` adapter implementing [`op::ProjectEnv`].

use std::path::{Path, PathBuf};

use checkouts::{GitRef, ManagerHandle as VcsManagerHandle};
use common::Target;
use graph::Graph;
use mfile::LinkConfig;

use crate::{Config, DaemonContext, Error, MFileSearchStrategy};

/// The environment project-setup operations ([`op::InitProject`],
/// [`op::UpdateProject`]) run against.
///
/// Unlike [`Context`], this can be constructed without a `minimal.toml` on disk,
/// which `init` requires when bootstrapping a fresh project.
pub struct ProjectSetup {
    config: Config,
    vcs: VcsManagerHandle,
    stdlib_dir: PathBuf,
    mfile: Option<mfile::File>,
    repo_dir: PathBuf,
    /// The workspace of the box this environment works for, if any: its
    /// links are judged as a box's are (inbox#1258).
    within: Option<PathBuf>,
}

impl ProjectSetup {
    /// Builds an environment for `init`, loading a `minimal.toml` if one is
    /// already present (the user may be re-initializing).
    pub fn for_init(config: Config) -> Result<Self, Error> {
        let strategy = match config.repo_dir_override() {
            Some(path) => MFileSearchStrategy::Override(path.to_path_buf()),
            None => MFileSearchStrategy::CurrentDirOnly,
        };
        Self::for_init_with(config, strategy)
    }

    /// [`Self::for_init`] for the workspace `root` of a box, which the daemon
    /// initializes on the box's behalf: a `minimal.toml` already there is
    /// read beneath `root` ([`MFileSearchStrategy::Within`]).
    pub fn for_init_within(config: Config, root: PathBuf) -> Result<Self, Error> {
        let mut setup = Self::for_init_with(config, MFileSearchStrategy::Within(root.clone()))?;
        setup.within = Some(root);
        Ok(setup)
    }

    fn for_init_with(config: Config, strategy: MFileSearchStrategy) -> Result<Self, Error> {
        let (vcs, _cache, stdlib_dir) = DaemonContext::sub_setup(&config)?;
        let mfile = match strategy.find_mfile() {
            Ok(m) => Some(m),
            Err(Error::MFile(mfile::Error::NotFound)) => None,
            Err(e) => return Err(e),
        };
        let repo_dir = resolve_repo_dir(&config, mfile.as_ref())?;
        Ok(Self {
            config,
            vcs,
            stdlib_dir,
            mfile,
            repo_dir,
            within: None,
        })
    }

    /// Builds an environment from the parts of an existing [`Context`].
    pub(crate) fn from_parts(
        config: Config,
        vcs: VcsManagerHandle,
        stdlib_dir: PathBuf,
        mfile: mfile::File,
        repo_dir: PathBuf,
        within: Option<PathBuf>,
    ) -> Self {
        Self {
            config,
            vcs,
            stdlib_dir,
            mfile: Some(mfile),
            repo_dir,
            within,
        }
    }

    /// The box this environment works for, if any.
    fn box_scope(&self) -> Option<graph::BoxScope> {
        self.within
            .clone()
            .map(|root| graph::BoxScope::new(root, self.config.box_local_links()))
    }

    /// The refusal, for a box, of a remote that names a repository on this
    /// machine, made before anything clones or fetches it.
    fn remote_refusal(&self, repo: &str) -> Option<op::Error> {
        let scope = self.box_scope()?;
        let link = LinkConfig::Git {
            repo: repo.to_string(),
            branch: None,
            locked_commit: None,
        };
        match scope.check_link(&link) {
            Ok(()) => None,
            Err(graph::Error::LinkRefused { link, reason }) => Some(op::Error::Other(
                anyhow::anyhow!("the upstream or sideload '{link}' is refused: {reason}"),
            )),
            Err(other) => Some(op::Error::Other(anyhow::anyhow!("{other:?}"))),
        }
    }
}

/// Resolves the project root: the minimal file's repo, else the configured
/// override, else the current directory.
fn resolve_repo_dir(config: &Config, mfile: Option<&mfile::File>) -> Result<PathBuf, Error> {
    if let Some(p) = mfile.and_then(|m| m.repo_path()) {
        return Ok(p.to_path_buf());
    }
    if let Some(p) = config.repo_dir_override() {
        return Ok(p.to_path_buf());
    }
    std::env::current_dir().map_err(|e| Error::IO("Getting current directory", PathBuf::new(), e))
}

impl op::ProjectEnv for ProjectSetup {
    fn repo_dir(&self) -> &Path {
        &self.repo_dir
    }

    fn minimal_file(&self) -> Option<&mfile::File> {
        self.mfile.as_ref()
    }

    fn checkout_branch(&mut self, repo: &str, branch: &str) -> Result<String, op::Error> {
        if let Some(refusal) = self.remote_refusal(repo) {
            return Err(refusal);
        }
        self.vcs
            .checkout_of(repo, GitRef::Branch(branch.to_string()))
            .map(|(_dir, rev)| rev)
            .map_err(|e| op::Error::Other(anyhow::Error::from(e)))
    }

    fn update_checkouts(&mut self) -> Result<(), op::Error> {
        self.vcs
            .update()
            .map_err(|e| op::Error::Other(anyhow::Error::from(e)))
    }

    fn update_checkout(&mut self, remote: &str) -> Result<(), op::Error> {
        if let Some(refusal) = self.remote_refusal(remote) {
            return Err(refusal);
        }
        self.vcs
            .update_remote(remote)
            .map_err(|e| op::Error::Other(anyhow::Error::from(e)))
    }

    fn graph_from_chain(&mut self, link: LinkConfig, target: Target) -> Result<Graph, op::Error> {
        let mut layer_cache = graph::LayerCacheDir(self.config.layer_cache_dir());
        match self.box_scope() {
            Some(scope) => Graph::new_from_chain_within(
                self.vcs.clone(),
                &mut layer_cache,
                link,
                self.stdlib_dir.clone(),
                target,
                scope,
            ),
            None => Graph::new_from_chain(
                self.vcs.clone(),
                &mut layer_cache,
                link,
                self.stdlib_dir.clone(),
                target,
            ),
        }
        .map_err(|e| op::Error::Other(anyhow::anyhow!("loading package graph: {e:?}")))
    }

    fn invalidate_remote_index(&mut self) {
        std::fs::remove_file(self.config.index_dir().join(rcache::INDEX_FILENAME)).ok();
    }
}
