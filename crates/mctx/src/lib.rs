//! Top-level API for minimal tooling.
#![recursion_limit = "256"]

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use anyhow::anyhow;
use checkouts::{Manager as VcsManager, ManagerHandle as VcsManagerHandle};
use common::fetchers::{AnyBackend, AnyRespError, AnyUrl};
use common::{SpecOrigin, Target};
use google_cloud_storage::client::Storage as GcsStorage;
use lcache::CacheBinProvider;
use ot::OpTracker;
use rcache::{Error as RemoteError, RemoteBinProvider, RemoteCache, RemoteCacheWriter};

mod error;
pub use error::{Error, remote_cache_setup_error};
mod config;
pub use config::{
    Config, ConfigBuilder, ConfigError, DEFAULT_REMOTE_CACHE_BUCKET, TaskAttachmentPolicy,
};
mod attachment_hook;
pub mod commands;
mod env;
pub use attachment_hook::{GatedTask, PackageMapping, TaskAttachmentGate, gate_task_attachments};
use graph::Error as GraphError;
use graph::{BinProvider, BuildSpecRef, Graph, MaskingBinProvider, Transitives};
use mfile::{EnvAttachments, EnvVarValue, LinkConfig, Task};
pub use sandbox::config::Invocation;

mod mfile_search_strategy;
pub use mfile_search_strategy::MFileSearchStrategy;

mod project_setup;
pub use project_setup::ProjectSetup;

pub use env::{
    AttachmentHome, CHECK_NO_PROJECT, CHECK_PASSED, CHECK_SOME_FAILED, CheckArgs, Env,
    InBoxRequest, RunCommand, RunCommandError, WdLayout, already_installed, check_failed,
    check_object_lines, host_attachment_refusal, install_failed, installed,
    interpolate_task_strings, min_helper, no_such_package, patched_build_failed,
    patched_build_written, request_bytes, session_attachment_error, session_attachment_mappings,
    set_env_line, task_arg_env, task_command, task_run_command, write_check_end, write_error_end,
    write_msg_lines, write_search,
};
use tokio::sync::Semaphore;
use toml_edit::{Array, DocumentMut, Item, TableLike, Value};

use crate::env::EnvArgs;

/// The local cache.
pub type Cache = lcache::Cache<lcache::LocalDir>;

/// Anything which represents a set of packages.
pub trait PackageSelection {
    type NameIter<'a>: Iterator<Item = &'a str>
    where
        Self: 'a;
    type RefIter<'a>: Iterator<Item = &'a BuildSpecRef>
    where
        Self: 'a;

    fn as_names(&self) -> Option<Self::NameIter<'_>>;
    fn as_refs(&self) -> Option<Self::RefIter<'_>> {
        None
    }

    fn as_bsrs(&self, g: &Graph) -> Result<Vec<BuildSpecRef>, Error> {
        if let Some(bsrs) = self.as_refs() {
            Ok(bsrs.copied().collect())
        } else {
            self.as_names()
                .unwrap()
                .map(|n| match g.by_name(n) {
                    Some(bsr) => Ok(*bsr),
                    None => Err(Error::Other(anyhow!(package_not_found_message(g, n)))),
                })
                .collect::<Result<_, _>>()
        }
    }
}

fn package_not_found_message(g: &Graph, input: &str) -> String {
    let suggestions = package_suggestions(g, input);
    // Show the name the suggestions were computed from, not stray padding.
    let input = input.trim();
    if suggestions.is_empty() {
        format!(
            "No such package: {} (try 'min package search {}')",
            input, input
        )
    } else {
        format!(
            "No such package: {} (did you mean: {}?)",
            input,
            suggestions.join(", ")
        )
    }
}

fn package_suggestions(g: &Graph, input: &str) -> Vec<String> {
    use common::fuzzy_search::fuzzy_match;

    let input = input.trim().to_lowercase();
    // An empty name is a prefix of every package, so it has no close match.
    if input.is_empty() {
        return Vec::new();
    }
    let mut exact: Vec<&str> = Vec::new();
    let mut prefix_of_input: Vec<&str> = Vec::new();
    let mut input_prefix_of: Vec<&str> = Vec::new();
    let mut fuzzy: Vec<(&str, common::fuzzy_search::SearchMatch)> = Vec::new();

    for name in g.names() {
        let lower = name.to_lowercase();
        if lower == input {
            exact.push(name);
        } else if input.starts_with(&lower) {
            prefix_of_input.push(name);
        } else if lower.starts_with(&input) {
            input_prefix_of.push(name);
        } else if let Some(m) = fuzzy_match(&input, name) {
            fuzzy.push((name, m));
        }
    }

    exact.sort_unstable();
    prefix_of_input.sort_by_key(|n| (n.len(), *n));
    input_prefix_of.sort_by_key(|n| (n.len(), *n));
    fuzzy.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    let mut candidates: Vec<String> = Vec::with_capacity(3);
    candidates.extend(exact.into_iter().map(str::to_string));
    candidates.extend(prefix_of_input.into_iter().map(str::to_string));
    candidates.extend(input_prefix_of.into_iter().map(str::to_string));
    candidates.extend(fuzzy.into_iter().map(|(n, _)| n.to_string()));
    candidates.truncate(3);
    candidates
}

impl PackageSelection for Vec<String> {
    type NameIter<'a>
        = std::iter::Map<std::slice::Iter<'a, String>, fn(&'a String) -> &'a str>
    where
        Self: 'a;
    type RefIter<'a> = std::slice::Iter<'a, BuildSpecRef>;

    fn as_names(&self) -> Option<Self::NameIter<'_>> {
        Some(self.iter().map(|s| s.as_str()))
    }
}

impl PackageSelection for HashSet<String> {
    type NameIter<'a>
        = std::iter::Map<std::collections::hash_set::Iter<'a, String>, fn(&'a String) -> &'a str>
    where
        Self: 'a;
    type RefIter<'a> = std::slice::Iter<'a, BuildSpecRef>;

    fn as_names(&self) -> Option<Self::NameIter<'_>> {
        Some(self.iter().map(|s| s.as_str()))
    }
}

impl PackageSelection for Vec<BuildSpecRef> {
    type NameIter<'a>
        = std::iter::Map<std::slice::Iter<'a, String>, fn(&'a String) -> &'a str>
    where
        Self: 'a;
    type RefIter<'a> = std::slice::Iter<'a, BuildSpecRef>;

    fn as_names(&self) -> Option<Self::NameIter<'_>> {
        None
    }
    fn as_refs(&self) -> Option<Self::RefIter<'_>> {
        Some(self.iter())
    }
}

impl PackageSelection for HashSet<BuildSpecRef> {
    type NameIter<'a>
        = std::iter::Map<std::slice::Iter<'a, String>, fn(&'a String) -> &'a str>
    where
        Self: 'a;
    type RefIter<'a> = std::collections::hash_set::Iter<'a, BuildSpecRef>;

    fn as_names(&self) -> Option<Self::NameIter<'_>> {
        None
    }
    fn as_refs(&self) -> Option<Self::RefIter<'_>> {
        Some(self.iter())
    }
}

impl<const N: usize> PackageSelection for [&str; N] {
    type NameIter<'a>
        = std::iter::Copied<std::slice::Iter<'a, &'a str>>
    where
        Self: 'a;
    type RefIter<'a>
        = std::iter::Empty<&'a BuildSpecRef>
    where
        Self: 'a;

    fn as_names(&self) -> Option<Self::NameIter<'_>> {
        Some(self.iter().copied())
    }
}

impl<const N: usize> PackageSelection for [String; N] {
    type NameIter<'a>
        = std::iter::Map<std::slice::Iter<'a, String>, fn(&'a String) -> &'a str>
    where
        Self: 'a;
    type RefIter<'a>
        = std::iter::Empty<&'a BuildSpecRef>
    where
        Self: 'a;

    fn as_names(&self) -> Option<Self::NameIter<'_>> {
        Some(self.iter().map(|s| s.as_str()))
    }
}

/// Describes where a task came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskSource {
    MFile,
    Stack(String),
}

/// Daemon-scoped context state that is independent of any project's `minimal.toml`, shared as
/// `Arc<DaemonContext>` across contexts.
#[derive(Debug)]
pub struct DaemonContext {
    pub(crate) config: Config,
    pub(crate) stdlib_dir: PathBuf,
    pub(crate) vcs: VcsManagerHandle,
    pub(crate) cache: Cache,
}

/// A top-level context for operations in a minimal-configured repo.
#[derive(Debug, Clone)]
pub struct Context {
    pub(crate) daemon: Arc<DaemonContext>,
    pub(crate) mfile: mfile::File,
    /// The build boxes every package build of this context runs in. `None` builds outside any box.
    pub(crate) build_boxes: Option<Arc<dyn op::BuildBoxes>>,
    /// The classifier leaf a task env runs in on a VM-backed host_ip box. `None` for a context
    /// made for no such box. Package builds take their box from `build_boxes`, never from this leaf.
    pub(crate) classifier_leaf: Option<sandbox::config::ClassifierLeaf>,
    /// The id slot of the boxes this context's task envs make, one after
    /// another, under the box launcher. `None` leaves them without one.
    pub(crate) id_slot: Option<sandbox::config::IdSlot>,
    /// The workspace that edits and re-reads of `minimal.toml` must stay inside. `None` when the
    /// caller chose the project itself.
    pub(crate) mfile_edit_root: Option<PathBuf>,
    /// The project directory a task's durable state is keyed on. `None` keys it on the mfile's own
    /// directory.
    pub(crate) state_root: Option<PathBuf>,
}

impl fmt::Display for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mctx{{")?;
        if let Some(p) = self.mfile.dir_path().map(|p| p.to_path_buf()) {
            write!(f, " mfile repo at {} ", p.display())?;
        } else {
            write!(f, "{:?}", self.daemon.config)?;
        }
        write!(f, "}}")
    }
}

impl DaemonContext {
    /// Initializes daemon-scoped state: working directories, the VCS manager, the local cache and
    /// the standard library.
    ///
    /// # Errors
    ///
    /// Any I/O or setup failure surfaced from the underlying subsystems.
    pub fn init(config: Config) -> Result<Self, Error> {
        let (vcs, cache, stdlib_dir) = Self::sub_setup(&config)?;
        Ok(Self {
            config,
            stdlib_dir,
            vcs,
            cache,
        })
    }

    /// Returns the daemon's `Config`.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Returns a path to the standard library.
    pub fn stdlib_dir(&self) -> &PathBuf {
        &self.stdlib_dir
    }

    /// Returns the VCS manager.
    pub fn vcs_manager(&self) -> VcsManagerHandle {
        self.vcs.clone()
    }

    /// Returns a handle to the local cache.
    pub fn local_cache(&self) -> Cache {
        self.cache.clone()
    }

    /// Returns the daemon ID.
    pub fn daemon_id(&self) -> Option<String> {
        self.config().daemon_id()
    }

    /// Returns the base directory for build sandboxes.
    pub fn builds_base_dir(&self) -> PathBuf {
        self.config.builds_base_dir()
    }

    /// Returns the base directory for task sandboxes.
    pub fn tasks_base_dir(&self) -> PathBuf {
        self.config.task_base_dir()
    }

    /// Returns the base directory for the artifact/binary cache.
    ///
    /// Prefer [`DaemonContext::local_cache`].
    pub fn cache_base_dir(&self) -> PathBuf {
        self.config.built_cache_dir()
    }

    /// Releases the local cache's read tracker, which holds an append-log fd open. Call it before
    /// unmounting the filesystem that holds the cache.
    pub fn release_cache_read_tracker(&self) {
        self.cache.release_read_tracker();
    }

    /// Returns the VCS manager, local cache and standard library path. Use [`DaemonContext::init`]
    /// instead unless, as in `minimal init`, they are needed before a full context can be built.
    pub fn sub_setup(config: &Config) -> Result<(VcsManagerHandle, Cache, PathBuf), Error> {
        use std::fs::create_dir_all;
        create_dir_all(config.downloads_dir())
            .map_err(|e| Error::setup_dirs(e, config.downloads_dir()))?;
        create_dir_all(config.builds_base_dir())
            .map_err(|e| Error::setup_dirs(e, config.builds_base_dir()))?;
        create_dir_all(config.built_cache_dir())
            .map_err(|e| Error::setup_dirs(e, config.built_cache_dir()))?;
        create_dir_all(config.state_base_dir())
            .map_err(|e| Error::setup_dirs(e, config.state_base_dir()))?;
        create_dir_all(config.task_base_dir())
            .map_err(|e| Error::setup_dirs(e, config.task_base_dir()))?;
        create_dir_all(config.vcs_dir()).map_err(|e| Error::setup_dirs(e, config.vcs_dir()))?;
        create_dir_all(config.index_dir()).map_err(|e| Error::setup_dirs(e, config.index_dir()))?;
        create_dir_all(config.stdlib_dir())
            .map_err(|e| Error::setup_dirs(e, config.stdlib_dir()))?;
        create_dir_all(config.layer_cache_dir())
            .map_err(|e| Error::setup_dirs(e, config.layer_cache_dir()))?;

        let vcs = if let Some(vcs_manager) = config.vcs_manager_override() {
            vcs_manager
        } else {
            // With `--offline` any clone or fetch fails with Error::OfflineCacheMiss instead of
            // using the network, so `vcs_dir()` must already be populated.
            VcsManager::new_in_dir_with_offline(config.vcs_dir(), config.is_offline())?
        };
        let cache = Cache::at_dir(config.built_cache_dir())
            .map_err(|e| Error::Other(anyhow!("initializing local cache: {}", e)))?;

        let stdlib_dir = {
            if let Some(dir) = config.stdlib_dir_override() {
                dir.to_path_buf()
            } else {
                stdlib::upsert_stdlib_to_disk(config.stdlib_dir()).map_err(|e| {
                    Error::Other(anyhow!("loading embedded standard library: {}", e))
                })?
            }
        };

        Ok((vcs, cache, stdlib_dir))
    }
}

impl Context {
    /// Initializes a new context using the given configuration.
    pub fn new(config: Config) -> Result<Self, Error> {
        let strategy = {
            match config.repo_dir_override() {
                Some(path) => MFileSearchStrategy::Override(path.to_path_buf()),
                _ => MFileSearchStrategy::CurrentDirRecursive,
            }
        };
        Self::new_with_strategy(config, strategy)
    }

    /// Initializes a new context using the given configuration and `strategy` for finding the mfile.
    pub fn new_with_strategy(config: Config, strategy: MFileSearchStrategy) -> Result<Self, Error> {
        let daemon = Arc::new(DaemonContext::init(config)?);
        let mfile = strategy.find_mfile()?;
        Ok(Self {
            daemon,
            mfile,
            build_boxes: None,
            classifier_leaf: None,
            id_slot: None,
            mfile_edit_root: None,
            state_root: None,
        })
    }

    /// Constructs a new context using the lower-level primitives. Prefer [Context::new].
    pub fn new_from_parts(
        config: Config,
        mfile: mfile::File,
        vcs: VcsManagerHandle,
        cache: Cache,
        stdlib_dir: PathBuf,
    ) -> Self {
        let daemon = Arc::new(DaemonContext {
            config,
            stdlib_dir,
            vcs,
            cache,
        });
        Self {
            daemon,
            mfile,
            build_boxes: None,
            classifier_leaf: None,
            id_slot: None,
            mfile_edit_root: None,
            state_root: None,
        }
    }

    /// Constructs a `Context` from a shared `DaemonContext` and an already-parsed mfile.
    pub fn from_daemon(daemon: Arc<DaemonContext>, mfile: mfile::File) -> Self {
        Self {
            daemon,
            mfile,
            build_boxes: None,
            classifier_leaf: None,
            id_slot: None,
            mfile_edit_root: None,
            state_root: None,
        }
    }

    /// Runs every package build this context starts in one of `boxes`, the
    /// build boxes of the box the builds run for.
    #[must_use]
    pub fn with_build_boxes(mut self, boxes: Arc<dyn op::BuildBoxes>) -> Self {
        self.build_boxes = Some(boxes);
        self
    }

    /// Places every task env this context makes in `leaf`, the classifier
    /// leaf of the box the tasks run for.
    #[must_use]
    pub fn with_classifier_leaf(mut self, leaf: sandbox::config::ClassifierLeaf) -> Self {
        self.classifier_leaf = Some(leaf);
        self
    }

    /// Gives every task env this context makes the id slot `slot`: its
    /// boxes run one after another, each in that slot.
    #[must_use]
    pub fn with_id_slot(mut self, slot: sandbox::config::IdSlot) -> Self {
        self.id_slot = Some(slot);
        self
    }

    /// The classifier leaf this context's task envs run in, if any.
    pub fn classifier_leaf(&self) -> Option<&sandbox::config::ClassifierLeaf> {
        self.classifier_leaf.as_ref()
    }

    /// The build boxes this context's package builds run in, if any.
    pub fn build_boxes(&self) -> Option<&Arc<dyn op::BuildBoxes>> {
        self.build_boxes.as_ref()
    }

    /// Confines every edit this context makes to its `minimal.toml`, and
    /// every re-read of it ([`Self::cloned_reinit`]), to the directory
    /// `root`, the workspace of the box the daemon built it for
    /// (inbox#1245). The box controls that directory, so a link there must
    /// not carry the edit or the read to a file outside it; see
    /// [`mfile::File::edit_exclusively_within`] and
    /// [`mfile::File::from_dir_within`]. Build the context itself with
    /// [`MFileSearchStrategy::Within`] so its first read is confined too.
    ///
    /// It also makes the context work on that box's behalf beyond its
    /// `minimal.toml`: the package graph is loaded within the box
    /// ([`graph::Graph::new_from_chain_within`]), so a link a layer names is
    /// followed only as [`graph::BoxScope`] allows, and the project setup
    /// (`init`, `update`) refuses a repository on this machine the same way.
    pub fn confine_mfile_edits_to(&mut self, root: PathBuf) {
        self.mfile_edit_root = Some(root);
    }

    /// Keys every task's durable state on `dir` rather than on the directory the mfile was read
    /// from.
    #[must_use]
    pub fn with_state_root(mut self, dir: PathBuf) -> Self {
        self.state_root = Some(dir);
        self
    }

    /// The project directory task state is keyed on, if one was set.
    pub fn state_root(&self) -> Option<&Path> {
        self.state_root.as_deref()
    }

    /// Returns a clone of the shared daemon-scoped context.
    pub fn daemon_context(&self) -> Arc<DaemonContext> {
        Arc::clone(&self.daemon)
    }
}

impl Context {
    /// Re-reads the minimal file and returns a fresh `Context` on the same shared
    /// `Arc<DaemonContext>`.
    ///
    /// The mfile is looked up in the loaded mfile's own directory first, then in the config's repo
    /// override, then by a recursive search from the cwd. The mfile's own directory comes first
    /// because a daemon's shared config has no per-session repo override. A context confined by
    /// [`Self::confine_mfile_edits_to`] re-reads beneath that workspace instead.
    pub fn cloned_reinit(&self) -> Result<Self, Error> {
        let strategy = if let Some(root) = self.mfile_edit_root.as_ref() {
            MFileSearchStrategy::Within(root.clone())
        } else if let Some(path) = self.mfile.repo_path() {
            MFileSearchStrategy::Override(path.to_path_buf())
        } else if let Some(path) = self.daemon.config.repo_dir_override() {
            MFileSearchStrategy::Override(path.to_path_buf())
        } else {
            MFileSearchStrategy::CurrentDirRecursive
        };
        let mfile = strategy.find_mfile()?;
        Ok(Self {
            build_boxes: self.build_boxes.clone(),
            classifier_leaf: self.classifier_leaf.clone(),
            id_slot: self.id_slot.clone(),
            mfile_edit_root: self.mfile_edit_root.clone(),
            state_root: self.state_root.clone(),
            ..Self::from_daemon(Arc::clone(&self.daemon), mfile)
        })
    }

    /// Builds a [`ProjectSetup`] from this context.
    pub fn project_setup(&self) -> Result<ProjectSetup, Error> {
        Ok(ProjectSetup::from_parts(
            self.daemon.config.clone(),
            self.daemon.vcs.clone(),
            self.daemon.stdlib_dir.clone(),
            self.mfile.clone(),
            self.repo_dir()?.to_path_buf(),
            self.mfile_edit_root.clone(),
        ))
    }

    /// Returns a handle to the local cache.
    pub fn local_cache(&self) -> Cache {
        self.daemon.cache.clone()
    }
    /// Returns the vcs manager.
    pub fn vcs_manager(&self) -> VcsManagerHandle {
        self.daemon.vcs.clone()
    }
    /// Returns the daemon ID, if one was configured.
    pub fn daemon_id(&self) -> Option<String> {
        self.daemon.config.daemon_id()
    }

    /// Returns true if the context is configured to use the local cache.
    pub fn use_local_cache(&self) -> bool {
        self.daemon.config.use_local_cache()
    }
    /// Returns true if the context is configured to use a remote cache.
    pub fn use_remote_cache(&self) -> bool {
        self.daemon.config.use_remote_cache()
    }
    /// Returns the base directory for build sandboxes.
    pub fn builds_base_dir(&self) -> PathBuf {
        self.daemon.config.builds_base_dir()
    }
    /// Returns the base directory for task sandboxes.
    pub fn tasks_base_dir(&self) -> PathBuf {
        self.daemon.config.task_base_dir()
    }
    /// Returns the base directory for the artifact/binary cache.
    ///
    /// Prefer [Context::local_cache].
    pub fn cache_base_dir(&self) -> PathBuf {
        self.daemon.config.built_cache_dir()
    }
    /// Returns the base directory where source checkouts are stored.
    pub fn vcs_dir(&self) -> PathBuf {
        self.daemon.config.vcs_dir()
    }
    /// Returns the base directory where the remote index is cached.
    pub fn index_dir(&self) -> PathBuf {
        self.daemon.config.index_dir()
    }
    /// Returns the directory where compiled layers are cached.
    pub fn layer_cache_dir(&self) -> PathBuf {
        self.daemon.config.layer_cache_dir()
    }

    /// Returns the path to the root of the repo: the minimal file's own directory, else the
    /// configured `-C` override.
    ///
    /// # Errors
    ///
    /// The minimal file has no location on disk and no override is set.
    pub fn repo_dir(&self) -> Result<&Path, Error> {
        self.mfile
            .repo_path()
            .or_else(|| self.daemon.config.repo_dir_override())
            .ok_or_else(|| {
                Error::Other(anyhow!(
                    "cannot determine the repository directory: the location of \
                     the minimal file on disk is unknown and no repository \
                     directory override is set"
                ))
            })
    }
    /// Returns a path to the standard library.
    pub fn stdlib_dir(&self) -> &PathBuf {
        &self.daemon.stdlib_dir
    }

    /// Returns the minimal file configuring this context.
    ///
    /// It need not be read from disk, so [`mfile::File::repo_path`] can return None.
    pub fn minimal_file(&self) -> &mfile::File {
        &self.mfile
    }

    /// Builds a remote cache reader for the configured cache location, a GCS bucket or an HTTPS
    /// mirror.
    ///
    /// `auth` selects authenticated or anonymous GCS access. It is ignored for an HTTPS mirror,
    /// whose objects are fetched with unauthenticated GETs.
    pub async fn remote_cache(
        &self,
        auth: bool,
        force_fresh: bool,
    ) -> Result<RemoteCache<AnyBackend>, RemoteError<AnyRespError>> {
        let start = SystemTime::now();
        let index_dir = if force_fresh {
            None
        } else {
            Some(self.daemon.config.index_dir())
        };

        // Only a GCS location needs a Storage client. An HTTPS mirror builds its own HTTP client.
        let url = self.daemon.config.remote_cache_url();
        let gcs_storage = if matches!(url, AnyUrl::Gcs(_)) {
            let backend = if auth {
                GcsStorage::builder()
                    .build()
                    .await
                    .map_err(|e| RemoteError::Config(format!("initializing GCS storage: {e}")))?
            } else {
                GcsStorage::builder()
                    .with_credentials(
                        google_cloud_auth::credentials::anonymous::Builder::new().build(),
                    )
                    .build()
                    .await
                    .map_err(|e| RemoteError::Config(format!("initializing GCS storage: {e}")))?
            };
            Some(backend)
        } else {
            None
        };

        let override_mode = match std::env::var("MINIMAL_INDEX_SOURCE") {
            Ok(v) => Some(
                v.parse::<mfile::IndexSourceMode>()
                    .map_err(|e| RemoteError::Config(format!("MINIMAL_INDEX_SOURCE: {e}")))?,
            ),
            Err(std::env::VarError::NotPresent) => None,
            // A set-but-garbled override must be loud, like any other bad value.
            Err(e) => return Err(RemoteError::Config(format!("MINIMAL_INDEX_SOURCE: {e}"))),
        };
        let config = self
            .mfile
            .cache_config(override_mode)
            .map_err(RemoteError::Config)?;
        let res = RemoteCache::new_any_configured(
            url,
            gcs_storage,
            index_dir,
            self.daemon.config.ot.clone(),
            &config,
        )
        .await;
        let fetch_retries = match std::env::var("MINIMAL_FETCH_RETRIES") {
            Ok(v) => v
                .parse::<u32>()
                .map_err(|e| RemoteError::Config(format!("MINIMAL_FETCH_RETRIES: {e}")))?,
            Err(std::env::VarError::NotPresent) => self
                .mfile
                .cache
                .fetch_retries
                .unwrap_or(rcache::DEFAULT_FETCH_RETRIES),
            // A set-but-garbled override must be loud, like any other bad value.
            Err(e) => return Err(RemoteError::Config(format!("MINIMAL_FETCH_RETRIES: {e}"))),
        };
        let res = res.map(|rc| rc.with_fetch_retries(fetch_retries));
        tracing::trace!("remote cache init took {:?}", start.elapsed());
        res
    }

    /// Builds a writer for the shared cache, using authenticated GCS access and a freshly fetched
    /// index, because the commit's compare-and-swap needs the GCS generation the writer observed.
    ///
    /// # Errors
    ///
    /// The cache is configured as an HTTPS read mirror, which has no writable bucket. Writes need a
    /// `gs://` bucket location.
    pub async fn remote_cache_writer(&self) -> anyhow::Result<RemoteCacheWriter> {
        let start = SystemTime::now();
        let bucket = self
            .daemon
            .config
            .remote_cache_write_bucket()
            .ok_or_else(|| {
                anyhow!(
                    "remote cache is configured as an HTTPS read mirror; writes \
                 require a gs:// bucket — set the cache location to a gs:// URL \
                 or a bare bucket name"
                )
            })?;
        let backend = GcsStorage::builder()
            .build()
            .await
            .map_err(|e| anyhow::anyhow!("initializing GCS storage: {e}"))?;
        let res = RemoteCacheWriter::new(backend, bucket, self.daemon.config.ot.clone()).await?;
        tracing::trace!("remote cache writer init took {:?}", start.elapsed());
        Ok(res)
    }
    pub async fn remote_storage(&self) -> Result<common::RemoteStorage, Error> {
        let start = SystemTime::now();
        // With `--offline` a source-URL cache miss fails with FileCacheError::OfflineCacheMiss
        // instead of fetching over the network.
        let rs = common::RemoteStorage::new_with_offline(
            self.daemon.config.downloads_dir(),
            false,
            self.daemon.config.is_offline(),
        )
        .await
        .map_err(|e| Error::Other(anyhow!("initializing remote storage: {}", e)))?;
        tracing::trace!("remote storage init took {:?}", start.elapsed());
        Ok(rs)
    }

    /// Returns a [SpecOrigin] representing the top-level repository.
    pub fn repo_origin(&self) -> Result<SpecOrigin, Error> {
        Ok(SpecOrigin::from_dir(self.repo_dir()?))
    }
    /// Returns the [OpTracker] to be used as the root for tracking long-running operations.
    pub fn op_tracker(&self) -> Option<OpTracker> {
        self.daemon.config.ot.clone()
    }

    /// Builds & returns the graph with the given packages specified as top levels.
    pub fn graph_from_package_names<S: PackageSelection>(
        &mut self,
        pkgs: S,
    ) -> Result<Graph, Error> {
        let mut graph = self.graph_from_all_packages()?;
        graph.top_levels = pkgs.as_bsrs(&graph)?;

        Ok(graph)
    }

    /// Builds & returns a graph of all packages.
    pub fn graph_from_all_packages(&mut self) -> Result<Graph, Error> {
        self.graph_from_all_packages_with_target(Target::host())
    }

    /// Builds & returns a graph of all packages for a specific target.
    pub fn graph_from_all_packages_with_target(&mut self, target: Target) -> Result<Graph, Error> {
        let start = SystemTime::now();
        let repo_dir = self.repo_dir()?;
        let leaf = LinkConfig::Dir {
            dir: repo_dir
                .to_str()
                .ok_or_else(|| {
                    Error::Other(anyhow!(
                        "repo path is not valid UTF-8: {}",
                        repo_dir.display()
                    ))
                })?
                .to_string(),
        };
        let mut layer_cache = graph::LayerCacheDir(self.daemon.config.layer_cache_dir());
        // A context confined to a box's workspace loads the graph on the
        // box's behalf (inbox#1258): every link is judged, and every layer
        // read beneath a directory the daemon trusts.
        let res = match self.mfile_edit_root.as_ref() {
            Some(root) => Graph::new_from_chain_within(
                self.vcs_manager(),
                &mut layer_cache,
                leaf,
                self.daemon.stdlib_dir.clone(),
                target,
                graph::BoxScope::new(root.clone(), self.daemon.config.box_local_links()),
            ),
            None => Graph::new_from_chain(
                self.vcs_manager(),
                &mut layer_cache,
                leaf,
                self.daemon.stdlib_dir.clone(),
                target,
            ),
        }
        .map_err(|e| e.into());
        tracing::trace!("graph parse/load took {:?}", start.elapsed());

        res
    }

    /// Builds & returns the graph with the given packages for a specific target.
    pub fn graph_from_package_names_with_target<S: PackageSelection>(
        &mut self,
        pkgs: S,
        target: Target,
    ) -> Result<Graph, Error> {
        let mut graph = self.graph_from_all_packages_with_target(target)?;
        graph.top_levels = pkgs.as_bsrs(&graph)?;
        Ok(graph)
    }
}

impl Context {
    /// Ensures the top-level packages of the given graph are built and available locally.
    pub async fn build_graph(
        &mut self,
        graph: &Graph,
        rebuild_top_level: bool,
        log_sink: Option<futures::channel::mpsc::UnboundedSender<orchestrator::BuildEvent>>,
    ) -> Result<(), Error> {
        self.build_graph_with_cancel(
            graph,
            rebuild_top_level,
            log_sink,
            tokio_util::sync::CancellationToken::new(),
        )
        .await
    }

    /// The orchestrator this context builds `graph` with, carrying its build boxes.
    async fn local_orchestrator(
        &self,
        graph: &Graph,
        rc: Option<RemoteCache<common::fetchers::AnyBackend>>,
        log_sink: Option<futures::channel::mpsc::UnboundedSender<orchestrator::BuildEvent>>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<orchestrator::Orchestrator<orchestrator::LocalBackend<common::RemoteStorage>>, Error>
    {
        Ok(orchestrator::LocalBackend::new_orchestrator(
            self.daemon.config.builds_base_dir(),
            rc,
            self.remote_storage().await?,
            self.daemon.config.num_parallel_builds(),
            graph.clone(),
            self.local_cache(),
            self.daemon_id(),
            log_sink,
            self.daemon.config.ot.clone(),
            cancel,
            self.build_boxes.clone(),
        )?)
    }

    pub async fn build_graph_with_cancel(
        &mut self,
        graph: &Graph,
        rebuild_top_level: bool,
        log_sink: Option<futures::channel::mpsc::UnboundedSender<orchestrator::BuildEvent>>,
        cancel: tokio_util::sync::CancellationToken,
    ) -> Result<(), Error> {
        let cache = self.local_cache();
        let rc = if self.daemon.config.use_remote_cache() {
            Some(self.remote_cache(false, false).await?)
        } else {
            None
        };

        // Specs the remote index lists but whose artifact the store no longer has. The planner
        // trusts the index, so it plans such a spec as a cache fill with no build behind it. The
        // fill reports the miss, and the graph is planned again with the spec masked out of every
        // cache. Each pass masks one more spec, which bounds the loop.
        let mut dangling: Vec<BuildSpecRef> = Vec::new();
        loop {
            use orchestrator::LocalBackend;
            let orchestrator = self
                .local_orchestrator(graph, rc.clone(), log_sink.clone(), cancel.clone())
                .await?;

            let mut bin_provider: Box<dyn BinProvider> = match (
                self.daemon.config.use_local_cache(),
                self.daemon.config.use_remote_cache(),
            ) {
                (false, false) => Box::new(()),
                (true, true) => {
                    let local_adapter = CacheBinProvider::new(graph, cache.clone());
                    let remote_adapter = RemoteBinProvider::new(graph, rc.as_ref().unwrap());
                    Box::new((local_adapter, remote_adapter))
                }
                (false, true) => Box::new(RemoteBinProvider::new(graph, rc.as_ref().unwrap())),
                (true, false) => Box::new(CacheBinProvider::new(graph, cache.clone())),
            };
            if rebuild_top_level {
                bin_provider = Box::new(MaskingBinProvider::new(
                    bin_provider,
                    graph.top_levels.clone(),
                ));
            }
            if !dangling.is_empty() {
                bin_provider = Box::new(MaskingBinProvider::new(
                    bin_provider,
                    dangling.iter().copied(),
                ));
            }

            let (built, result) = LocalBackend::run_local_build(orchestrator, bin_provider).await;

            for (pending_dir, meta) in built {
                finalize_off_runtime(pending_dir, meta).await?;
            }
            match result {
                Ok(()) => return Ok(()),
                Err(orchestrator::Error::DanglingCacheHit(hits))
                    if hits.iter().all(|b| !dangling.contains(b)) =>
                {
                    for bsr in hits {
                        let spec = graph.get(&bsr).map(|b| b.name.as_str()).unwrap_or("?");
                        tracing::warn!(
                            kind = "dangling_replan",
                            spec,
                            "the remote cache lists a package the store no longer has; building it locally"
                        );
                        dangling.push(bsr);
                    }
                }
                // propagate any other error (a dangling hit on a spec already
                // masked cannot happen: a masked spec is never a cache fill)
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub fn iter_tasks(&self, graph: &Graph) -> Vec<(String, TaskSource)> {
        let mut out: Vec<_> = self
            .mfile
            .iter_tasks()
            .map(|(name, _t)| (name.clone(), TaskSource::MFile))
            .collect();

        if let Some(h_conf) = &self.mfile.stack
            && let Some(stack) = graph.stack(&h_conf.name)
        {
            out.extend(stack.task_names().into_iter().filter_map(|name| {
                if self.mfile.task(&name).is_some() {
                    // Already capture by iter_tasks() above
                    None
                } else {
                    Some((name.to_string(), TaskSource::Stack(h_conf.name.clone())))
                }
            }));
        }

        out
    }

    /// Returns the task of the given name, fully hydrated based on profiles. If no task
    /// is declared in the minimal file with the given name, stack are considered.
    ///
    /// The returned task will not have had any string interpolations applied.
    pub fn task(&mut self, mut graph: Graph, name: &str) -> Result<Option<(Task, Graph)>, Error> {
        let mfile = self.minimal_file();
        let mut task = match mfile.task(name) {
            Some(t) => t,
            None => {
                if let Some(h_conf) = &mfile.stack {
                    if let Some(stack) = graph.stack(&h_conf.name) {
                        if let Some(mut task) = stack.task_by_name(name) {
                            mfile.hydrate_task_defaults(&mut task);
                            task
                        } else {
                            return Ok(None);
                        }
                    } else {
                        return Ok(None);
                    }
                } else {
                    return Ok(None);
                }
            }
        };
        graph.hydrate_task(mfile.stack.as_ref().map(|h| h.name.as_str()), &mut task)?;

        // TODO: Probably time to retire this top_levels concept
        graph.top_levels = task.packages.as_bsrs(&graph)?;

        Ok(Some((task, graph)))
    }

    #[allow(clippy::too_many_arguments)]
    /// Builds an [`env::Env`] whose sandbox shares the host network. Use
    /// [`make_env_with_network`](Self::make_env_with_network) to run it under another
    /// [`sandbox::Network`].
    pub async fn make_env<'a, S: PackageSelection>(
        &'a mut self,
        name: &'a str,
        graph: &'a mut Graph,
        wd: Option<PathBuf>,
        state_key: Option<&String>,
        attachments: Option<&'a EnvAttachments>,
        env_vars: Option<&'a BTreeMap<String, EnvVarValue>>,
        packages: S,
        home: AttachmentHome,
    ) -> Result<env::Env<'a>, Error> {
        self.make_env_with_network(
            name,
            graph,
            wd,
            state_key,
            attachments,
            env_vars,
            packages,
            std::sync::Arc::new(sandbox::HostNet),
            home,
            WdLayout::BoundDir,
        )
        .await
    }

    /// The durable `/state` directory of task `name` for state key `key`, which must be non-empty.
    /// The refusals name the task and where its state key is set.
    pub fn task_state_dir(&self, name: &str, key: &str) -> Result<PathBuf, Error> {
        self.state_key_dir(key).map_err(|refused| match refused {
            // The file's load refuses such a key, so this is a key handed
            // in some other way: name the task and where the key is set.
            StateKeyDirError::NotOneName(reason) => Error::Other(anyhow!(
                "Task `{name}` has the state key {key:?}, and {reason}. Set \
                 `state_key` on the task or in `[defaults.task]` to one directory \
                 name, such as \"dev\"."
            )),
            // The key is one directory name, so the state directory's path failed to resolve: a
            // symlink on it, or a path that cannot be read. The reason follows a colon so that
            // each of its three forms reads as a statement of its own.
            StateKeyDirError::Unusable(reason) => Error::Other(anyhow!(
                "The state directory for task `{name}` and state key {key:?} cannot be used: \
                 {reason}. Check that path for a symlink or a permission problem, then \
                 run the task again."
            )),
            StateKeyDirError::NoLocation => Error::Other(anyhow!(
                "cannot determine state directory for state key {key:?}: \
                 the location of the minimal file on disk is unknown"
            )),
        })
    }

    /// The durable directory that backs `/state` for state key `key`,
    /// keyed on the state root when one is set, else on the project's
    /// directory. `key` must be non-empty.
    ///
    /// # Errors
    ///
    /// [`StateKeyDirError`], which says why the key gives no directory.
    pub fn state_key_dir(&self, key: &str) -> Result<PathBuf, StateKeyDirError> {
        let mfile = self.minimal_file();
        durable_state_dir(
            mfile,
            key,
            self.daemon.config.state_base_dir(),
            self.state_root(),
        )
        .map_err(|reason| {
            if mfile::File::validate_state_component(key).is_err() {
                StateKeyDirError::NotOneName(reason)
            } else {
                StateKeyDirError::Unusable(reason)
            }
        })?
        .ok_or(StateKeyDirError::NoLocation)
    }

    /// Like [`make_env`](Self::make_env) but runs the sandbox under the given
    /// [`sandbox::Network`] rather than the host's.
    ///
    /// `home` is the directory `~/`-rooted attachment paths expand against; see [`AttachmentHome`].
    ///
    /// `wd_layout` chooses how the sandbox's working directory is laid out; see [`WdLayout`].
    #[allow(clippy::too_many_arguments)]
    pub async fn make_env_with_network<'a, S: PackageSelection>(
        &'a mut self,
        name: &'a str,
        graph: &'a mut Graph,
        wd: Option<PathBuf>,
        state_key: Option<&String>,
        attachments: Option<&'a EnvAttachments>,
        env_vars: Option<&'a BTreeMap<String, EnvVarValue>>,
        packages: S,
        network: std::sync::Arc<dyn sandbox::Network>,
        home: AttachmentHome,
        wd_layout: WdLayout,
    ) -> Result<env::Env<'a>, Error> {
        let mut temp_dirs = vec![];
        let wd = if let Some(wd) = wd {
            wd
        } else {
            self.repo_dir()?.to_path_buf()
        };
        let state_base_dir = match state_key {
            Some(key) if !key.is_empty() => self.task_state_dir(name, key)?,
            _ => {
                let tmp = self.daemon.cache.temp_dir().map_err(|e| {
                    Error::Other(
                        anyhow::Error::from(e).context("creating temporary state directory"),
                    )
                })?;
                let tmp_path = tmp.path().to_path_buf();
                temp_dirs.push(tmp);
                tmp_path
            }
        };
        graph.top_levels = packages.as_bsrs(graph)?;

        // /usr/bin/min needs bash and socat
        {
            if let Some(bash) = graph.by_name("bash")
                && !graph.top_levels.contains(bash)
            {
                graph.top_levels.push(*bash);
            }
            if let Some(socat) = graph.by_name("socat")
                && !graph.top_levels.contains(socat)
            {
                graph.top_levels.push(*socat);
            }
        }

        let cache = self.local_cache();
        let transitive_deps = Transitives::for_toplevels(graph, graph.top_levels.clone(), false);
        let all_built = transitive_deps
            .iter()
            .all(|(bsr, _dep)| cache.read_dir(&graph.spec_hash(bsr)).is_ok());

        if !all_built {
            tracing::trace!("missing local packages, calling mctx.build_graph()");
            self.build_graph(graph, false, None).await?;
        } else {
            tracing::trace!("all packages available locally, eluding build");
        }

        let base = tempfile::TempDir::with_suffix_in(
            format!("-{}", std::process::id()),
            self.daemon.config.task_base_dir(),
        )
        .map_err(|e| {
            Error::Other(anyhow::Error::from(e).context("creating base sandbox directory"))
        })?;

        let args = self.task_env_args(EnvArgs {
            name,
            state_base_dir,
            transitives: transitive_deps,
            cwd: wd,
            wd_layout,
            attachments,
            home,
            env_vars,
            hostname: Some(name.to_string()),
            network,
            classifier_leaf: None,
            id_slot: None,
            ot: self.daemon.config.ot.clone(),
        });
        let mut env = Env::build(self, graph, args).await?;
        env.associate_tempdirs(temp_dirs);
        env.associate_tempdirs([base]);

        Ok(env)
    }

    /// `args` placed in this context's classifier leaf, if it has one. Package builds run in build
    /// boxes, outside the leaf.
    pub(crate) fn task_env_args<'a>(&self, args: EnvArgs<'a>) -> EnvArgs<'a> {
        EnvArgs {
            classifier_leaf: self.classifier_leaf.clone(),
            id_slot: self.id_slot.clone(),
            ..args
        }
    }

    /// Returns the list of all packages brought in through tasks, profiles and stacks.
    pub fn scaffolding_packages(&mut self) -> Result<Vec<BuildSpecRef>, Error> {
        Ok(self.scaffolding_walk()?.0)
    }

    /// The spec hash of every package this project needs, as found by
    /// [`scaffolding_packages`](Self::scaffolding_packages).
    pub fn needed_packages(&mut self) -> Result<HashSet<common::SpecHash>, Error> {
        let (pkgs, graph) = self.scaffolding_walk()?;
        Ok(pkgs.iter().map(|bsr| graph.spec_hash(bsr)).collect())
    }

    fn scaffolding_walk(&mut self) -> Result<(Vec<BuildSpecRef>, Graph), Error> {
        let mut out = std::collections::HashSet::new();
        let mut graph = self.graph_from_all_packages()?;
        let mfile = self.minimal_file().clone();
        for (name, _) in mfile.iter_tasks() {
            let res = self.task(graph, name)?.unwrap();
            let task = res.0;
            graph = res.1;

            out.extend(task.packages);
        }
        if let Some(stack) = &mfile.stack {
            let h = graph.stack(&stack.name).ok_or_else(|| {
                Error::Graph(Box::new(GraphError::NoSuchStack {
                    name: stack.name.clone(),
                }))
            })?;
            out.extend(h.build_packages.clone());
            out.extend(h.runtime_packages.clone());
        }
        if let Some(session) = &mfile.session {
            out.extend(session.packages.clone());
        }

        let pkgs = out.as_bsrs(&graph)?;
        Ok((pkgs, graph))
    }

    /// Downloads the specified packages and their dependencies, if they are missing locally
    /// but present in the remote cache.
    pub async fn download_if_available<I: IntoIterator<Item = BuildSpecRef>>(
        &mut self,
        graph: &Graph,
        pkgs: I,
    ) -> Result<(), Error> {
        let rc = self.remote_cache(false, true).await?;
        let mut task_set = tokio::task::JoinSet::new();
        let fetch_start = SystemTime::now();
        let semaphore = Arc::new(Semaphore::new(8));
        for (bsr, _depinfo) in Transitives::for_toplevels(graph, pkgs.into_iter().collect(), false)
        {
            let b = graph.get(&bsr).unwrap();
            let name = b.name.clone();
            let origin = b.from.as_ref().clone();
            let spec_hash = graph.spec_hash(&bsr);
            if let Err(lcache::CacheErr::NotFound) = self.daemon.cache.read_dir(&spec_hash)
                && rc.exists(&spec_hash)
            {
                let rc_clone = rc.clone(); // TODO: This is trash
                let cache_clone = self.daemon.cache.clone();
                let semaphore = semaphore.clone();
                // A spawned task starts with no current span, so the fetch is instrumented with the
                // current one to stay in the trace of the activation that needed it.
                let fetch = async move {
                    let sema = semaphore.acquire().await;
                    let package = name.clone();
                    let res = match rc_clone.materialize(&spec_hash, &cache_clone, &name).await {
                        Ok((t, d)) => Ok(Some((
                            d,
                            lcache::EntryMeta {
                                inner: lcache::MetaInner::Spec(name),
                                fetched: true,
                                fetch_ms: Some(t.as_millis() as usize),
                                origin: Some(origin),
                                ..Default::default()
                            },
                        ))),
                        // A dangling index hit: the index lists an artifact the store no longer
                        // has. That is a miss, not a failure, and rcache has logged it
                        // (`kind = "dangling_hit"`).
                        Err(rcache::Error::NotFound { .. }) => Ok(None),
                        // The error names the package, which the object-level error does not.
                        Err(e) => Err(anyhow::anyhow!("{package}: {e}")),
                    };
                    drop(sema);
                    res
                };
                task_set.spawn(tracing::Instrument::instrument(
                    fetch,
                    tracing::Span::current(),
                ));
            }
        }

        while let Some(result) = task_set.join_next().await {
            let Some((pending_dir, meta)) = result
                .map_err(|e| Error::Other(anyhow::anyhow!("package fetch task failed: {e}")))?
                .map_err(Error::Other)?
            else {
                // a dangling hit: nothing to commit. A build (`build_graph`) makes the
                // package; a prefetch-only caller (mip add/update/check) leaves it
                // uncached, which rcache's `dangling_hit` warning has recorded.
                continue;
            };
            finalize_off_runtime(pending_dir, meta).await?;
        }
        tracing::trace!("package fetch took {:?}", fetch_start.elapsed());

        Ok(())
    }

    /// Adds the specified dependencies if they arent already present, and
    /// prints on stdout what it added.
    pub fn add_deps<S: PackageSelection>(
        &mut self,
        graph: &Graph,
        deps: S,
        mode: AddDepMode,
    ) -> Result<(), Error> {
        if let Some(added) = self.add_deps_quietly(graph, deps, mode)?.line {
            println!("{added}");
        }
        Ok(())
    }

    /// [`Self::add_deps`], printing nothing: the caller gets the line and
    /// the packages it added, to print in its own words.
    pub fn add_deps_quietly<S: PackageSelection>(
        &mut self,
        graph: &Graph,
        deps: S,
        mode: AddDepMode,
    ) -> Result<AddedDeps, Error> {
        let mfile = self.minimal_file();
        let mfile_path = match mfile.file_path() {
            Some(p) => p.clone(),
            None => {
                return Err(Error::Other(anyhow!(
                    "Cannot add dependency - no minimal.toml located."
                )));
            }
        };

        // The whole read-edit-write runs under `File::edit_exclusively`'s lock so a concurrent
        // `min` command cannot interleave between our read and our write. A context confined to a
        // workspace keeps the edit inside it.
        let mut did_edit = false;
        let mut added = None;
        let resolved_names = std::cell::RefCell::new(Vec::new());
        let edit = |content: Option<&str>| -> Result<Option<String>, Error> {
            let toml = content.ok_or_else(|| {
                Error::IO(
                    "reading minimal.toml for add",
                    mfile_path.to_path_buf(),
                    std::io::Error::new(std::io::ErrorKind::NotFound, "minimal.toml disappeared"),
                )
            })?;
            let mut doc = toml
                .parse::<DocumentMut>()
                .map_err(|e| Error::Other(anyhow!("parsing minimal.toml: {}", e)))?;

            let resolved: Vec<String> = deps
                .as_bsrs(graph)?
                .into_iter()
                .map(|bsr| graph.get(&bsr).unwrap().name.clone())
                .collect();
            resolved_names.replace(resolved.clone());

            let mut edited = false;
            match mode {
                AddDepMode::BuildPackages => {
                    if let Some(h) = doc["stack"].as_table_like_mut() {
                        edited |= upsert_toml_packages_list(h, "build_packages", &resolved)?;
                        added = Some(format!(
                            "Added {} to stack.build_packages",
                            resolved.join(", ")
                        ));
                    } else {
                        return Err(Error::Other(anyhow!(
                            "could not find [stack] in minimal.toml: needed for update"
                        )));
                    }
                }
                AddDepMode::RuntimePackages => {
                    if let Some(h) = doc["stack"].as_table_like_mut() {
                        edited |= upsert_toml_packages_list(h, "runtime_packages", &resolved)?;
                        added = Some(format!(
                            "Added {} to stack.runtime_packages",
                            resolved.join(", ")
                        ));
                    } else {
                        return Err(Error::Other(anyhow!(
                            "could not find [stack] in minimal.toml: needed for update"
                        )));
                    }
                }
                AddDepMode::TaskPackages { name } => {
                    if let Some(tasks) = doc.get_mut("tasks")
                        && let Some(t) = tasks.get_mut(&name)
                        && let Some(t) = t.as_table_like_mut()
                    {
                        edited |= upsert_toml_packages_list(t, "packages", &resolved)?;
                        added = Some(format!(
                            "Added {} to tasks.{}.packages",
                            resolved.join(", "),
                            name
                        ));
                    } else {
                        return Err(Error::Other(anyhow!(
                            "could not find [tasks.{}] in minimal.toml: needed for update",
                            name
                        )));
                    }
                }
                AddDepMode::SessionPackages => {
                    // A legacy [session] table moves to [defaults.session] first, so the file
                    // reads with no rename hint.
                    edited |= move_legacy_session_table(&mut doc)?;
                    let defaults = defaults_item(&mut doc)?;
                    let inline = defaults.is_inline_table();
                    let defaults = defaults.as_table_like_mut().ok_or_else(not_a_table)?;
                    if let Some(s) = defaults.get_mut("session") {
                        let s = s.as_table_like_mut().ok_or_else(not_a_table)?;
                        edited |= upsert_toml_packages_list(s, "packages", &resolved)?;
                    } else {
                        let session = toml_edit::Table::from_iter([(
                            "packages",
                            Item::Value(Value::Array(Array::from_iter(resolved.iter()))),
                        )]);
                        defaults.insert("session", fit_item(Item::Table(session), inline));
                        edited = true;
                    }
                    added = Some(format!(
                        "Added {} to defaults.session.packages",
                        resolved.join(", ")
                    ));
                }
            }

            did_edit = edited;
            Ok(if edited { Some(doc.to_string()) } else { None })
        };
        match self.mfile_edit_root.as_deref() {
            Some(root) => mfile::File::edit_exclusively_within(root, &mfile_path, edit),
            None => mfile::File::edit_exclusively(&mfile_path, edit),
        }?;

        if did_edit {
            *self = self.cloned_reinit()?;
        }
        // The line is the caller's to print, once the write has succeeded.
        Ok(AddedDeps {
            line: added,
            packages: resolved_names.into_inner(),
            file: mfile_path,
        })
    }
}

/// What [`Context::add_deps_quietly`] added.
#[derive(Debug, Clone, Default)]
pub struct AddedDeps {
    /// The line [`Context::add_deps`] prints.
    pub line: Option<String>,
    /// The packages added, by name.
    pub packages: Vec<String>,
    /// The `minimal.toml` they were added to.
    pub file: std::path::PathBuf,
}

/// How to add a set of dependencies - as a build dep, a runtime dep, or a tool.
pub enum AddDepMode {
    /// Add the specified packages to stack.build_packages.
    BuildPackages,
    /// Add the specified packages to stack.runtime_packages.
    RuntimePackages,
    /// Add the specified packages to a task with a given name.
    TaskPackages { name: String },
    /// Add the specified packages to defaults.session.packages. A legacy
    /// top-level [session] table moves to [defaults.session] first.
    SessionPackages,
}

/// Moves `pending_dir` into the cache on a blocking thread. With tree digests turned on,
/// finalizing reads every byte of the entry, which must not hold an async worker.
async fn finalize_off_runtime(
    pending_dir: lcache::PendingDir,
    meta: lcache::EntryMeta,
) -> Result<(), Error> {
    tokio::task::spawn_blocking(move || pending_dir.finalize(meta))
        .await
        .map_err(|e| Error::Other(anyhow::anyhow!("cache finalize task failed: {e}")))?
        .map_err(|e| Error::Other(e.into()))
}

fn not_a_table() -> Error {
    Error::Other(anyhow!(
        "`defaults` and `defaults.session` in minimal.toml must be tables: fix them, then run the command again"
    ))
}

/// The top-level `defaults` item, made as an implicit table when the file
/// has none, so that only `[defaults.session]` prints.
fn defaults_item(doc: &mut DocumentMut) -> Result<&mut Item, Error> {
    let item = doc.entry("defaults").or_insert_with(|| {
        let mut t = toml_edit::Table::new();
        t.set_implicit(true);
        Item::Table(t)
    });
    if item.is_table_like() {
        Ok(item)
    } else {
        Err(not_a_table())
    }
}

/// `item` in the form a parent table can hold: an inline table when the
/// parent is inline, else unchanged.
fn fit_item(item: Item, inline: bool) -> Item {
    if !inline || item.is_value() {
        return item;
    }
    match item.into_value() {
        Ok(v) => Item::Value(v),
        Err(item) => item,
    }
}

/// Whether two TOML values are the same, ignoring their decor.
fn same_value(a: &Value, b: &Value) -> bool {
    a.to_string().trim() == b.to_string().trim()
}

/// Moves a top-level `[session]` table to `[defaults.session]`, with its
/// keys and its inline form. Where `[defaults.session]` already
/// exists, the keys merge as the reader merges them: an array takes the
/// legacy items first, and any other key keeps the `[defaults.session]`
/// value. Returns whether the document changed.
fn move_legacy_session_table(doc: &mut DocumentMut) -> Result<bool, Error> {
    if !doc.get("session").is_some_and(Item::is_table_like) {
        return Ok(false);
    }
    // A bad `defaults` is refused before the [session] table moves.
    defaults_item(doc)?;
    let Some(old) = doc.remove("session") else {
        return Ok(false);
    };
    let defaults = defaults_item(doc)?;
    let inline = defaults.is_inline_table();
    let defaults = defaults.as_table_like_mut().ok_or_else(not_a_table)?;
    let Some(new) = defaults.get_mut("session") else {
        defaults.insert("session", fit_item(old, inline));
        return Ok(true);
    };
    let new_inline = new.is_inline_table();
    let new = new.as_table_like_mut().ok_or_else(not_a_table)?;
    let old = old.as_table_like().ok_or_else(not_a_table)?;
    for (key, value) in old.iter() {
        match (value.as_array(), new.get_mut(key)) {
            (Some(items), Some(newer)) => {
                if let Some(newer) = newer.as_array_mut() {
                    let missing: Vec<Value> = items
                        .iter()
                        .filter(|i| !newer.iter().any(|n| same_value(n, i)))
                        .cloned()
                        .collect();
                    for (at, item) in missing.into_iter().enumerate() {
                        newer.insert_formatted(at, item);
                    }
                }
            }
            (_, Some(_)) => {}
            (_, None) => {
                new.insert(key, fit_item(value.clone(), new_inline));
            }
        }
    }
    Ok(true)
}

fn upsert_toml_packages_list<T: TableLike + ?Sized>(
    t: &mut T,
    key: &str,
    upsert: &[String],
) -> Result<bool, Error> {
    if let Some(bp) = t.get_mut(key) {
        let arr = bp.as_array_mut().ok_or_else(|| {
            Error::Other(anyhow!(
                "`{key}` in minimal.toml must be an array of package names"
            ))
        })?;

        let mut existing: Vec<String> = arr
            .iter()
            .map(|i| {
                i.as_str().map(str::to_owned).ok_or_else(|| {
                    Error::Other(anyhow!(
                        "`{key}` in minimal.toml must be an array of package names"
                    ))
                })
            })
            .collect::<Result<_, _>>()?;

        // For multi-line arrays, copy the last element's prefix decor so pushed
        // elements land on their own line with matching indentation.
        let last_prefix = arr
            .iter()
            .last()
            .and_then(|v| v.decor().prefix())
            .and_then(|p| p.as_str())
            .and_then(|s| s.rfind('\n').map(|i| s[i..].to_owned()));

        let mut did_edit = false;
        for p in upsert {
            if !existing.iter().any(|e| e == p) {
                let mut value = Value::from(p.as_str());
                if let Some(prefix) = &last_prefix {
                    let carried = if did_edit {
                        String::new()
                    } else {
                        detach_array_close(arr)
                    };
                    value.decor_mut().set_prefix(carried + prefix);
                }
                arr.push(value);
                existing.push(p.clone());
                did_edit = true;
            }
        }
        Ok(did_edit)
    } else {
        t.insert(key, Item::Value(Value::Array(Array::from_iter(upsert))));
        Ok(true)
    }
}

/// Prepares a multi-line array for appending after its last element.
///
/// Whatever follows the last element up to its final line break, such as a
/// same-line comment, is cut out and returned so the caller can put it ahead of
/// the appended element and keep it on the old last element's line. The final
/// line break and anything after it become the array's trailing text, so the
/// appended element closes the array the same way the old last element did.
/// Without a trailing comma that text sits in the last element's suffix,
/// otherwise in the array's trailing.
fn detach_array_close(arr: &mut Array) -> String {
    let trailing = arr.trailing().as_str().unwrap_or_default().to_owned();
    let suffix = arr
        .iter()
        .last()
        .and_then(|v| v.decor().suffix())
        .and_then(|s| s.as_str())
        .filter(|s| s.contains('\n'))
        .map(str::to_owned);
    let (tail, rest) = match suffix {
        Some(suffix) => {
            if let Some(last) = arr.iter_mut().last() {
                last.decor_mut().set_suffix("");
            }
            (suffix, trailing)
        }
        None => (trailing, String::new()),
    };
    let Some(i) = tail.rfind('\n') else {
        return String::new();
    };
    arr.set_trailing(format!("{}{rest}", &tail[i..]));
    tail[..i].trim_end().to_owned()
}

/// Why a state key gives no durable `/state` directory
/// ([`Context::state_key_dir`]). Each variant carries the state
/// directory's own reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateKeyDirError {
    /// The key is not one directory name.
    NotOneName(String),
    /// The key is one directory name, and its directory's path does not
    /// resolve under the state base: a symlink on it, or a path that
    /// cannot be read.
    Unusable(String),
    /// The project's `minimal.toml` has no location on disk.
    NoLocation,
}

/// The durable state directory for `state_key`: keyed on `state_root` when
/// one is set, else on the directory `mfile` was read from. `None` when
/// neither is known. An error when the state key is not a single directory
/// name, or when the directory resolves outside `base`.
fn durable_state_dir(
    mfile: &mfile::File,
    state_key: &str,
    base: PathBuf,
    state_root: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    match state_root {
        Some(root) => mfile.state_dir_under(state_key, base, root).map(Some),
        None => mfile.state_dir(state_key, base),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use indoc::indoc;
    use mfile::EnvVarValue;
    use op::{Runnable, StandaloneTest};
    use tempfile::tempdir;

    #[test]
    fn daemon_context_inits_without_mfile() {
        let state = tempdir().unwrap();
        let cache = tempdir().unwrap();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_cache_dir(cache.path().to_path_buf())
            // Stdlib override avoids the network hop for embedded-stdlib
            // materialization.
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();

        let daemon = DaemonContext::init(config).expect("daemon-scoped init should succeed");
        assert!(daemon.config().state_base_dir().exists());
        assert!(daemon.config().built_cache_dir().exists());
        assert!(daemon.stdlib_dir().exists());
    }

    #[test]
    fn context_from_daemon_shares_arc() {
        let state = tempdir().unwrap();
        let cache = tempdir().unwrap();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_cache_dir(cache.path().to_path_buf())
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();
        let daemon = Arc::new(DaemonContext::init(config).unwrap());

        let repo = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("testdata")
            .join("fakerepo");
        let mfile_a = MFileSearchStrategy::Override(repo.clone())
            .find_mfile()
            .expect("fakerepo has a minimal.toml");
        let mfile_b = MFileSearchStrategy::Override(repo)
            .find_mfile()
            .expect("fakerepo has a minimal.toml");

        let ctx_a = Context::from_daemon(Arc::clone(&daemon), mfile_a);
        let ctx_b = Context::from_daemon(Arc::clone(&daemon), mfile_b);

        assert!(Arc::ptr_eq(
            &ctx_a.daemon_context(),
            &ctx_b.daemon_context()
        ));
    }

    #[test]
    fn state_root_keys_durable_state_on_the_project() {
        let repo = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("testdata")
            .join("fakerepo");
        let mfile = MFileSearchStrategy::Override(repo)
            .find_mfile()
            .expect("fakerepo has a minimal.toml");
        let base = PathBuf::from("/state");

        assert_eq!(
            durable_state_dir(&mfile, "env", base.clone(), None),
            mfile.state_dir("env", base.clone())
        );
        let root = Path::new("/home/user/src/my-project");
        assert_eq!(
            durable_state_dir(&mfile, "env", base.clone(), Some(root)),
            Ok(Some(PathBuf::from(
                "/state/-home-user-src-my%2Dproject/env"
            )))
        );
    }

    fn fakerepo_context(state: &Path, cache: &Path) -> Context {
        let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let config = ConfigBuilder::new()
            .with_state_dir(state.to_path_buf())
            .with_cache_dir(cache.to_path_buf())
            .with_repo_dir(manifest.join("testdata").join("fakerepo"))
            .with_stdlib_dir(manifest.join("../stdlib/minimal-ncl"))
            .build()
            .unwrap();
        Context::new(config).unwrap()
    }

    /// The message `make_env` refuses a state key with, for a task named
    /// `build`. Panics if the environment is made.
    async fn make_env_refusal(ctx: &mut Context, key: &str) -> String {
        let mut graph = Graph::new();
        let key = key.to_owned();
        match ctx
            .make_env(
                "build",
                &mut graph,
                None,
                Some(&key),
                None,
                None,
                Vec::<String>::new(),
                AttachmentHome::Ambient,
            )
            .await
        {
            Ok(_) => panic!("state key {key:?} must be refused"),
            Err(e) => e.to_string(),
        }
    }

    #[tokio::test]
    async fn make_env_names_the_task_for_a_state_key_that_is_not_one_name() {
        let (state, cache) = (tempdir().unwrap(), tempdir().unwrap());
        let mut ctx = fakerepo_context(state.path(), cache.path());
        for (key, reason) in [
            ("..", "it names the parent directory"),
            ("a/b", "it contains '/'"),
        ] {
            assert_eq!(
                make_env_refusal(&mut ctx, key).await,
                format!(
                    "Task `build` has the state key {key:?}, and {reason}. Set `state_key` on \
                     the task or in `[defaults.task]` to one directory name, such as \"dev\"."
                )
            );
        }
    }

    #[tokio::test]
    async fn make_env_refuses_a_state_directory_behind_a_symlink() {
        let (state, cache, outside) = (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
        let mut ctx = fakerepo_context(state.path(), cache.path());
        let base = ctx.daemon.config.state_base_dir();
        let dir = durable_state_dir(ctx.minimal_file(), "dev", base.clone(), ctx.state_root())
            .unwrap()
            .expect("fakerepo's minimal file has a directory");
        // `dir` is `<base>/<project>/dev`: make `<project>` a symlink out.
        let project = dir.parent().unwrap();
        std::fs::create_dir_all(&base).unwrap();
        std::os::unix::fs::symlink(outside.path(), project).unwrap();

        let msg = make_env_refusal(&mut ctx, "dev").await;
        assert!(
            msg.starts_with(
                "The state directory for task `build` and state key \"dev\" cannot be used: resolves to "
            ),
            "{msg}"
        );
        assert!(msg.contains("which is outside the state base"), "{msg}");
        assert!(
            msg.ends_with(
                "Check that path for a symlink or a permission problem, then run the task again."
            ),
            "{msg}"
        );
        assert!(!msg.contains("Choose a state key"), "{msg}");
    }

    #[tokio::test]
    async fn task_state_dir_is_the_directory_make_env_uses() {
        let (state, cache) = (tempdir().unwrap(), tempdir().unwrap());
        let mut ctx = fakerepo_context(state.path(), cache.path());
        let base = ctx.daemon.config.state_base_dir();
        let expected = durable_state_dir(ctx.minimal_file(), "dev", base, ctx.state_root())
            .unwrap()
            .expect("fakerepo's minimal file has a directory");
        assert_eq!(ctx.task_state_dir("build", "dev").unwrap(), expected);

        for key in ["..", "a/b"] {
            assert_eq!(
                ctx.task_state_dir("build", key).unwrap_err().to_string(),
                make_env_refusal(&mut ctx, key).await
            );
        }
    }

    #[tokio::test]
    async fn box_context_carries_its_build_boxes() {
        #[derive(Debug)]
        struct NoBoxes;
        impl op::BuildBoxes for NoBoxes {
            #[expect(clippy::unreachable, reason = "this test builds nothing")]
            fn build_box(
                &self,
                _: &str,
                _: Vec<String>,
                _: &common::SpecHash,
                _: bool,
            ) -> op::BuildBox {
                unreachable!("nothing builds here")
            }
        }

        let state = tempdir().unwrap();
        let cache = tempdir().unwrap();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_cache_dir(cache.path().to_path_buf())
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();
        let daemon = Arc::new(DaemonContext::init(config).unwrap());
        let repo = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("testdata")
            .join("fakerepo");
        let mfile = MFileSearchStrategy::Override(repo)
            .find_mfile()
            .expect("fakerepo has a minimal.toml");

        let plain = Context::from_daemon(Arc::clone(&daemon), mfile);
        assert!(plain.build_boxes().is_none());
        let graph = Graph::new();
        let orchestrator = plain
            .local_orchestrator(&graph, None, None, Default::default())
            .await
            .unwrap();
        assert!(orchestrator.backend.build_boxes().is_none());

        let boxed = plain.with_build_boxes(Arc::new(NoBoxes));
        assert!(boxed.clone().build_boxes().is_some());
        let reloaded = boxed.cloned_reinit().unwrap();
        assert!(reloaded.build_boxes().is_some());
        let orchestrator = reloaded
            .local_orchestrator(&graph, None, None, Default::default())
            .await
            .unwrap();
        assert!(orchestrator.backend.build_boxes().is_some());
    }

    #[test]
    fn task_env_carries_the_box_classifier_leaf() {
        let state = tempdir().unwrap();
        let cache = tempdir().unwrap();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_cache_dir(cache.path().to_path_buf())
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();
        let daemon = Arc::new(DaemonContext::init(config).unwrap());
        let repo = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("testdata")
            .join("fakerepo");
        let mfile = MFileSearchStrategy::Override(repo)
            .find_mfile()
            .expect("fakerepo has a minimal.toml");
        let leaf = sandbox::config::ClassifierLeaf::under(
            std::path::Path::new("/sys/fs/cgroup/minimald.slice"),
            "box-1",
            sandbox::config::Verdict::Allow,
        );
        let args = || EnvArgs {
            name: "task",
            transitives: std::collections::HashMap::new(),
            state_base_dir: state.path().to_path_buf(),
            cwd: state.path().to_path_buf(),
            wd_layout: WdLayout::BoundDir,
            attachments: None,
            home: AttachmentHome::Ambient,
            env_vars: None,
            hostname: None,
            network: Arc::new(sandbox::HostNet),
            classifier_leaf: None,
            id_slot: None,
            ot: None,
        };

        let plain = Context::from_daemon(Arc::clone(&daemon), mfile);
        let unplaced = plain.task_env_args(args());
        assert_eq!(unplaced.classifier_leaf, None);
        let config = env::place_in_classifier_leaf(
            sandbox::config::Config::new("task"),
            unplaced.classifier_leaf,
        );
        assert_eq!(config.classifier_leaf, None);

        let boxed = plain.with_classifier_leaf(leaf.clone());
        let placed = boxed.task_env_args(args());
        assert_eq!(placed.classifier_leaf.as_ref(), Some(&leaf));
        let config = env::place_in_classifier_leaf(
            sandbox::config::Config::new("task"),
            placed.classifier_leaf,
        );
        assert_eq!(config.classifier_leaf, Some(leaf));
    }

    #[test]
    #[ignore] // Do not run in github: does not support nested namespaces
    fn toplevel_layer_init_and_build() {
        let state = tempdir().unwrap();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("testdata")
                    .join("fakepkgs"),
            )
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();
        let graph = ctx
            .graph_from_all_packages()
            .inspect_err(|e| {
                if let Error::Graph(e) = e {
                    e.report_to_stderr();
                }
            })
            .unwrap();
        assert!(graph.by_name("uroot").is_some());

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let graph = ctx.graph_from_package_names(["uroot"]).unwrap();
            ctx.build_graph(&graph, false, None).await.unwrap();

            let temp_dir = ctx.local_cache().temp_dir().unwrap();
            let mut t = StandaloneTest {
                spec: graph.by_name("uroot").unwrap(),
                test_name: "smoke",
                stdout_writer: None,
                stderr_writer: None,
                cancel: tokio_util::sync::CancellationToken::new(),
            };
            let opts = op::Options {
                cache: ctx.local_cache(),
                exec_base: temp_dir.path().to_path_buf(),
                graph: &graph,
                ot: ctx.daemon.config.ot.clone(),
                daemon_id: ctx.daemon.config.daemon_id(),
            };

            assert_eq!(t.run(&opts).await.unwrap(), vec![]);
            drop(temp_dir);
        });
    }

    #[test]
    fn repo_init() {
        let state = tempdir().unwrap();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("testdata")
                    .join("fakerepo"),
            )
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();

        let graph = ctx.graph_from_all_packages().unwrap();
        let (_task_smoketest, _graph) = ctx.task(graph, "task-smoketest").unwrap().unwrap();
    }

    #[test]
    fn task_inherits_stack() {
        let state = tempdir().unwrap();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("testdata")
                    .join("fakerepo-with-stack"),
            )
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();

        let graph = ctx.graph_from_all_packages().unwrap();
        let (task, _graph) = ctx.task(graph, "task-inherits-stack").unwrap().unwrap();

        assert_eq!(
            task.packages,
            vec![
                "uroot".to_string(),
                "extra-build-pkg".to_string(),
                "extra-runtime-pkg".to_string(),
                "stack-build-pkg".to_string(),
                "stack-runtime-pkg".to_string(),
            ]
        );
        assert_eq!(
            task.vars.get("STACK_VAR"),
            Some(&EnvVarValue::Value("set".to_string()))
        );
    }

    #[test]
    #[ignore] // Do not run in github- does not support nested namespaces
    fn task_env() {
        let (cache, state) = (tempdir().unwrap(), tempdir().unwrap());
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_cache_dir(cache.path().to_path_buf())
            .with_repo_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("testdata")
                    .join("fakerepo"),
            )
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();

        let graph = ctx.graph_from_all_packages().unwrap();
        let (task_smoketest, mut graph) = ctx.task(graph, "task-smoketest").unwrap().unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut env = ctx
                .make_env(
                    "test",
                    &mut graph,
                    None,
                    task_smoketest.state_key.as_ref(),
                    Some(&task_smoketest.attachment),
                    Some(&task_smoketest.vars),
                    task_smoketest.packages,
                    AttachmentHome::Ambient,
                )
                .await
                .unwrap();

            let planned = env.plan_launch().await.unwrap();
            let container = env.container(planned.plan()).unwrap();

            let output = env
                .command(&container, "/bbin/date", [""; 0])
                .unwrap()
                .output()
                .unwrap();
            assert!(output.status.success());
            assert!(
                output.stdout.contains(&b':'), // The colons in the time
                "unexpected output: {:?}",
                output
            );

            let output = env
                .command(&container, "/bbin/pwd", [""; 0])
                .unwrap()
                .output()
                .unwrap();
            assert!(output.status.success());
            assert_eq!(
                String::from_utf8(output.stdout.clone()).unwrap(),
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("testdata")
                    .join("fakerepo")
                    .to_str()
                    .unwrap()
                    .to_string()
                    + "\n",
                "unexpected output: {:?}",
                output
            );
        });
    }

    #[test]
    fn add_deps() {
        let state = tempdir().unwrap();
        let cwd = tempdir().unwrap();
        let mfile_path = cwd.path().join("minimal.toml");
        std::fs::write(
            &mfile_path,
            format!(
                indoc! {
                    "
                    [upstream]
                    dir = \"{}\"

                    [stack]
                    use = \"fake-stack\"

                    [tasks.something]
                    exec = \"./something\"
                    "
                },
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("testdata")
                    .join("fakerepo-with-stack")
                    .to_str()
                    .unwrap()
            ),
        )
        .unwrap();

        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(cwd.path().to_path_buf())
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();
        let graph = ctx.graph_from_all_packages().unwrap();

        ctx.add_deps(&graph, ["uroot"], AddDepMode::BuildPackages)
            .unwrap();
        assert!(
            String::from_utf8(std::fs::read(&mfile_path).unwrap())
                .unwrap()
                .contains("build_packages = [\"uroot\"]")
        );
        let (task, graph) = ctx.task(graph, "build").unwrap().unwrap();
        assert!(task.packages.contains(&"uroot".to_string()));
        ctx.add_deps(&graph, ["extra-runtime-pkg"], AddDepMode::RuntimePackages)
            .unwrap();
        assert!(
            String::from_utf8(std::fs::read(&mfile_path).unwrap())
                .unwrap()
                .contains("runtime_packages = [\"extra-runtime-pkg\"]")
        );
        let (task, graph) = ctx.task(graph, "build").unwrap().unwrap();
        assert!(task.packages.contains(&"extra-runtime-pkg".to_string()));
        ctx.add_deps(
            &graph,
            ["uroot"],
            AddDepMode::TaskPackages {
                name: "something".to_string(),
            },
        )
        .unwrap();
        assert!(
            String::from_utf8(std::fs::read(&mfile_path).unwrap())
                .unwrap()
                .contains("[tasks.something]\nexec = \"./something\"\npackages = [\"uroot\"]")
        );

        assert!(
            ctx.add_deps(&graph, ["missingggggg"], AddDepMode::BuildPackages)
                .is_err()
        );

        ctx.add_deps(&graph, ["uroot"], AddDepMode::SessionPackages)
            .unwrap();
        assert!(
            String::from_utf8(std::fs::read(&mfile_path).unwrap())
                .unwrap()
                .contains("[defaults.session]\npackages = [\"uroot\"]")
        );
        assert!(
            !String::from_utf8(std::fs::read(&mfile_path).unwrap())
                .unwrap()
                .contains("[session]")
        );
    }

    #[test]
    fn cloned_reinit_refuses_a_confined_mfile_that_links_out() {
        let state = tempdir().unwrap();
        let workspace = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let content = "[defaults.session]\npackages = [\"base\"]\n";
        let mfile_path = workspace.path().join("minimal.toml");
        std::fs::write(&mfile_path, content).unwrap();
        let outside_path = outside.path().join("minimal.toml");
        std::fs::write(&outside_path, content).unwrap();

        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(workspace.path().to_path_buf())
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();
        let mut ctx = Context::new_with_strategy(
            config,
            MFileSearchStrategy::Within(workspace.path().to_path_buf()),
        )
        .unwrap();
        ctx.confine_mfile_edits_to(workspace.path().to_path_buf());
        std::fs::rename(&mfile_path, workspace.path().join("was-minimal.toml")).unwrap();
        std::os::unix::fs::symlink(&outside_path, &mfile_path).unwrap();

        let err = ctx.cloned_reinit().unwrap_err();

        // Where every link is refused (off Linux, or a kernel without
        // `openat2`) the refusal says only that it is a link.
        assert!(
            matches!(
                &err,
                Error::MFile(mfile::Error::IO(_, _, io))
                    if io.to_string().contains("leads outside its workspace")
                        || io.to_string().contains("cannot follow a link here")
            ),
            "error: {err:?}"
        );
    }

    /// A context over `workspace`, whose `minimal.toml` names the fakepkgs
    /// fixture, outside the workspace, as its upstream directory; confined to
    /// the workspace as the daemon confines a box's context when `confined`.
    fn context_naming_fakepkgs(
        state: &Path,
        workspace: &Path,
        confined: bool,
        local_links: graph::LocalLinks,
    ) -> Context {
        let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        std::fs::write(
            workspace.join("minimal.toml"),
            format!(
                "[upstream]\ndir = {:?}\n",
                manifest.join("testdata").join("fakepkgs").to_str().unwrap()
            ),
        )
        .unwrap();
        let config = ConfigBuilder::new()
            .with_state_dir(state.to_path_buf())
            .with_repo_dir(workspace.to_path_buf())
            .with_stdlib_dir(manifest.join("../stdlib/minimal-ncl"))
            .with_box_local_links(local_links)
            .build()
            .unwrap();
        let mut ctx = Context::new_with_strategy(
            config,
            MFileSearchStrategy::Within(workspace.to_path_buf()),
        )
        .unwrap();
        if confined {
            ctx.confine_mfile_edits_to(workspace.to_path_buf());
        }
        ctx
    }

    /// inbox#1258: a context confined to a box's workspace refuses an
    /// upstream directory outside the workspace. The same project loads on
    /// the host (unconfined), and confined when the daemon follows local
    /// links.
    #[test]
    fn a_confined_graph_refuses_an_upstream_directory_outside_the_workspace() {
        let state = tempdir().unwrap();
        let workspace = tempdir().unwrap();

        let mut ctx = context_naming_fakepkgs(
            state.path(),
            workspace.path(),
            true,
            graph::LocalLinks::Refuse,
        );
        let err = ctx.graph_from_all_packages().unwrap_err();

        let shown = err.to_string();
        assert!(
            matches!(&err, Error::Graph(g) if matches!(**g, graph::Error::LinkRefused { .. })),
            "error: {shown}"
        );
        assert!(
            shown.contains("fakepkgs") && shown.contains("only inside the project"),
            "{shown}"
        );
        assert!(
            !shown.contains("uroot"),
            "the refusal names a package outside: {shown}"
        );

        let mut host = context_naming_fakepkgs(
            state.path(),
            workspace.path(),
            false,
            graph::LocalLinks::Refuse,
        );
        let graph = host.graph_from_all_packages().unwrap();
        assert!(graph.by_name("uroot").is_some());

        let mut follows = context_naming_fakepkgs(
            state.path(),
            workspace.path(),
            true,
            graph::LocalLinks::Follow,
        );
        let graph = follows.graph_from_all_packages().unwrap();
        assert!(graph.by_name("uroot").is_some());
    }

    /// inbox#1258: the project setup of a confined context (`min update`,
    /// `min init` in a box) refuses a repository on this machine before
    /// anything clones it.
    #[test]
    fn a_confined_project_setup_refuses_a_repository_on_this_machine() {
        use op::ProjectEnv as _;

        let state = tempdir().unwrap();
        let workspace = tempdir().unwrap();
        let repo = workspace
            .path()
            .join("no-such-repo")
            .to_str()
            .unwrap()
            .to_string();

        let ctx = context_naming_fakepkgs(
            state.path(),
            workspace.path(),
            true,
            graph::LocalLinks::Refuse,
        );
        let err = ctx
            .project_setup()
            .unwrap()
            .checkout_branch(&repo, "main")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("only from an https, http, ssh or git URL"),
            "{err}"
        );
        // Worded as the graph's own report words it (after op::Error's own
        // `other: ` prefix), not as a Rust struct.
        assert!(
            err.contains(&format!("the upstream or sideload '{repo}' is refused: ")),
            "{err}"
        );
        assert!(!err.contains("LinkRefused"), "{err}");

        // Unconfined, the clone is tried, and fails for its own reason.
        let host = context_naming_fakepkgs(
            state.path(),
            workspace.path(),
            false,
            graph::LocalLinks::Refuse,
        );
        let err = host
            .project_setup()
            .unwrap()
            .checkout_branch(&repo, "main")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("only from an https"), "{err}");
    }

    /// inbox#1245: a context confined to a box's workspace refuses to edit a
    /// `minimal.toml` that links out of it, and leaves both files as they
    /// were.
    #[test]
    fn add_deps_refuses_a_confined_mfile_that_links_out() {
        let state = tempdir().unwrap();
        let workspace = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let outside_path = outside.path().join("minimal.toml");
        let content = format!(
            indoc! {
                "
                [upstream]
                dir = \"{}\"

                [stack]
                use = \"fake-stack\"
                "
            },
            std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                .join("testdata")
                .join("fakerepo-with-stack")
                .to_str()
                .unwrap()
        );
        std::fs::write(&outside_path, &content).unwrap();
        let link = workspace.path().join("minimal.toml");
        std::os::unix::fs::symlink(&outside_path, &link).unwrap();

        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(workspace.path().to_path_buf())
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();
        let mut ctx = Context::new(config).unwrap();
        // The graph is loaded before the context is confined: confined, its
        // read of the linked file would be refused too (inbox#1258).
        let graph = ctx.graph_from_all_packages().unwrap();
        ctx.confine_mfile_edits_to(workspace.path().to_path_buf());

        let err = ctx
            .add_deps(&graph, ["uroot"], AddDepMode::BuildPackages)
            .unwrap_err();

        // Where every link is refused (off Linux, or a kernel without
        // `openat2`) the refusal says only that it is a link.
        assert!(
            matches!(
                &err,
                Error::MFile(mfile::Error::IO(_, _, io))
                    if io.to_string().contains("leads outside its workspace")
                        || io.to_string().contains("cannot follow a link here")
            ),
            "error: {err:?}"
        );
        assert_eq!(std::fs::read_to_string(&outside_path).unwrap(), content);
        assert_eq!(std::fs::read_link(&link).unwrap(), outside_path);
    }

    #[test]
    fn add_deps_inline_tables() {
        let state = tempdir().unwrap();
        let cwd = tempdir().unwrap();
        let mfile_path = cwd.path().join("minimal.toml");
        std::fs::write(
            &mfile_path,
            format!(
                indoc! {
                    "
                    stack = {{ use = \"fake-stack\", build_packages = [] }}
                    tasks = {{ something = {{ exec = \"./something\" }} }}
                    defaults = {{ session = {{ packages = [], env_vars = {{ ANSWER = \"42\" }} }} }}

                    [upstream]
                    dir = \"{}\"
                    "
                },
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("testdata")
                    .join("fakerepo-with-stack")
                    .to_str()
                    .unwrap()
            ),
        )
        .unwrap();

        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(cwd.path().to_path_buf())
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();
        let graph = ctx.graph_from_all_packages().unwrap();

        let read_doc = || {
            std::fs::read_to_string(&mfile_path)
                .unwrap()
                .parse::<DocumentMut>()
                .unwrap()
        };
        let str_list = |item: &Item| -> Vec<String> {
            item.as_array()
                .unwrap_or_else(|| panic!("expected an array, got {item:?}"))
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect()
        };

        ctx.add_deps(&graph, ["uroot"], AddDepMode::BuildPackages)
            .unwrap();
        ctx.add_deps(&graph, ["extra-runtime-pkg"], AddDepMode::RuntimePackages)
            .unwrap();
        let doc = read_doc();
        assert!(doc["stack"].is_inline_table(), "stack lost inline form");
        assert_eq!(str_list(&doc["stack"]["build_packages"]), ["uroot"]);
        assert_eq!(
            str_list(&doc["stack"]["runtime_packages"]),
            ["extra-runtime-pkg"]
        );
        assert_eq!(doc["stack"]["use"].as_str(), Some("fake-stack"));

        ctx.add_deps(
            &graph,
            ["uroot"],
            AddDepMode::TaskPackages {
                name: "something".to_string(),
            },
        )
        .unwrap();
        let doc = read_doc();
        assert!(doc["tasks"]["something"].is_inline_table());
        assert_eq!(str_list(&doc["tasks"]["something"]["packages"]), ["uroot"]);
        assert_eq!(
            doc["tasks"]["something"]["exec"].as_str(),
            Some("./something")
        );

        assert!(
            ctx.add_deps(
                &graph,
                ["uroot"],
                AddDepMode::TaskPackages {
                    name: "missing".to_string(),
                },
            )
            .is_err()
        );

        ctx.add_deps(&graph, ["uroot"], AddDepMode::SessionPackages)
            .unwrap();
        let doc = read_doc();
        assert!(doc.get("session").is_none(), "[session] stayed: {doc}");
        let session = &doc["defaults"]["session"];
        assert!(session.is_inline_table(), "session lost inline form");
        assert_eq!(str_list(&session["packages"]), ["uroot"]);
        assert_eq!(session["env_vars"]["ANSWER"].as_str(), Some("42"));

        let session = ctx.minimal_file().session.clone().unwrap_or_default();
        assert!(session.vars.keys().any(|k| k.as_ref() == "ANSWER"));
        assert!(session.packages.contains(&"uroot".to_string()));
    }

    #[test]
    fn add_session_package_writes_defaults_session() {
        let state = tempdir().unwrap();
        let cwd = tempdir().unwrap();
        let mfile_path = cwd.path().join("minimal.toml");
        std::fs::write(
            &mfile_path,
            format!(
                indoc! {
                    "
                    [upstream]
                    dir = \"{}\"

                    [stack]
                    use = \"fake-stack\"

                    # The session.
                    [session]
                    packages = [\"uroot\"]

                    [session.env_vars]
                    ANSWER = \"42\"

                    [defaults.session]
                    packages = []
                    "
                },
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("testdata")
                    .join("fakerepo-with-stack")
                    .to_str()
                    .unwrap()
            ),
        )
        .unwrap();

        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(cwd.path().to_path_buf())
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();

        // A release past the grace window refuses the legacy `[session]` table, so the file does
        // not load and nothing is moved.
        if mfile::legacy::past_grace(mfile::legacy::this_release()) {
            let Err(err) = Context::new(config) else {
                panic!("a release past the grace window refuses `[session]`");
            };
            assert!(format!("{err:?}").contains("legacy: Session"), "{err:?}");
            return;
        }
        let mut ctx = Context::new(config).unwrap();
        let graph = ctx.graph_from_all_packages().unwrap();
        ctx.add_deps(&graph, ["extra-runtime-pkg"], AddDepMode::SessionPackages)
            .unwrap();

        let text = std::fs::read_to_string(&mfile_path).unwrap();
        let doc = text.parse::<DocumentMut>().unwrap();
        assert!(doc.get("session").is_none(), "[session] stayed: {text}");
        let session = &doc["defaults"]["session"];
        let packages: Vec<&str> = session["packages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(packages, ["uroot", "extra-runtime-pkg"], "{text}");
        assert_eq!(session["env_vars"]["ANSWER"].as_str(), Some("42"), "{text}");

        let mut raw: toml::Table = toml::from_str(&text).unwrap();
        let hints = mfile::legacy::canonicalize(&mut raw, mfile::legacy::this_release()).unwrap();
        assert!(hints.is_empty(), "legacy hints {hints:?} for:\n{text}");

        let session = ctx.minimal_file().session.clone().unwrap_or_default();
        assert!(session.packages.contains(&"uroot".to_string()));
        assert!(session.packages.contains(&"extra-runtime-pkg".to_string()));
        assert!(session.vars.keys().any(|k| k.as_ref() == "ANSWER"));
    }

    #[test]
    fn upsert_packages_preserves_multiline_layout() {
        let mut doc = indoc! {r#"
            packages = [
              "base", # essential
              "vim",
              "git",
            ]
        "#}
        .parse::<DocumentMut>()
        .unwrap();

        assert!(
            upsert_toml_packages_list(doc.as_table_mut(), "packages", &["python".to_string()])
                .unwrap()
        );

        assert_eq!(
            doc.to_string(),
            indoc! {r#"
                packages = [
                  "base", # essential
                  "vim",
                  "git",
                  "python",
                ]
            "#}
        );
    }

    #[test]
    fn upsert_packages_keeps_last_element_comment_in_place() {
        let mut doc = indoc! {r#"
            packages = [
              "base",
              "git", # pinned
            ]
        "#}
        .parse::<DocumentMut>()
        .unwrap();

        assert!(
            upsert_toml_packages_list(
                doc.as_table_mut(),
                "packages",
                &["python".to_string(), "vim".to_string()]
            )
            .unwrap()
        );

        assert_eq!(
            doc.to_string(),
            indoc! {r#"
                packages = [
                  "base",
                  "git", # pinned
                  "python",
                  "vim",
                ]
            "#}
        );
    }

    #[test]
    fn upsert_packages_without_trailing_comma() {
        let mut doc = indoc! {r#"
            packages = [
              "base",
              "git"
            ]
            tools = [
              "base",
              "git" # pinned
            ]
        "#}
        .parse::<DocumentMut>()
        .unwrap();

        for key in ["packages", "tools"] {
            assert!(
                upsert_toml_packages_list(doc.as_table_mut(), key, &["python".to_string()])
                    .unwrap()
            );
        }

        assert_eq!(
            doc.to_string(),
            indoc! {r#"
                packages = [
                  "base",
                  "git",
                  "python"
                ]
                tools = [
                  "base",
                  "git", # pinned
                  "python"
                ]
            "#}
        );
    }

    #[test]
    fn upsert_packages_keeps_single_line() {
        let mut doc = "packages = [\"base\", \"vim\"]\n"
            .parse::<DocumentMut>()
            .unwrap();

        assert!(
            upsert_toml_packages_list(doc.as_table_mut(), "packages", &["python".to_string()])
                .unwrap()
        );

        assert_eq!(
            doc.to_string(),
            "packages = [\"base\", \"vim\", \"python\"]\n"
        );
    }

    #[test]
    fn upsert_packages_errors_on_non_array() {
        let mut doc = "packages = \"base\"\n".parse::<DocumentMut>().unwrap();

        let err =
            upsert_toml_packages_list(doc.as_table_mut(), "packages", &["python".to_string()])
                .unwrap_err();

        assert_eq!(
            err.to_string(),
            "`packages` in minimal.toml must be an array of package names"
        );
    }

    #[test]
    #[ignore] // Do not run in github- does not support nested namespaces
    fn task_resolve_string_interpolation() {
        let (cache, state) = (tempdir().unwrap(), tempdir().unwrap());
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_cache_dir(cache.path().to_path_buf())
            .with_repo_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("testdata")
                    .join("fakerepo"),
            )
            .with_stdlib_dir(
                std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
                    .join("../stdlib/minimal-ncl"),
            )
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();

        let graph = ctx.graph_from_all_packages().unwrap();
        let (task, mut graph) = ctx.task(graph, "task-interpolation-test").unwrap().unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut env = ctx
                .make_env(
                    "test",
                    &mut graph,
                    None,
                    task.state_key.as_ref(),
                    Some(&task.attachment),
                    Some(&task.vars),
                    task.packages.clone(),
                    AttachmentHome::Ambient,
                )
                .await
                .unwrap();

            let (interactive, invocations) = env
                .task_invocations(
                    &task,
                    Some(
                        &std::collections::HashMap::from([(
                            "input".to_string(),
                            args::Arg::Scalar(args::ScalarArg::String("beep".to_string())),
                        )])
                        .into(),
                    ),
                )
                .await
                .unwrap();
            assert!(interactive);
            assert_eq!(
                invocations,
                vec![Invocation {
                    envs: Default::default(),
                    executable: "/bin/sh".to_string(),
                    args: vec![
                        "-c".to_string(),
                        "echo".to_string(),
                        "val: beep".to_string()
                    ]
                },]
            );
        });
    }

    /// Builds a small graph containing the named packages for the
    /// package-not-found suggestion tests.
    fn suggestion_graph(names: &[&str]) -> Graph {
        let mut opts = decode::LoadOptions::for_test();
        opts.minimal_lib_path = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
            .join("../stdlib/minimal-ncl");

        let specs = names
            .iter()
            .map(|n| format!("({{ name = \"{n}\", build_deps = [], cmd = \"\" }} | BuildSpec)"))
            .collect::<Vec<_>>()
            .join(", ");
        let layer = decode::Layer::new_for_test_with(
            format!("let {{BuildSpec, ..}} = import \"minimal.ncl\" in [{specs}]"),
            &opts,
        )
        .unwrap_or_else(|e| {
            e.report_to_stderr();
            panic!("spec parsing failed");
        });

        Graph::new().ingest(layer).unwrap()
    }

    #[test]
    fn package_not_found_suggests_prefix_of_input() {
        let graph = suggestion_graph(&["node", "python"]);
        let err = vec!["nodejs".to_string()].as_bsrs(&graph).unwrap_err();
        assert_eq!(
            err.to_string(),
            "No such package: nodejs (did you mean: node?)"
        );
    }

    #[test]
    fn empty_package_name_gets_no_suggestions() {
        let graph = suggestion_graph(&["node", "python"]);
        assert!(package_suggestions(&graph, "").is_empty());
        assert!(package_suggestions(&graph, "  ").is_empty());
    }

    #[test]
    fn package_not_found_suggests_fuzzy_match() {
        let graph = suggestion_graph(&["node", "python"]);
        let err = vec!["pyhton".to_string()].as_bsrs(&graph).unwrap_err();
        assert_eq!(
            err.to_string(),
            "No such package: pyhton (did you mean: python?)"
        );
    }

    #[test]
    fn package_not_found_without_candidates_suggests_search() {
        let graph = suggestion_graph(&["node", "python"]);
        let err = vec!["zzzz".to_string()].as_bsrs(&graph).unwrap_err();
        assert_eq!(
            err.to_string(),
            "No such package: zzzz (try 'min package search zzzz')"
        );
    }

    #[test]
    fn package_not_found_suggests_case_insensitive_match() {
        let graph = suggestion_graph(&["Python"]);
        let err = vec!["python".to_string()].as_bsrs(&graph).unwrap_err();
        assert_eq!(
            err.to_string(),
            "No such package: python (did you mean: Python?)"
        );
    }

    #[test]
    fn package_not_found_suggests_exact_name_for_other_case() {
        let graph = suggestion_graph(&["node", "nodejs", "python"]);
        for input in ["NODE", "Node", "node "] {
            let err = vec![input.to_string()].as_bsrs(&graph).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "No such package: {} (did you mean: node, nodejs?)",
                    input.trim()
                )
            );
        }
    }
}
