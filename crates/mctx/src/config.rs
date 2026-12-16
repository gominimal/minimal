use std::{
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

use checkouts::ManagerHandle;
use common::fetchers::{AnyUrl, GcsUrl, ReqwestUrl};
use ot::OpTracker;

/// The errors possible in configuration or building a configuration.
#[derive(Debug)]
pub enum ConfigError {
    IO(&'static str, PathBuf, std::io::Error),
    /// Configured remote cache location (`remote_cache_url`) is empty or unparseable.
    /// Carries the offending value for diagnostics.
    InvalidRemoteCacheUrl(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::IO(ctx, path, e) => {
                write!(f, "{} I/O error at path {}: {}", ctx, path.display(), e)
            }
            ConfigError::InvalidRemoteCacheUrl(url) => {
                write!(f, "invalid remote_cache_url: {:?}", url)
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::IO(_, _, e) => Some(e),
            ConfigError::InvalidRemoteCacheUrl(_) => None,
        }
    }
}

/// Default remote cache location when none is configured. A bare name (no scheme) is treated as a
/// GCS bucket.
pub const DEFAULT_REMOTE_CACHE_BUCKET: &str = "minimal-staging-cache";

/// Default read location: the R2 mirror, which charges no egress where the GCS bucket does.
/// Cache reads are content-addressed and sha256-verified client-side. Writers never use it,
/// because writes require the `gs://` bucket. An explicitly configured location or the
/// `MINIMAL_REMOTE_CACHE_URL` env var takes precedence.
pub const DEFAULT_REMOTE_CACHE_READ_URL: &str = "https://cache.minimal.dev/";

/// Parses a remote-cache location into the [`AnyUrl`] a reader fetches from and the GCS bucket a
/// writer would use, which is `None` for an HTTPS mirror. `https://` and `http://` give a mirror,
/// and `gs://bucket[/…]` or a bare `bucket` gives the GCS bucket.
fn parse_remote_cache_url(raw: &str) -> Result<(AnyUrl, Option<String>), ConfigError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(ConfigError::InvalidRemoteCacheUrl(raw.to_string()));
    }
    if raw.starts_with("https://") || raw.starts_with("http://") {
        let url = ReqwestUrl::try_from(raw)
            .map_err(|_| ConfigError::InvalidRemoteCacheUrl(raw.to_string()))?;
        return Ok((AnyUrl::Https(url), None));
    }
    let bucket = raw.strip_prefix("gs://").unwrap_or(raw);
    let bucket = bucket.split('/').next().unwrap_or("");
    if bucket.is_empty() {
        return Err(ConfigError::InvalidRemoteCacheUrl(raw.to_string()));
    }
    let any = AnyUrl::Gcs(GcsUrl {
        bucket: format!("projects/_/buckets/{bucket}"),
        object: String::new(),
    });
    Ok((any, Some(bucket.to_string())))
}

/// How a [super::Context] treats the `attachments.dir` / `attachments.file` entries of a task it runs by
/// name.
#[derive(Debug, Clone, Default)]
pub enum TaskAttachmentPolicy {
    /// Mount the entries as declared.
    #[default]
    Ungated,
    /// Judge the entries with this gate.
    Gated(Arc<dyn crate::TaskAttachmentGate>),
}

/// Builder for [Config].
#[derive(Debug, Default, Clone)]
pub struct ConfigBuilder {
    no_cache: Option<bool>,
    no_fetch: Option<bool>,
    offline: Option<bool>,
    num_parallel_builds: Option<usize>,
    daemon_id: Option<String>,

    minimal_state_dir: Option<PathBuf>,
    minimal_cache_dir: Option<PathBuf>,
    stdlib_dir: Option<PathBuf>,
    repo_dir: Option<PathBuf>,

    vcs_manager: Option<ManagerHandle>,
    ot: Option<OpTracker>,
    remote_cache_url: Option<String>,
    task_attachment_policy: Option<TaskAttachmentPolicy>,
    box_local_links: Option<graph::LocalLinks>,
}

impl ConfigBuilder {
    /// Creates a new config builder.
    pub fn new() -> Self {
        Self::default()
    }
    /// Configures whether the local cache may be used or not.
    pub fn with_no_cache(mut self, no_cache: bool) -> Self {
        self.no_cache = Some(no_cache);
        self
    }
    /// Configures whether the remote cache may be used or not.
    pub fn with_no_fetch(mut self, no_fetch: bool) -> Self {
        self.no_fetch = Some(no_fetch);
        self
    }
    /// Configures whether minimal runs in offline mode. When set, any source or VCS cache miss is
    /// an error instead of a network call.
    ///
    /// This does not imply [Self::with_no_fetch], because the remote artifact cache is
    /// sha256-verified on hydrate. Set both to disable both.
    pub fn with_offline(mut self, offline: bool) -> Self {
        self.offline = Some(offline);
        self
    }
    /// Configures the max number of parallel builds.
    pub fn with_num_parallel_builds(mut self, num_parallel_builds: usize) -> Self {
        self.num_parallel_builds = Some(num_parallel_builds);
        self
    }
    /// Configures how a task run by name has its attachments judged (default
    /// [`TaskAttachmentPolicy::Ungated`]).
    #[must_use]
    pub fn with_task_attachment_policy(mut self, policy: TaskAttachmentPolicy) -> Self {
        self.task_attachment_policy = Some(policy);
        self
    }
    /// Configures how a context confined to a box's workspace treats a link
    /// to a directory outside the workspace or to a repository on this
    /// machine (default [`graph::LocalLinks::Refuse`], inbox#1258).
    #[must_use]
    pub fn with_box_local_links(mut self, local_links: graph::LocalLinks) -> Self {
        self.box_local_links = Some(local_links);
        self
    }
    /// Overrides the base directory for minimal state.
    pub fn with_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.minimal_state_dir = Some(dir.into());
        self
    }
    /// Overrides the base directory for minimal cache.
    pub fn with_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.minimal_cache_dir = Some(dir.into());
        self
    }
    /// Overrides loading of the standard library, getting it from the given path instead.
    pub fn with_stdlib_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.stdlib_dir = Some(dir.into());
        self
    }
    /// Use the repository rooted at the given directory, instead of inferring it from the cwd.
    pub fn with_repo_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.repo_dir = Some(dir.into());
        self
    }
    /// Use the specified vcs manager instead of initializing one from disk.
    pub fn with_vcs_manager(mut self, manager: ManagerHandle) -> Self {
        self.vcs_manager = Some(manager);
        self
    }
    /// Use the specified operation tracker instead of the root.
    pub fn with_operation_tracker(mut self, ot: OpTracker) -> Self {
        self.ot = Some(ot);
        self
    }
    /// Use the specified ID to identify this process in temp files.
    pub fn with_daemon_id(mut self, id: String) -> Self {
        self.daemon_id = Some(id);
        self
    }
    /// Override where the remote cache lives. A `gs://bucket` (or bare bucket name) uses the GCS
    /// client. An `https://…` value reads over plain unauthenticated HTTPS and is read-only,
    /// because writes require a `gs://` bucket. An HTTPS value must end in `/`. Defaults to
    /// [DEFAULT_REMOTE_CACHE_BUCKET]. The `MINIMAL_REMOTE_CACHE_URL` env var overrides the reader
    /// only.
    pub fn with_remote_cache_url(mut self, url: String) -> Self {
        self.remote_cache_url = Some(url);
        self
    }
}

impl ConfigBuilder {
    /// Constructs a config object using the given builder.
    pub fn build(self) -> Result<Config, ConfigError> {
        // The raw `Option` is kept on `Config` so `into_builder` round-trips "unconfigured" as
        // `None`.
        let configured_cache_url = self.remote_cache_url;
        let explicitly_configured = configured_cache_url.is_some();
        let remote_cache_url = configured_cache_url
            .clone()
            .unwrap_or_else(|| DEFAULT_REMOTE_CACHE_BUCKET.to_string());
        // The writer always uses the configured location's GCS bucket, which is `None` for an
        // HTTPS mirror. This also validates the configured value.
        let (_, remote_cache_write_bucket) = parse_remote_cache_url(&remote_cache_url)?;
        // Read-side precedence: the `MINIMAL_REMOTE_CACHE_URL` env override, then an explicitly
        // configured location, then the R2 mirror default.
        let env_override = std::env::var("MINIMAL_REMOTE_CACHE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let (read_raw, read_source) = match (env_override, explicitly_configured) {
            (Some(url), _) => (url, "env-override"),
            (None, true) => (remote_cache_url.clone(), "configured"),
            (None, false) => (
                DEFAULT_REMOTE_CACHE_READ_URL.to_string(),
                "default-r2-mirror",
            ),
        };
        tracing::info!(url = %read_raw, source = read_source, "remote cache read location");
        let (remote_cache_read, _) = parse_remote_cache_url(&read_raw)?;

        Ok(Config {
            no_cache: self.no_cache.unwrap_or(false),
            no_fetch: self.no_fetch.unwrap_or(false),
            offline: self.offline.unwrap_or(false),
            num_parallel_builds: self
                .num_parallel_builds
                .unwrap_or_else(common::default_parallelism),
            daemon_id: self.daemon_id,

            minimal_state_dir: self.minimal_state_dir.unwrap_or_else(|| {
                paths::minimal_state_dir()
                    .as_utf8_path()
                    .as_std_path()
                    .to_path_buf()
            }),
            minimal_cache_dir: self.minimal_cache_dir.unwrap_or_else(|| {
                paths::minimal_cache_dir()
                    .as_utf8_path()
                    .as_std_path()
                    .to_path_buf()
            }),
            stdlib_dir: self.stdlib_dir,
            repo_dir: self.repo_dir,
            vcs_manager: self.vcs_manager,
            ot: self.ot,
            remote_cache_url: configured_cache_url,
            remote_cache_read,
            remote_cache_write_bucket,
            task_attachment_policy: self.task_attachment_policy.unwrap_or_default(),
            box_local_links: self.box_local_links.unwrap_or_default(),
        })
    }
}

impl Config {
    /// Converts this config back into a builder, preserving all values.
    pub fn into_builder(self) -> ConfigBuilder {
        ConfigBuilder {
            no_cache: Some(self.no_cache),
            no_fetch: Some(self.no_fetch),
            offline: Some(self.offline),
            daemon_id: self.daemon_id,
            num_parallel_builds: Some(self.num_parallel_builds),
            minimal_state_dir: Some(self.minimal_state_dir),
            minimal_cache_dir: Some(self.minimal_cache_dir),
            stdlib_dir: self.stdlib_dir,
            repo_dir: self.repo_dir,
            vcs_manager: self.vcs_manager,
            ot: self.ot,
            remote_cache_url: self.remote_cache_url,
            task_attachment_policy: Some(self.task_attachment_policy),
            box_local_links: Some(self.box_local_links),
        }
    }
}

/// Configuration for a [super::Context].
#[derive(Debug, Clone)]
pub struct Config {
    /// Assume no entries in the local cache for build planning / orchestration purposes.
    no_cache: bool,
    /// Do not fetch any needed-but-available-remote entries from the remote cache.
    no_fetch: bool,
    /// Run in offline mode: error on source / VCS cache miss instead of attempting any network
    /// call.
    offline: bool,
    /// Maximum number of concurrent builds.
    num_parallel_builds: usize,
    /// The identifer for this process. Downstream machinery defaults to the PID if not set.
    daemon_id: Option<String>,

    /// Path to the base of the minimal state directory, typically `$XDG_STATE_DIR/minimal`.
    pub(crate) minimal_state_dir: PathBuf,
    /// Path to the base of the minimal cache directory, typically `$XDG_CACHE_DIR/minimal`.
    pub(crate) minimal_cache_dir: PathBuf,
    /// Overrides where the standard library is loaded from.
    stdlib_dir: Option<PathBuf>,
    /// Overrides the base/project/repo directory.
    repo_dir: Option<PathBuf>,

    /// Use the specified vcs manager instead of initializing one from disk.
    vcs_manager: Option<ManagerHandle>,
    /// The [OpTracker] to use instead of the root.
    pub(crate) ot: Option<OpTracker>,
    /// The raw configured cache location. `None` when nothing was configured, so
    /// [Self::into_builder] re-applies the read default instead of pinning the default bucket.
    remote_cache_url: Option<String>,
    /// The resolved location the reader fetches from, honouring the `MINIMAL_REMOTE_CACHE_URL`
    /// env override.
    remote_cache_read: AnyUrl,
    /// The GCS bucket a writer uses; `None` when the configured location is an HTTPS mirror.
    remote_cache_write_bucket: Option<String>,
    /// How a task run by name has its attachments judged.
    task_attachment_policy: TaskAttachmentPolicy,
    /// How a context confined to a box's workspace treats a link out of it.
    box_local_links: graph::LocalLinks,
}

impl Config {
    pub(crate) fn stdlib_dir_override(&self) -> Option<&Path> {
        self.stdlib_dir.as_deref()
    }
    pub(crate) fn vcs_manager_override(&self) -> Option<ManagerHandle> {
        self.vcs_manager.clone()
    }

    /// How a task run by name has its attachments judged.
    pub fn task_attachment_policy(&self) -> &TaskAttachmentPolicy {
        &self.task_attachment_policy
    }

    /// How a context confined to a box's workspace treats a link to a
    /// directory outside the workspace or to a repository on this machine.
    pub fn box_local_links(&self) -> graph::LocalLinks {
        self.box_local_links
    }

    /// Returns the path to the repo, if overridden (i.e. via '-C' argument).
    pub fn repo_dir_override(&self) -> Option<&Path> {
        self.repo_dir.as_deref()
    }

    /// Returns true if objects should be used from the local cache instead of fetched/rebuilt.
    pub fn use_local_cache(&self) -> bool {
        !self.no_cache
    }
    /// Returns true if objects should be downloaded from the remote cache instead of built.
    /// Gated only on `no_fetch`: offline mode does not disable the sha256-verified artifact cache.
    pub fn use_remote_cache(&self) -> bool {
        !self.no_fetch
    }
    /// Returns true if minimal is running in offline mode. When true, source-tarball
    /// and VCS cache misses surface as errors rather than silent network fetches.
    pub fn is_offline(&self) -> bool {
        self.offline
    }
    /// Returns the maximum number of parallel builds that may take place at once.
    pub fn num_parallel_builds(&self) -> usize {
        self.num_parallel_builds
    }
    /// The resolved location the remote-cache reader fetches artifacts from, a GCS bucket or an
    /// HTTPS mirror. Honours the `MINIMAL_REMOTE_CACHE_URL` env override.
    pub fn remote_cache_url(&self) -> AnyUrl {
        self.remote_cache_read.clone()
    }
    /// The GCS bucket the remote-cache writer uploads to; `None` when the configured location is
    /// an HTTPS read mirror.
    pub fn remote_cache_write_bucket(&self) -> Option<&str> {
        self.remote_cache_write_bucket.as_deref()
    }

    pub(crate) fn built_cache_dir(&self) -> PathBuf {
        self.minimal_cache_dir.join("built")
    }
    pub(crate) fn downloads_dir(&self) -> PathBuf {
        self.minimal_cache_dir.join("downloads")
    }
    pub(crate) fn builds_base_dir(&self) -> PathBuf {
        self.minimal_state_dir.join("sandboxes")
    }
    pub(crate) fn state_base_dir(&self) -> PathBuf {
        self.minimal_state_dir.join("state")
    }
    pub(crate) fn task_base_dir(&self) -> PathBuf {
        self.minimal_state_dir.join("tasks")
    }
    pub(crate) fn vcs_dir(&self) -> PathBuf {
        self.minimal_cache_dir.join("vcs")
    }
    pub(crate) fn index_dir(&self) -> PathBuf {
        self.minimal_cache_dir.join("idx")
    }
    pub(crate) fn stdlib_dir(&self) -> PathBuf {
        self.minimal_cache_dir.join("stdlib")
    }
    pub(crate) fn layer_cache_dir(&self) -> PathBuf {
        self.minimal_cache_dir.join("lc")
    }

    pub(crate) fn daemon_id(&self) -> Option<String> {
        self.daemon_id.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bare_bucket_is_gcs() {
        let (url, wb) = parse_remote_cache_url("my-bucket").unwrap();
        assert!(matches!(url, AnyUrl::Gcs(ref g) if g.bucket == "projects/_/buckets/my-bucket"));
        assert_eq!(wb.as_deref(), Some("my-bucket"));
    }

    #[test]
    fn parse_gs_scheme_is_gcs() {
        let (url, wb) = parse_remote_cache_url("gs://b/ignored/path").unwrap();
        assert!(matches!(url, AnyUrl::Gcs(ref g) if g.bucket == "projects/_/buckets/b"));
        assert_eq!(wb.as_deref(), Some("b"));
    }

    #[test]
    fn parse_https_is_mirror_with_no_write_bucket() {
        let (url, wb) = parse_remote_cache_url("https://cache.example.com/").unwrap();
        assert!(matches!(url, AnyUrl::Https(_)));
        assert_eq!(wb, None);
    }

    #[test]
    fn parse_rejects_empty_and_bad_url() {
        for bad in ["", "   ", "https://"] {
            assert!(
                matches!(
                    parse_remote_cache_url(bad).unwrap_err(),
                    ConfigError::InvalidRemoteCacheUrl(_)
                ),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn default_config_writer_uses_default_bucket() {
        // The write bucket is derived from the configured value, not the env override.
        let cfg = ConfigBuilder::new().build().unwrap();
        assert_eq!(
            cfg.remote_cache_write_bucket(),
            Some(DEFAULT_REMOTE_CACHE_BUCKET)
        );
    }

    #[test]
    fn default_reader_is_the_r2_mirror_writer_stays_gcs() {
        let cfg = ConfigBuilder::new().build().unwrap();
        assert_eq!(
            cfg.remote_cache_write_bucket(),
            Some(DEFAULT_REMOTE_CACHE_BUCKET)
        );
        if std::env::var("MINIMAL_REMOTE_CACHE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_none()
        {
            assert!(
                matches!(cfg.remote_cache_url(), AnyUrl::Https(_)),
                "unconfigured reader should default to the R2 mirror"
            );
        }
    }

    #[test]
    fn round_trip_through_into_builder_preserves_read_default() {
        if std::env::var("MINIMAL_REMOTE_CACHE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_some()
        {
            return;
        }
        let fresh = ConfigBuilder::new().build().unwrap();
        assert!(matches!(fresh.remote_cache_url(), AnyUrl::Https(_)));
        let round_tripped = fresh.into_builder().build().unwrap();
        assert!(
            matches!(round_tripped.remote_cache_url(), AnyUrl::Https(_)),
            "round-tripped config should still read from the R2 mirror"
        );
        assert_eq!(
            round_tripped.remote_cache_write_bucket(),
            Some(DEFAULT_REMOTE_CACHE_BUCKET)
        );
    }

    #[test]
    fn round_trip_through_into_builder_preserves_explicit_url() {
        let round_tripped = ConfigBuilder::new()
            .with_remote_cache_url("gs://my-bucket".into())
            .build()
            .unwrap()
            .into_builder()
            .build()
            .unwrap();
        assert_eq!(round_tripped.remote_cache_write_bucket(), Some("my-bucket"));
        // A non-empty MINIMAL_REMOTE_CACHE_URL would override the reader.
        if std::env::var("MINIMAL_REMOTE_CACHE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_none()
        {
            assert!(
                matches!(
                    round_tripped.remote_cache_url(),
                    AnyUrl::Gcs(g) if g.bucket == "projects/_/buckets/my-bucket"
                ),
                "an explicitly configured reader must survive the round-trip"
            );
        }
    }

    #[test]
    fn builder_gs_value_sets_reader_and_writer() {
        let cfg = ConfigBuilder::new()
            .with_remote_cache_url("gs://my-bucket".into())
            .build()
            .unwrap();
        assert_eq!(cfg.remote_cache_write_bucket(), Some("my-bucket"));
        // A non-empty MINIMAL_REMOTE_CACHE_URL would override the reader.
        if std::env::var("MINIMAL_REMOTE_CACHE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_none()
        {
            assert!(matches!(
                cfg.remote_cache_url(),
                AnyUrl::Gcs(g) if g.bucket == "projects/_/buckets/my-bucket"
            ));
        }
    }

    #[test]
    fn builder_https_value_is_read_only() {
        let cfg = ConfigBuilder::new()
            .with_remote_cache_url("https://cache.example.com/".into())
            .build()
            .unwrap();
        assert_eq!(cfg.remote_cache_write_bucket(), None);
    }

    #[test]
    fn builder_rejects_empty() {
        let err = ConfigBuilder::new()
            .with_remote_cache_url(String::new())
            .build()
            .unwrap_err();
        assert!(matches!(err, ConfigError::InvalidRemoteCacheUrl(_)));
    }
}
