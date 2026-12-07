//! Implements `minimal check` logic - for linting Minimal configuration including
//! `minimal.toml`, packages, profiles, and harnesses.
//!
//! Run checkers using [`run_checks`].

#![allow(clippy::result_large_err)]

use anyhow::anyhow;
use futures::stream::FuturesUnordered;
use graph::{BuildSpecRef, Graph};
use lcache::{Cache, CacheErr, LocalDir};
use object::{Object, ObjectSymbol};
use op::{Options, Runnable, StandaloneTest};
use ot::{OpTracker, Operation};
use regex::Regex;
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt;
use std::fmt::Display;
use std::future::Future;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use tokio::sync::{RwLock, RwLockReadGuard, Semaphore};
use tokio_util::sync::CancellationToken;

/// A shared buffer that implements [`tokio::io::AsyncWrite`], allowing captured
/// output to be retrieved after the writer is consumed.
#[derive(Clone)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    fn into_string(self) -> String {
        let buf = match Arc::try_unwrap(self.0) {
            Ok(mutex) => mutex.into_inner().unwrap(),
            Err(arc) => arc.lock().unwrap().clone(),
        };
        String::from_utf8_lossy(&buf).into_owned()
    }
}

impl tokio::io::AsyncWrite for SharedBuf {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.0.lock().unwrap().extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

mod naming;
mod outputs;
mod poll_timing;
mod sources;
mod stack;

use outputs::{MissingRuntimeDeps, OutputTypesValid, OutputsFreeOfDetbuild};

/// The errors possible when running checkers.
#[derive(Debug)]
pub enum Error {
    IO(&'static str, PathBuf, std::io::Error),
    Graph(Box<graph::Error>),
    /// The caller cancelled the run via [`CheckCtx`]'s token; the check stopped
    /// at its last cancellation point and its results are incomplete.
    Cancelled,
    Other(anyhow::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::IO(ctx, path, e) => {
                write!(f, "{} I/O error at path {}: {}", ctx, path.display(), e)
            }
            Error::Graph(e) => write!(f, "graph: {:?}", e),
            Error::Cancelled => write!(f, "cancelled"),
            // alternate: the whole chain, so a cache read that failed says why
            Error::Other(e) => write!(f, "{:#}", e),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::IO(_, _, e) => Some(e),
            Error::Graph(_e) => None,
            Error::Cancelled => None,
            Error::Other(_e) => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum CheckVerdict {
    Fail,
    Fixed,
    Skip,
    Pass,
}

impl Display for CheckVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckVerdict::Fail => write!(f, "Fail"),
            CheckVerdict::Fixed => write!(f, "Fixed"),
            CheckVerdict::Skip => write!(f, "Skip"),
            CheckVerdict::Pass => write!(f, "Pass"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub check: Cow<'static, str>,
    pub verdict: CheckVerdict,
    pub err: Vec<String>,
}

impl CheckResult {
    pub(crate) fn parse_failure(msg: String) -> Self {
        CheckResult {
            check: "parse".into(),
            verdict: CheckVerdict::Fail,
            err: vec![msg],
        }
    }

    pub(crate) fn stack_name_skip() -> Self {
        CheckResult {
            check: "stack name matches dir".into(),
            verdict: CheckVerdict::Skip,
            err: vec![],
        }
    }
    pub(crate) fn stack_name_pass() -> Self {
        CheckResult {
            check: "stack name matches dir".into(),
            verdict: CheckVerdict::Pass,
            err: vec![],
        }
    }
    pub(crate) fn stack_name_fail(msg: String) -> Self {
        CheckResult {
            check: "stack name matches dir".into(),
            verdict: CheckVerdict::Fail,
            err: vec![msg],
        }
    }

    pub(crate) fn stack_regexes_skip() -> Self {
        CheckResult {
            check: "project_matchers regexes".into(),
            verdict: CheckVerdict::Skip,
            err: vec![],
        }
    }
    pub(crate) fn stack_regexes_pass() -> Self {
        CheckResult {
            check: "project_matchers regexes".into(),
            verdict: CheckVerdict::Pass,
            err: vec![],
        }
    }
    pub(crate) fn stack_regexes_fail(msg: String) -> Self {
        CheckResult {
            check: "project_matchers regexes".into(),
            verdict: CheckVerdict::Fail,
            err: vec![msg],
        }
    }

    pub(crate) fn stack_predicates_skip() -> Self {
        CheckResult {
            check: "project_matchers predicates".into(),
            verdict: CheckVerdict::Skip,
            err: vec![],
        }
    }
    pub(crate) fn stack_predicates_pass() -> Self {
        CheckResult {
            check: "project_matchers predicates".into(),
            verdict: CheckVerdict::Pass,
            err: vec![],
        }
    }
    pub(crate) fn stack_predicates_fail(msg: String) -> Self {
        CheckResult {
            check: "project_matchers predicates".into(),
            verdict: CheckVerdict::Fail,
            err: vec![msg],
        }
    }
}

/// The specific object check results are about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckObj {
    Package(String),
    Stack(String),
}

impl Display for CheckObj {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckObj::Package(n) => write!(f, "package: {}", n),
            CheckObj::Stack(n) => write!(f, "stack: {}", n),
        }
    }
}

/// A future that resolves to a heading (e.g. "package: foo") and check results.
pub type CheckFuture =
    std::pin::Pin<Box<dyn Future<Output = (CheckObj, Result<Vec<CheckResult>, Error>)> + Send>>;

/// Shared, single-flighted cache for expensive computations during checks.
#[derive(Clone)]
pub struct CheckCache {
    /// Cache for [`common::match_files_for_glob_no_follow`] results, keyed by `(dir, glob)`.
    glob_cache: moka::sync::Cache<(PathBuf, String), Arc<Vec<PathBuf>>>,
    /// Cache for library symbol sets, keyed by `(BuildSpecRef, lib_path)`.
    symbols_cache: moka::sync::Cache<(BuildSpecRef, PathBuf), Arc<HashSet<String>>>,
}

impl CheckCache {
    fn new() -> Self {
        Self {
            glob_cache: moka::sync::Cache::new(1536),
            symbols_cache: moka::sync::Cache::new(96),
        }
    }

    /// Single-flighted, cached wrapper around [`common::match_files_for_glob_no_follow`].
    /// The walk does not descend into a symlinked directory, so a loop in a
    /// build's output (`a -> .`) ends and each file is matched once. Collecting
    /// a build's outputs copies files by their real paths and a symlinked
    /// directory as a link, so every file in a cached build is at a path this
    /// walk reaches.
    pub fn match_files_for_glob(&self, dir: &Path, glob: &str) -> Result<Arc<Vec<PathBuf>>, Error> {
        self.glob_cache
            .try_get_with((dir.to_path_buf(), glob.to_string()), || {
                common::match_files_for_glob_no_follow(dir, glob).map(Arc::new)
            })
            .map_err(|e| Error::Other(anyhow!("{e}")))
    }

    /// Single-flighted, cached lookup of the exported/dynamic symbols in a library.
    pub fn lib_symbols(
        &self,
        bsr: BuildSpecRef,
        dep_path: &Path,
        lib_path: &Path,
    ) -> Result<Arc<HashSet<String>>, Arc<anyhow::Error>> {
        self.symbols_cache.try_get_with(
            (bsr, lib_path.to_path_buf()),
            || -> Result<Arc<HashSet<String>>, anyhow::Error> {
                let full_path = dep_path.join(lib_path);
                let data = open_output(&full_path)
                    .map_err(|e| anyhow!("reading library {}: {e}", full_path.display()))?;
                let elf = object::File::parse(&data)
                    .map_err(|e| anyhow!("parsing {}: {e}", full_path.display()))?;

                // `exports()` is a lazy iterator that reports per-export parse
                // errors as items, and it re-parses the export tables on every
                // call, so collect once. A dropped export would surface as a
                // bogus "missing symbol" against every dependent of this
                // library, so a bad entry fails the whole lookup instead.
                let exports = elf
                    .exports()
                    .and_then(|exports| exports.collect::<Result<Vec<_>, _>>())
                    .map_err(|e| anyhow!("reading exports of {}: {e}", full_path.display()))?;
                // `name()` is a name-or-ordinal: exporting by ordinal is a PE
                // concept, and such an export carries no name for a dependent
                // to link against, so it is not a symbol we can record.
                let export_names: Vec<&[u8]> = exports
                    .iter()
                    .filter_map(|e| e.name().into_name())
                    .collect();

                let likely_glibc_stub_lib = export_names.iter().any(|name| {
                    name.ends_with(b"__libpthread_version_placeholder")
                        || name.ends_with(b"__libdl_version_placeholder")
                        || name.ends_with(b"__librt_version_placeholder")
                        || name.ends_with(b"__libresolv_version_placeholder")
                });

                let mut symbols: HashSet<String> = HashSet::new();
                for name in &export_names {
                    let name = String::from_utf8(name.to_vec()).map_err(|e| {
                        anyhow!("non-UTF-8 export name in {}: {e}", full_path.display())
                    })?;
                    symbols.insert(name);
                }
                for s in elf.dynamic_symbols() {
                    let name = s.name().map_err(|e| {
                        anyhow!("reading dynamic symbol of {}: {e}", full_path.display())
                    })?;
                    symbols.insert(name.to_string());
                }

                if likely_glibc_stub_lib {
                    let libc_path = dep_path.join("usr/lib/libc.so.6");
                    let data = open_output(&libc_path)
                        .map_err(|e| anyhow!("reading libc {}: {e}", libc_path.display()))?;
                    let libc = object::File::parse(&data)
                        .map_err(|e| anyhow!("parsing {}: {e}", libc_path.display()))?;
                    for s in libc.dynamic_symbols() {
                        let name = s.name().map_err(|e| {
                            anyhow!("reading dynamic symbol of {}: {e}", libc_path.display())
                        })?;
                        symbols.insert(name.to_string());
                    }
                }

                Ok(Arc::new(symbols))
            },
        )
    }
}

/// Open an artifact file for `object`'s parsers, which read only the ranges
/// they need (the header and the tables they walk) through the cache.
/// `fs::read` pulled in every byte: a full-catalog check sweep reads every
/// artifact of every package on both arches, which on a host with a cold page
/// cache made the sweep disk-bound (build-servers#210: 4x slower per package
/// than warm, and >90% of check time spent waiting).
///
/// Not `mmap`: these files are hardlinked into build sandboxes, and a build
/// writing through such a link (`cp` or `>` onto it) truncates the shared
/// inode, which turns a mapped read past the new end into SIGBUS for the whole
/// process. A read past the end here is a short read and a parse error for
/// that one file. On a cold sweep of 39 GiB of artifacts (20 threads): read
/// whole 112–123 s / 19 GiB from disk; mmap with MADV_RANDOM 25–26 s /
/// 1.8 GiB; this 24–27 s / 2.0 GiB, and warm 0.6 s against mmap's 3 s.
pub(crate) fn open_output(path: &Path) -> std::io::Result<object::read::ReadCache<std::fs::File>> {
    let f = std::fs::File::open(path)?;
    // The parsers jump between the header and a few tables; default readahead
    // pulls in a window behind every read (cold: 39 s / 2.4 GiB without this).
    // Advisory, so a refusal is ignored.
    #[cfg(target_os = "linux")]
    let _ = nix::fcntl::posix_fadvise(&f, 0, 0, nix::fcntl::PosixFadviseAdvice::POSIX_FADV_RANDOM);
    Ok(object::read::ReadCache::new(f))
}

/// Parameters that remain constant across all checkers within a single
/// [`run_checks`] invocation.
#[derive(Clone)]
pub struct CheckCtx {
    pub filter_names: Vec<String>,
    pub skip_checkers: Vec<String>,
    pub fix: bool,

    pub graph: Option<Arc<RwLock<Graph>>>,
    pub stdlib_dir: PathBuf,
    pub cache: Cache<LocalDir>,
    pub ot: Option<OpTracker>,
    pub daemon_id: Option<String>,

    /// Fires when the caller wants the run to stop.
    ///
    /// Checkers observe this at coarse-grained points - between checkers, per
    /// output file, per test - and give up with [`Error::Cancelled`] rather
    /// than running to completion. It also reaches the sandbox running
    /// standalone tests, so a cancelled run doesn't leave test processes
    /// behind. Individual blocking steps (a Nickel typecheck, an ELF parse)
    /// are not interruptible, so cancellation is prompt, not instant.
    pub cancel: CancellationToken,

    /// Limits the number of concurrent package/harness/profile checks.
    semaphore: Arc<Semaphore>,
    pub check_cache: Arc<CheckCache>,
}

impl CheckCtx {
    // Left positional: a params type would exist only to feed this constructor
    // (each field is copied straight into `Self`), so it is pure ceremony.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        filter_names: Vec<String>,
        skip_checkers: Vec<String>,
        fix: bool,
        graph: Option<Arc<RwLock<Graph>>>,
        stdlib_dir: PathBuf,
        cache: Cache<LocalDir>,
        ot: Option<OpTracker>,
        daemon_id: Option<String>,
    ) -> Self {
        Self {
            filter_names,
            skip_checkers,
            fix,
            graph,
            stdlib_dir,
            cache,
            ot,
            daemon_id,
            cancel: CancellationToken::new(),
            semaphore: Arc::new(Semaphore::new(20)),
            check_cache: Arc::new(CheckCache::new()),
        }
    }

    /// Returns this context with `cancel` as its cancellation token, replacing
    /// the never-cancelled one [`CheckCtx::new`] installs.
    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// `Err(Error::Cancelled)` once the caller has cancelled the run.
    fn bail_if_cancelled(&self) -> Result<(), Error> {
        bail_if_cancelled(&self.cancel)
    }
}

/// `Err(Error::Cancelled)` once `cancel` has fired.
///
/// For the checkers that hand their token to a blocking closure rather than
/// carrying the whole [`CheckCtx`] in.
pub(crate) fn bail_if_cancelled(cancel: &CancellationToken) -> Result<(), Error> {
    match cancel.is_cancelled() {
        true => Err(Error::Cancelled),
        false => Ok(()),
    }
}

/// Runs checkers, returning a [`FuturesUnordered`] that yields results as each check completes.
///
/// If `None` is given for a `packages_dir`, `profiles_dir`, or `stacks_dir`, the corresponding
/// class of checkers are skipped.
#[tracing::instrument(skip_all, err)]
pub fn run_checks(
    packages_dir: Option<PathBuf>,
    stacks_dir: Option<PathBuf>,
    ctx: CheckCtx,
) -> Result<FuturesUnordered<CheckFuture>, Error> {
    let results = if let Some(packages_dir) = packages_dir {
        package_check_futures(packages_dir, ctx.clone())?
    } else {
        vec![]
    };

    let stack_results = if let Some(stacks_dir) = stacks_dir {
        stack_check_futures(stacks_dir, ctx)?
    } else {
        vec![]
    };

    Ok(results
        .into_iter()
        .chain(stack_results)
        .collect::<FuturesUnordered<_>>())
}

/// The layer directory holding `dir`, a layer's `packages` or `stacks`
/// directory. Checks that evaluate Nickel themselves confine it to this
/// layer, as [decode] does when it loads the layer.
pub(crate) fn layer_dir_of(dir: &Path) -> PathBuf {
    match dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => dir.join(".."),
    }
}

#[tracing::instrument(skip_all, err)]
fn package_check_futures(packages_dir: PathBuf, ctx: CheckCtx) -> Result<Vec<CheckFuture>, Error> {
    let layer_dir = layer_dir_of(&packages_dir);
    let package_dirs: Vec<_> = match decode::build_decls_in_dir(&packages_dir) {
        Ok(i) => i,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(Error::IO("reading package dirs", packages_dir.clone(), e)),
    }
    .into_iter()
    .map(|fpath| {
        let dir = fpath.parent().ok_or_else(|| {
            Error::Other(anyhow!(
                "package declaration has no parent directory: {}",
                fpath.display()
            ))
        })?;
        let pkg = dir
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                Error::Other(anyhow!(
                    "package directory name is not valid UTF-8: {}",
                    dir.display()
                ))
            })?
            .to_string();
        Ok((pkg, dir.to_path_buf()))
    })
    .collect::<Result<Vec<_>, Error>>()?
    // Filter based on any given filter names
    .into_iter()
    .filter(|(pkg, _)| ctx.filter_names.is_empty() || ctx.filter_names.contains(pkg))
    .collect();

    Ok(package_dirs
        .into_iter()
        .map::<CheckFuture, _>(move |(pkg, dir)| {
            let ctx = ctx.clone();
            let layer_dir = layer_dir.clone();
            Box::pin(async move {
                let _permit = tokio::select! {
                    biased;
                    // Checks still queued behind the semaphore give up without
                    // waiting their turn.
                    _ = ctx.cancel.cancelled() => {
                        return (CheckObj::Package(pkg), Err(Error::Cancelled));
                    }
                    permit = ctx.semaphore.clone().acquire_owned() => permit.unwrap(),
                };
                let result = check_package(pkg.clone(), dir, layer_dir, ctx).await;
                (CheckObj::Package(pkg), result)
            })
        })
        .collect::<Vec<_>>())
}

#[tracing::instrument(skip_all, err)]
fn stack_check_futures(stacks_dir: PathBuf, ctx: CheckCtx) -> Result<Vec<CheckFuture>, Error> {
    let dirs: Vec<String> = match std::fs::read_dir(&stacks_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(Error::IO("reading stack dirs", stacks_dir.clone(), e)),
        Ok(dirs) => dirs
            .map(|e| {
                let e = e?;
                Ok(e.file_type()?.is_dir().then(|| e.file_name()))
            })
            .collect::<Result<Vec<_>, std::io::Error>>()
            .map_err(|e| Error::IO("listing stack", stacks_dir.clone(), e))?
            .into_iter()
            .flatten()
            .map(|dir| {
                dir.into_string().map_err(|dir| {
                    Error::Other(anyhow!(
                        "stack directory name is not valid UTF-8: {}",
                        dir.to_string_lossy()
                    ))
                })
            })
            .collect::<Result<Vec<String>, Error>>()?
            // Filter based on any given filter names
            .into_iter()
            .filter(|n| ctx.filter_names.is_empty() || ctx.filter_names.contains(n))
            .collect(),
    };

    Ok(dirs
        .into_iter()
        .map::<CheckFuture, _>(move |pd| {
            let ctx = ctx.clone();
            let stacks_dir = stacks_dir.clone();

            Box::pin(async move {
                let name = pd;
                let _permit = tokio::select! {
                    biased;
                    _ = ctx.cancel.cancelled() => {
                        return (CheckObj::Stack(name), Err(Error::Cancelled));
                    }
                    permit = ctx.semaphore.acquire() => permit.unwrap(),
                };
                (
                    CheckObj::Stack(name.clone()),
                    stack::check_stack(name, &ctx, stacks_dir).await,
                )
            })
        })
        .collect())
}

/// Runs every checker over one package, under a `check_package` span.
///
/// That span carries, besides `pkg`, fields saying which checker took the
/// time and whether it was computing or blocked; [`poll_timing`] says what
/// each number means. They are recorded here, after
/// [`check_package_measured`] has returned and after the error event of a
/// failing package. A fmt layer (`mip`'s) prints a span's fields as they
/// stand when an event is written, so that error line still reads
/// `check_package{pkg=..}: check: error=..`; an exporter that reads the span
/// when it closes (tracing-opentelemetry) gets every field.
async fn check_package(
    pkg: String,
    package_dir: PathBuf,
    layer_dir: PathBuf,
    ctx: CheckCtx,
) -> Result<Vec<CheckResult>, Error> {
    use tracing::Instrument as _;
    use tracing::field::Empty;
    let span = tracing::info_span!(
        "check_package",
        pkg = %pkg,
        checkers = Empty,
        checkers_poll_ms = Empty,
        checkers_cpu_ms = Empty,
        checker_top = Empty,
        checker_top_poll_ms = Empty,
        checker_top_cpu_ms = Empty,
        file_checkers = Empty,
        file_checkers_ms = Empty,
        file_checkers_cpu_ms = Empty,
        offloaded = Empty,
        offloaded_ms = Empty,
        offloaded_cpu_ms = Empty,
    );
    // Asked of this span itself: inside a disabled span, `Span::current()` is
    // the caller's.
    let measure = !span.is_disabled();
    let mut timings = poll_timing::PackageTimings::default();
    let result = check_package_measured(pkg, package_dir, layer_dir, ctx, measure, &mut timings)
        .instrument(span.clone())
        .await;
    if let Err(e) = &result {
        // The event `#[instrument(err)]` would emit, in the span.
        span.in_scope(|| tracing::error!(error = %e));
    }
    timings.record(&span);
    result
}

/// The checks behind [`check_package`], run in its span. Measures only when
/// `measure` is set, leaving what it measured in `timings`.
async fn check_package_measured(
    pkg: String,
    package_dir: PathBuf,
    layer_dir: PathBuf,
    ctx: CheckCtx,
    measure: bool,
    timings: &mut poll_timing::PackageTimings,
) -> Result<Vec<CheckResult>, Error> {
    let check_op = OpTracker::new_with_root(&ctx.ot).with_op(Operation::Check {
        kind: ot::CheckKind::CheckPackages,
        name: pkg.clone(),
    });

    let mut out = Vec::new();

    if let Some(ref graph) = ctx.graph {
        let graph = graph.clone();
        // Run all graph-based checkers concurrently. Errors are converted
        // to String at the boundary so the results are Send. Each checker is
        // wrapped in `poll_timed`, which forwards its polls and output
        // unchanged and, when this span is recorded, measures them.
        macro_rules! run_checker {
            ($checker:expr) => {
                async {
                    let checker = $checker;
                    let name = poll_timing::checker_name(&checker);
                    let (result, timing) = poll_timing::poll_timed(measure, async {
                        checker
                            .check(
                                &ctx,
                                pkg.clone(),
                                package_dir.as_ref(),
                                graph.read().await,
                                Some(check_op.clone()),
                            )
                            .await
                            .map_err(|e| format!("{e}"))
                    })
                    .await;
                    (name, result, timing)
                }
            };
        }

        // These all run on one thread: `join!` polls them in turn, and a
        // caller that drives `run_checks`' stream from one task (as
        // build-servers' res-server does) polls every in-flight package's
        // checkers on that same thread. So while one checker is inside a poll,
        // no checker of any in-flight package makes progress. A checker that
        // does synchronous work inline (file I/O, ELF parsing, a lock it may
        // wait on) stalls them all for as long as that work takes;
        // `block_in_place` stalls them too. Hand such work to
        // `poll_timing::spawn_blocking`, as `OutputTypesValid`,
        // `MissingRuntimeDeps` and `OutputsFreeOfDetbuild` do, which also
        // times it. The `checkers` and `offloaded` fields of this span show
        // which checker held the thread, whether it was computing or blocked,
        // and what it handed away (see [`poll_timing`]).

        let (r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12) = tokio::join!(
            run_checker!(naming::SpecNameMatchesDir),
            run_checker!(naming::SpecNameValid),
            run_checker!(naming::CycleBreakerNaming),
            run_checker!(naming::OutputNaming),
            run_checker!(naming::EnumerateBins),
            run_checker!(OutputTypesValid),
            run_checker!(MissingRuntimeDeps),
            run_checker!(OutputsFreeOfDetbuild),
            run_checker!(BuildScriptIsExecutable),
            run_checker!(BuildScriptDisallowedPatterns),
            run_checker!(StandaloneTestCheck),
            run_checker!(sources::SourceUrlsValid),
        );
        let results = [r1, r2, r3, r4, r5, r6, r7, r8, r9, r10, r11, r12];
        // Kept before any early return below, so a package whose check fails
        // still says where its time went.
        timings.graph = Some(results.iter().map(|(name, _, t)| (*name, *t)).collect());
        for (_, r, _) in results {
            // Checked first: a checker that was interrupted mid-flight reports
            // whatever it tripped over on the way out, which isn't the useful
            // error to hand back.
            ctx.bail_if_cancelled()?;
            out.push(r.map_err(|e| Error::Other(anyhow!(e)))?);
        }
    }

    // Run file-based checkers in a separate thread as they're computation-heavy
    let file_based_results = {
        let ctx = ctx.clone();
        let pkg = pkg.clone();
        let span = tracing::Span::current();
        let check_op = check_op.clone();

        let (file_timings, file_based_results) = tokio::task::spawn_blocking(move || {
            let _enter = span.enter();
            let file_based = file_based_checkers(layer_dir);

            let mut results = Vec::new();
            let mut ran = Vec::with_capacity(file_based.len());
            let mut failure = None;
            for (name, mut c) in file_based {
                // Only observable between checkers: the blocking pool can't
                // interrupt one mid-run, and `ParseCheck`'s typecheck is the
                // slowest thing here. The partial results are dropped by the
                // `bail_if_cancelled` below.
                if ctx.cancel.is_cancelled() {
                    break;
                }
                let (check_result, timing) = poll_timing::time_blocking(measure, || {
                    c.as_mut()
                        .check(&ctx, &pkg, &package_dir, Some(check_op.clone()))
                });
                ran.push((name, timing));
                match check_result {
                    Ok(r) => results.push(r),
                    Err(e) => {
                        failure = Some(format!("{:?}", e));
                        break;
                    }
                }
            }
            // Returned whether or not a checker failed, so a failing package
            // still says where its time went.
            (ran, failure.map_or(Ok(results), Err))
        })
        .await
        .map_err(|s| Error::Other(anyhow::Error::from(s)))?;
        timings.file = Some(file_timings);
        file_based_results.map_err(|e| Error::Other(anyhow!(e)))?
    };

    ctx.bail_if_cancelled()?;
    out.extend(file_based_results);

    check_op.set_done();

    Ok(out)
}

/// The file-based checkers, each with its name in the span fields, in the
/// order they run.
fn file_based_checkers(layer_dir: PathBuf) -> [(&'static str, Box<dyn FileBasedChecker>); 4] {
    fn named<C: FileBasedChecker + 'static>(c: C) -> (&'static str, Box<dyn FileBasedChecker>) {
        (poll_timing::checker_name(&c), Box::new(c))
    }
    [
        named(ParseCheck { layer_dir }),
        named(ImportLineCheck),
        named(ImportsCheck),
        named(FmtCheck),
    ]
}

/// A checker which checks a package by looking at its files. These checkers
/// are run serially.
pub(crate) trait FileBasedChecker: Send {
    fn check(
        &mut self,
        ctx: &CheckCtx,
        pkg: &str,
        pkg_dir: &Path,
        ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error>;
}

/// A checker which checks a package by looking at its representation in the graph.
/// These checkers are run in parallel.
pub(crate) trait GraphBasedChecker {
    async fn check(
        self,
        ctx: &CheckCtx,
        pkg: String,
        package_dir: &Path,
        graph: RwLockReadGuard<'_, Graph>,
        ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error>;
}

/// A [FileBasedChecker] that check the build.ncl file parses.
///
/// It evaluates the package with a Nickel program of its own, confined to
/// `layer_dir` and the minimal library the way [decode] confines a layer it
/// loads: no file outside them is read, and a refusal names the file, never
/// its content.
struct ParseCheck {
    layer_dir: PathBuf,
}

impl FileBasedChecker for ParseCheck {
    fn check(
        &mut self,
        ctx: &CheckCtx,
        _pkg: &str,
        pkg_dir: &Path,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        if ctx.skip_checkers.contains(&"parse".to_string()) {
            return Ok(CheckResult {
                check: "parse".into(),
                verdict: CheckVerdict::Skip,
                err: vec![],
            });
        }
        // Fast path: if the graph was constructed, everything must have parsed and typechecked.
        if ctx.graph.is_some() {
            return Ok(CheckResult {
                check: "parse".into(),
                verdict: CheckVerdict::Pass,
                err: vec![],
            });
        }

        use nickel_lang_core::error::report::report_as_str;
        use nickel_lang_core::eval::value::{NickelValue, RecordData};
        use nickel_lang_core::identifier::{Ident, LocIdent};
        use nickel_lang_core::program::{BuilderError, ProgramBuilder};
        use nickel_lang_core::{error::NullReporter, eval::cache::CacheImpl, program::Program};

        let target_val = NickelValue::record_posless(RecordData::with_field_values([
            (
                LocIdent::new("os"),
                NickelValue::enum_tag_posless(LocIdent::new("Linux")),
            ),
            (
                LocIdent::new("arch"),
                NickelValue::enum_tag_posless(LocIdent::new("Amd64")),
            ),
        ]));
        let injected = NickelValue::record_posless(RecordData::with_field_values([
            (LocIdent::new("target"), target_val),
            (
                LocIdent::new("args"),
                NickelValue::record_posless(RecordData::default()),
            ),
        ]));

        let build_ncl_path = pkg_dir.join("build.ncl");
        let build_ncl = build_ncl_path.to_str().ok_or_else(|| {
            Error::Other(anyhow!(
                "package build file path is not valid UTF-8: {}",
                build_ncl_path.display()
            ))
        })?;

        // Refuse an import that leaves the layer before Nickel reads anything,
        // and check every file it read once it has (see [decode::Confinement]).
        let confinement = match decode::Confinement::new(
            &self.layer_dir,
            std::slice::from_ref(&build_ncl_path),
            &ctx.stdlib_dir,
        ) {
            Ok(confinement) => confinement,
            Err(e) => return Ok(CheckResult::parse_failure(e.to_string())),
        };
        let confine = |program: &Program<CacheImpl>| {
            confinement
                .check_files_read(&program.files())
                .map_err(|e| CheckResult::parse_failure(e.to_string()))
        };
        let program_res: Result<Program<CacheImpl>, _> = ProgramBuilder::new()
            .add_source(
                std::io::Cursor::new(format!("import \"{build_ncl}\"")),
                "toplevel",
            )
            .add_import_paths([ctx.stdlib_dir.as_path()].iter())
            .extend_initial_env(vec![(Ident::new("__minimal_injected_config"), injected)])
            .with_reporter(NullReporter {})
            .with_trace(std::io::stderr())
            .build();

        let mut program: Program<CacheImpl> = match program_res {
            Ok(p) => p,
            Err(e) => {
                let msg = match e {
                    BuilderError::NoInputs => unreachable!(),
                    BuilderError::Io { path, error } => match path {
                        Some(p) => format!("{}: {}", p.display(), error),
                        None => format!("{}", error),
                    },
                };
                return Ok(CheckResult {
                    check: "parse".into(),
                    verdict: CheckVerdict::Fail,
                    err: vec![msg],
                });
            }
        };

        if let Err(e) = program.typecheck(nickel_lang_core::typecheck::TypecheckMode::Walk) {
            if let Err(refused) = confine(&program) {
                return Ok(refused);
            }
            return Ok(CheckResult {
                check: "parse".into(),
                verdict: CheckVerdict::Fail,
                err: vec![report_as_str(
                    &mut program.files(),
                    e,
                    nickel_lang_core::error::report::ColorOpt::Never,
                )],
            });
        }
        if let Err(e) = program.compile() {
            if let Err(refused) = confine(&program) {
                return Ok(refused);
            }
            return Ok(CheckResult {
                check: "parse".into(),
                verdict: CheckVerdict::Fail,
                err: vec![report_as_str(
                    &mut program.files(),
                    e,
                    nickel_lang_core::error::report::ColorOpt::Never,
                )],
            });
        }
        if let Err(refused) = confine(&program) {
            return Ok(refused);
        }

        Ok(CheckResult {
            check: "parse".into(),
            verdict: CheckVerdict::Pass,
            err: vec![],
        })
    }
}

static MINIMAL_IMPORT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"let\s*\{\s*([^}]+)\s*\}\s*=\s*import\s+"minimal\.ncl"\s+in"#)
        .expect("Invalid regex pattern")
});

pub(crate) struct ImportLineCheck;

impl FileBasedChecker for ImportLineCheck {
    fn check(
        &mut self,
        ctx: &CheckCtx,
        _pkg: &str,
        pkg_dir: &Path,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let fix = ctx.fix;
        let mut result = CheckResult {
            verdict: CheckVerdict::Pass,
            check: "import line".into(),
            err: vec![],
        };
        if ctx.skip_checkers.contains(&"import line".to_string()) {
            result.verdict = CheckVerdict::Skip;
            return Ok(result);
        }

        for e in std::fs::read_dir(pkg_dir)
            .map_err(|e| Error::IO("reading nickel dir", pkg_dir.to_path_buf(), e))?
        {
            let e =
                e.map_err(|e| Error::IO("enumerating nickel file", pkg_dir.to_path_buf(), e))?;
            if e.file_type()
                .map_err(|err| Error::IO("reading file type", e.path(), err))?
                .is_dir()
            {
                continue;
            }
            let name = e.file_name();
            let Some(name) = name.to_str() else {
                return Err(Error::Other(anyhow!(
                    "nickel file name is not valid UTF-8: {}",
                    name.to_string_lossy()
                )));
            };
            if !name.ends_with(".ncl") {
                continue;
            }

            let file_contents = String::from_utf8(
                std::fs::read(e.path()).map_err(|e2| Error::IO("reading nickel", e.path(), e2))?,
            )
            .map_err(|e2| Error::Other(anyhow!("decoding nickel file as utf8: {}", e2)))?;

            if let Some(captures) = &MINIMAL_IMPORT_REGEX.captures(&file_contents) {
                let overall = captures.get(0).unwrap();
                let identifiers_str = captures.get(1).unwrap().as_str();

                // Split by comma and clean up whitespace, filter out ".."
                let identifiers: Vec<&str> = identifiers_str
                    .split(',')
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty() && *s != "..")
                    .collect();

                // Filter identifiers which arent used, if not in fix mode then report
                let rest = &file_contents[overall.end()..];
                let used_identifiers = identifiers
                    .iter()
                    .filter_map(|ident| {
                        if !rest.contains(ident) {
                            if !fix {
                                result
                                    .err
                                    .push(format!("{}: {} imported but not used", name, ident));
                            }
                            None
                        } else {
                            Some(*ident)
                        }
                    })
                    .collect::<Vec<_>>();

                let mut sorted_identifiers = used_identifiers.clone();
                sorted_identifiers.sort_by(|a, b| {
                    let a_is_lower = a.chars().next().unwrap_or('\0').is_ascii_lowercase();
                    let b_is_lower = b.chars().next().unwrap_or('\0').is_ascii_lowercase();

                    match (a_is_lower, b_is_lower) {
                        // Both lowercase or both uppercase - use normal string comparison
                        (true, true) | (false, false) => a.cmp(b),
                        // a is lowercase, b is uppercase - a comes first
                        (true, false) => Ordering::Less,
                        // a is uppercase, b is lowercase - b comes first
                        (false, true) => Ordering::Greater,
                    }
                });

                if !fix && sorted_identifiers != used_identifiers {
                    result
                        .err
                        .push(format!("{}: identifiers not in canonical order", name));
                }
                if fix
                    && (sorted_identifiers != used_identifiers || identifiers != used_identifiers)
                {
                    let fixed = format!(
                        "let {{ {}, .. }} = import \"minimal.ncl\" in",
                        sorted_identifiers.join(", ")
                    );
                    let mut new_file_contents = file_contents.clone();
                    new_file_contents.replace_range(overall.start()..overall.end(), &fixed);
                    std::fs::write(e.path(), new_file_contents)
                        .map_err(|e2| Error::IO("writing fixed nickel", e.path(), e2))?;
                    result.verdict = CheckVerdict::Fixed;
                }
            }
        }

        if !result.err.is_empty() {
            result.verdict = CheckVerdict::Fail;
        }
        Ok(result)
    }
}

pub(crate) struct FmtCheck;

impl FileBasedChecker for FmtCheck {
    fn check(
        &mut self,
        ctx: &CheckCtx,
        _pkg: &str,
        pkg_dir: &Path,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let fix = ctx.fix;
        let mut result = CheckResult {
            verdict: CheckVerdict::Skip,
            check: "fmt".into(),
            err: vec![],
        };
        if ctx.skip_checkers.contains(&"fmt".to_string()) {
            return Ok(result);
        }

        for e in std::fs::read_dir(pkg_dir)
            .map_err(|e| Error::IO("reading nickel dir", pkg_dir.to_path_buf(), e))?
        {
            let e =
                e.map_err(|e| Error::IO("enumerating nickel file", pkg_dir.to_path_buf(), e))?;
            if e.file_type()
                .map_err(|err| Error::IO("reading file type", e.path(), err))?
                .is_dir()
            {
                continue;
            }
            let name = e.file_name();
            let Some(name) = name.to_str() else {
                return Err(Error::Other(anyhow!(
                    "nickel file name is not valid UTF-8: {}",
                    name.to_string_lossy()
                )));
            };
            if !name.ends_with(".ncl") {
                continue;
            }

            let data =
                std::fs::read(e.path()).map_err(|e2| Error::IO("reading nickel", e.path(), e2))?;
            let mut out: Vec<u8> = Vec::with_capacity(2048);

            match nickel_lang_core::format::format(&data[..], &mut out) {
                Err(e) => {
                    result
                        .err
                        .push(format!("formatting {} failed: {:?}", name, e));
                    result.verdict = CheckVerdict::Skip;
                }
                Ok(()) => {
                    if data != out {
                        if fix {
                            std::fs::write(e.path(), out)
                                .map_err(|e2| Error::IO("writing fixed nickel", e.path(), e2))?;
                            result.verdict = CheckVerdict::Fixed;
                        } else {
                            result.verdict = CheckVerdict::Fail;
                        }
                    } else {
                        result.verdict = CheckVerdict::Pass;
                    }
                }
            }
        }

        Ok(result)
    }
}

struct StandaloneTestCheck;

impl GraphBasedChecker for StandaloneTestCheck {
    async fn check(
        self,
        ctx: &CheckCtx,
        pkg: String,
        _package_dir: &Path,
        graph: RwLockReadGuard<'_, Graph>,
        ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let cache = ctx.cache.clone();
        let mut result = CheckResult {
            verdict: CheckVerdict::Skip,
            check: "standalone tests".into(),
            err: vec![],
        };
        if ctx.skip_checkers.contains(&"standalone tests".to_string()) {
            return Ok(result);
        }

        let bsr = match graph.by_name(&pkg) {
            Some(b) => *b,
            None => {
                return Ok(result); // skip, we need the build
            }
        };
        let build = graph.get(&bsr).unwrap().clone();

        result.verdict = CheckVerdict::Pass;
        if let Some(tests) = build.tests {
            let graph2 = graph.deref().clone();
            let cancel = ctx.cancel.clone();
            let daemon_id = ctx.daemon_id.clone();
            drop(graph);
            // The task outlives the check stream it was spawned from, so it
            // gets a root of its own, linked to the request's span
            // (`follows_from`) rather than parented under it: it must never
            // record children under a span that has already closed.
            let span = tracing::info_span!(parent: None, "check.standalone_tests", pkg = %pkg);
            span.follows_from(tracing::Span::current().id());
            // A root takes its own sampling decision: under an opted-out
            // request it must record nothing, as the request does (TEL-045).
            mlog::otel::inherit_opt_out(&span);
            result = tokio::task::spawn(tracing::Instrument::instrument(
                async move {
                    let mut result = result;
                    for (name, test) in tests {
                        if test.build_test {
                            continue; // We only do standalone tests here
                        }
                        // This task is detached, so it outlives a dropped check
                        // stream: without this it would keep running tests (and
                        // their sandboxes) after the caller has given up.
                        if cancel.is_cancelled() {
                            break;
                        }
                        let temp_dir = cache.temp_dir().map_err(anyhow::Error::from)?;

                        let stdout_buf = SharedBuf::new();
                        let stderr_buf = SharedBuf::new();
                        let mut t = StandaloneTest {
                            spec: &bsr,
                            test_name: name.as_str(),
                            stdout_writer: Some(Box::new(stdout_buf.clone())),
                            stderr_writer: Some(Box::new(stderr_buf.clone())),
                            cancel: cancel.clone(),
                        };
                        let opts = Options {
                            cache: cache.clone(),
                            exec_base: temp_dir.path().to_path_buf(),
                            graph: &graph2,
                            ot: ot.clone(),
                            daemon_id: daemon_id.clone(),
                        };

                        match t.run(&opts).await {
                            Ok(errors) => {
                                if !errors.is_empty() {
                                    result.verdict = CheckVerdict::Fail;
                                    errors.iter().for_each(|e| {
                                        result.err.push(format!(
                                            "{}: {} {} had exit code {}",
                                            name,
                                            e.program,
                                            e.args.join(" "),
                                            e.exit_code
                                        ))
                                    });
                                    let stdout = stdout_buf.into_string();
                                    let stderr = stderr_buf.into_string();
                                    if !stdout.is_empty() {
                                        result.err.push(format!("stdout:\n{}", stdout));
                                    }
                                    if !stderr.is_empty() {
                                        result.err.push(format!("stderr:\n{}", stderr));
                                    }
                                }
                            }
                            Err(op::Error::Cache(CacheErr::NotFound)) => {
                                result.verdict = CheckVerdict::Skip;
                                return Ok(result);
                            }
                            Err(e) => {
                                return Err(anyhow::Error::from(e)
                                    .context(format!("running tests for spec {}", build.name))
                                    .context(format!("failed setup for test {}", name)));
                            }
                        }
                    }
                    Ok::<_, anyhow::Error>(result)
                },
                span,
            ))
            .await
            .map_err(|e| Error::Other(anyhow::Error::from(e)))?
            .map_err(Error::Other)?;
        }

        Ok(result)
    }
}

static ADJACENT_IMPORT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"let\s+(\w+)\s+=\s+import\s+"\.\.\/([^\/]+)\/[^"]+"\s+in"#)
        .expect("Invalid regex pattern")
});

static ALL_IMPORT_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\s+import\s+"([^"]+)""#).expect("Invalid regex pattern"));

struct ImportsCheck;

impl FileBasedChecker for ImportsCheck {
    fn check(
        &mut self,
        ctx: &CheckCtx,
        _pkg: &str,
        pkg_dir: &Path,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let mut result = CheckResult {
            verdict: CheckVerdict::Pass,
            check: "imports".into(),
            err: vec![],
        };
        if ctx.skip_checkers.contains(&"imports".to_string()) {
            result.verdict = CheckVerdict::Skip;
            return Ok(result);
        }

        for e in std::fs::read_dir(pkg_dir)
            .map_err(|e| Error::IO("reading nickel dir", pkg_dir.to_path_buf(), e))?
        {
            let e =
                e.map_err(|e| Error::IO("enumerating nickel file", pkg_dir.to_path_buf(), e))?;
            if e.file_type()
                .map_err(|err| Error::IO("reading file type", e.path(), err))?
                .is_dir()
            {
                continue;
            }
            let name = e.file_name();
            let Some(name) = name.to_str() else {
                return Err(Error::Other(anyhow!(
                    "nickel file name is not valid UTF-8: {}",
                    name.to_string_lossy()
                )));
            };
            if !name.ends_with(".ncl") {
                continue;
            }

            let file_contents = String::from_utf8(
                std::fs::read(e.path()).map_err(|e2| Error::IO("reading nickel", e.path(), e2))?,
            )
            .map_err(|e2| Error::Other(anyhow!("decoding nickel file as utf8: {}", e2)))?;

            for captures in ADJACENT_IMPORT_REGEX.captures_iter(&file_contents) {
                let end_idx = captures.get_match().end();
                let identifier = captures.get(1).unwrap().as_str();
                let folder = captures.get(2).unwrap().as_str();

                if identifier != folder {
                    result.err.push(format!(
                        "{}: identifier '{}' doesn't match folder '{}' in import",
                        name, identifier, folder
                    ));
                    result.verdict = CheckVerdict::Fail;
                }

                if let Some((_before, after)) = file_contents.split_at_checked(end_idx)
                    && !after.contains(identifier)
                {
                    result.err.push(format!(
                        "{}: adjacent package '{}' imported but not used",
                        name, identifier,
                    ));
                    result.verdict = CheckVerdict::Fail;
                }
            }

            use path_absolutize::Absolutize;
            let must_base_path = pkg_dir.parent().unwrap_or(pkg_dir);
            for captures in ALL_IMPORT_REGEX.captures_iter(&file_contents) {
                let import_path = captures.get(1).unwrap().as_str();
                let joined_path = pkg_dir.join(import_path);
                let resolved_path = joined_path
                    .absolutize()
                    .map_err(|e| Error::Other(e.into()))?;

                if !resolved_path.starts_with(must_base_path) {
                    result.err.push(format!(
                        "import \"{}\": escapes base directory ({})",
                        import_path,
                        resolved_path.display(),
                    ));
                    result.verdict = CheckVerdict::Fail;
                }
            }
        }

        Ok(result)
    }
}

/// Regexes that build scripts are audited against. If any match, the check fails.
static BUILD_SCRIPT_AUDIT_REGEXES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (
            Regex::new(r"\btar\s+-?xf\b").unwrap(),
            "use 'tar -xof' instead of 'tar -xf' to extract archives in build scripts",
        ),
        (
            Regex::new(r"(?m)^(?:[^/#\n][^\n]*)?\bSOURCE_DATE_EPOCH\s*=\s*0").unwrap(),
            "SOURCE_DATE_EPOCH=0 is already set by the build sandbox",
        ),
        (
            Regex::new(r"(?m)^(?:[^/#\n][^\n]*)?\bPYTHONHASHSEED\s*=\s*0").unwrap(),
            "PYTHONHASHSEED=0 is already set by the build sandbox",
        ),
    ]
});

struct BuildScriptDisallowedPatterns;

impl GraphBasedChecker for BuildScriptDisallowedPatterns {
    async fn check(
        self,
        ctx: &CheckCtx,
        pkg: String,
        _package_dir: &Path,
        graph: RwLockReadGuard<'_, Graph>,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let mut result = CheckResult {
            verdict: CheckVerdict::Skip,
            check: "build script disallowed-patterns".into(),
            err: vec![],
        };
        if ctx
            .skip_checkers
            .contains(&"build script disallowed-patterns".to_string())
        {
            return Ok(result);
        }

        let bsr = match graph.by_name(&pkg) {
            None => return Ok(result),
            Some(bsr) => bsr,
        };
        let build = graph.get(bsr).unwrap();
        result.verdict = CheckVerdict::Pass;

        // Check inline build commands.
        for cmd in &build.cmds {
            let cmd_str = cmd.join(" ");
            for (regex, msg) in BUILD_SCRIPT_AUDIT_REGEXES.iter() {
                if regex.is_match(&cmd_str) {
                    result.verdict = CheckVerdict::Fail;
                    result.err.push(format!("build cmd '{}': {}", cmd_str, msg));
                }
            }
        }

        // Check contents of local build script files.
        for dep in &build.build_deps {
            if let graph::BuildDep::Local {
                full_path,
                filename,
                ..
            } = dep
            {
                let contents = match std::fs::read_to_string(full_path) {
                    Ok(c) => c,
                    Err(e) => {
                        result.verdict = CheckVerdict::Fail;
                        result
                            .err
                            .push(format!("failed to read build script {}: {}", filename, e));
                        continue;
                    }
                };

                for (regex, msg) in BUILD_SCRIPT_AUDIT_REGEXES.iter() {
                    for m in regex.find_iter(&contents) {
                        result.verdict = CheckVerdict::Fail;
                        let line_num = contents[..m.start()].lines().count() + 1;
                        result
                            .err
                            .push(format!("{} line {}: {}", filename, line_num, msg));
                    }
                }
            }
        }

        Ok(result)
    }
}

struct BuildScriptIsExecutable;

impl GraphBasedChecker for BuildScriptIsExecutable {
    async fn check(
        self,
        ctx: &CheckCtx,
        pkg: String,
        _package_dir: &Path,
        graph: RwLockReadGuard<'_, Graph>,
        _ot: Option<OpTracker>,
    ) -> Result<CheckResult, Error> {
        let mut result = CheckResult {
            verdict: CheckVerdict::Skip,
            check: "build scripts are executable".into(),
            err: vec![],
        };
        if ctx
            .skip_checkers
            .contains(&"build scripts are executable".to_string())
        {
            return Ok(result);
        }

        let bsr = match graph.by_name(&pkg) {
            None => {
                return Ok(result); // skip
            }
            Some(bsr) => bsr,
        };
        let build = graph.get(bsr).unwrap();
        result.verdict = CheckVerdict::Pass;

        let local_build_deps = build
            .build_deps
            .iter()
            .filter_map(|i| match i {
                graph::BuildDep::Local {
                    full_path,
                    filename,
                    file_hash: _,
                } => Some((full_path.clone(), filename.clone())),
                _ => None,
            })
            .collect::<Vec<_>>();

        for cmd in &build.cmds {
            if cmd.is_empty() {
                continue;
            }
            if let Some(exec) = &cmd[0].strip_prefix("./")
                && let Some((path, name)) =
                    local_build_deps.iter().find(|(_path, name)| name == exec)
            {
                match std::fs::metadata(path) {
                    Err(e) => {
                        result.verdict = CheckVerdict::Fail;
                        result
                            .err
                            .push(format!("failed stat for build script {}: {}", name, e));
                    }
                    Ok(s) => {
                        use std::os::unix::fs::PermissionsExt;
                        if s.is_dir() {
                            result.verdict = CheckVerdict::Fail;
                            result
                                .err
                                .push(format!("build script {} is a directory", name));
                        } else if (s.permissions().mode() & 0o111) == 0 {
                            result.verdict = CheckVerdict::Fail;
                            result.err.push(format!(
                                "build script {} is not executable: got mode={:#o}",
                                name,
                                s.permissions().mode() & 0x0fff
                            ));
                        }
                    }
                }
            }
        }

        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;

    /// Held by every test here that runs `check_package`. tracing decides
    /// once, process-wide, whether a span site is wanted; a test running
    /// `check_package` with no subscriber while
    /// [check_package_records_where_its_time_went] installs one could leave
    /// that span disabled for it.
    static CHECK_PACKAGE_SPAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Lays out a project tree with one package, one profile, and one stack,
    /// so `run_checks` produces a future of every kind.
    fn make_project(suffix: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("check_cancel_test_{}_{suffix}", std::process::id()));
        std::fs::create_dir_all(dir.join("packages").join("pkg")).expect("create packages dir");
        std::fs::write(dir.join("packages").join("pkg").join("build.ncl"), "{}")
            .expect("write build.ncl");
        std::fs::create_dir_all(dir.join("profiles").join("prof")).expect("create profiles dir");
        std::fs::create_dir_all(dir.join("stacks").join("stk")).expect("create stacks dir");
        dir
    }

    fn make_ctx(dir: &Path) -> CheckCtx {
        CheckCtx::new(
            vec![],
            vec![],
            false,
            None,
            dir.to_path_buf(),
            Cache::at_dir(dir).expect("Cache::at_dir"),
            None,
            None,
        )
    }

    /// The token `CheckCtx::new` installs must never fire on its own, otherwise
    /// every caller that doesn't opt in to cancellation gets a run that bails.
    #[test]
    fn new_ctx_is_not_cancelled() {
        let dir = make_project("default_token");
        assert!(!make_ctx(&dir).cancel.is_cancelled());
        std::fs::remove_dir_all(&dir).expect("cleanup test tmp dir");
    }

    /// A token that is already cancelled when `run_checks` is called must make
    /// every check give up rather than run: none of them reach a checker.
    #[tokio::test]
    async fn run_checks_bails_on_cancelled_token() {
        let dir = make_project("upfront");
        let cancel = CancellationToken::new();
        cancel.cancel();

        let mut stream = run_checks(
            Some(dir.join("packages")),
            Some(dir.join("stacks")),
            make_ctx(&dir).with_cancel(cancel),
        )
        .expect("run_checks should still enumerate the tree");

        let mut seen = Vec::new();
        while let Some((obj, result)) = stream.next().await {
            assert!(
                matches!(result, Err(Error::Cancelled)),
                "expected {obj} to be cancelled, got {:?}",
                result.map(|r| r.len()),
            );
            seen.push(obj);
        }

        assert_eq!(seen.len(), 2, "expected one check per object, got {seen:?}");
        std::fs::remove_dir_all(&dir).expect("cleanup test tmp dir");
    }

    const SECRET: &str = "secret-marker-xyz";

    /// A layer at `<dir>/layer` with package `p` (`build.ncl` = `build`) and
    /// stack `s` (`stack.ncl` = `stack`), a minimal library directory of its
    /// own at `<dir>/stdlib`, and a file outside both holding [SECRET] at
    /// `<dir>/secret.ncl`. Returns the layer directory and a context for it.
    fn confined_layer(dir: &Path, build: &str, stack: &str) -> (PathBuf, CheckCtx) {
        let layer = dir.join("layer");
        let pkg = layer.join("packages").join("p");
        let stk = layer.join("stacks").join("s");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(&stk).unwrap();
        std::fs::write(pkg.join("build.ncl"), build).unwrap();
        std::fs::write(stk.join("stack.ncl"), stack).unwrap();
        std::fs::write(
            dir.join("secret.ncl"),
            format!("{{ leaked = \"{SECRET}\" }}"),
        )
        .unwrap();
        let stdlib = dir.join("stdlib");
        let cache = dir.join("cache");
        std::fs::create_dir_all(&stdlib).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        let ctx = CheckCtx::new(
            vec![],
            vec![],
            false,
            None,
            stdlib,
            Cache::at_dir(&cache).expect("Cache::at_dir"),
            None,
            None,
        );
        (layer, ctx)
    }

    /// Runs `mip check`'s package and stack checks over `layer` (without a
    /// graph, so each evaluates its own Nickel program) and returns the
    /// `parse` results of package `p` and of stack `s`, each with every
    /// message from all of that object's results.
    async fn parse_results(
        layer: &Path,
        ctx: CheckCtx,
    ) -> (CheckResult, String, CheckResult, String) {
        let _span_lock = CHECK_PACKAGE_SPAN_LOCK.lock().await;
        let mut stream = run_checks(
            Some(layer.join("packages")),
            Some(layer.join("stacks")),
            ctx,
        )
        .expect("run_checks enumerates the layer");
        let (mut pkg, mut stk) = (None, None);
        while let Some((obj, result)) = stream.next().await {
            let results = result.unwrap_or_else(|e| panic!("{obj}: {e}"));
            let text = results
                .iter()
                .flat_map(|r| r.err.iter().cloned())
                .collect::<Vec<_>>()
                .join("\n");
            let parse = results
                .into_iter()
                .find(|r| r.check == "parse")
                .unwrap_or_else(|| panic!("{obj}: no parse result"));
            match obj {
                CheckObj::Package(_) => pkg = Some((parse, text)),
                CheckObj::Stack(_) => stk = Some((parse, text)),
            }
        }
        let (pkg, pkg_text) = pkg.expect("a result for package p");
        let (stk, stk_text) = stk.expect("a result for stack s");
        (pkg, pkg_text, stk, stk_text)
    }

    fn assert_refused(result: &CheckResult, text: &str) {
        assert!(matches!(result.verdict, CheckVerdict::Fail), "{text}");
        assert!(
            result.err.iter().any(|e| e.contains("outside the layer")),
            "{text}"
        );
        assert!(!text.contains(SECRET), "{text}");
    }

    #[tokio::test]
    async fn check_refuses_an_absolute_import_without_reading_it() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret.ncl");
        let src = format!(
            "let leak = import \"{}\" in {{ name = leak.leaked }}\n",
            secret.to_str().unwrap()
        );
        let (layer, ctx) = confined_layer(dir.path(), &src, &src);

        let (pkg, pkg_text, stk, stk_text) = parse_results(&layer, ctx).await;
        assert_refused(&pkg, &pkg_text);
        assert_refused(&stk, &stk_text);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn check_refuses_an_import_through_a_symlink_out_of_the_layer() {
        let dir = tempfile::tempdir().unwrap();
        let src = "let leak = import \"./lib/secret.ncl\" in { name = leak.leaked }\n";
        let (layer, ctx) = confined_layer(dir.path(), src, src);
        std::os::unix::fs::symlink(dir.path(), layer.join("packages/p/lib")).unwrap();
        std::os::unix::fs::symlink(dir.path(), layer.join("stacks/s/lib")).unwrap();

        let (pkg, pkg_text, stk, stk_text) = parse_results(&layer, ctx).await;
        assert_refused(&pkg, &pkg_text);
        assert_refused(&stk, &stk_text);
    }

    /// A source that imports `outside` in a way the lexical scan before
    /// loading does not match (a comment between `import` and its path, which
    /// Nickel skips), then evaluates `body` with the import bound to `leak`.
    fn scan_missed_import(outside: &Path, body: &str) -> String {
        format!(
            "let leak = import # a comment the scan does not read past\n\"{}\" in\n{body}\n",
            outside.to_str().unwrap()
        )
    }

    /// Lays out [confined_layer] with `src` as both the package and the stack
    /// source, and asserts that the scan before loading lets both through, so
    /// only the check after loading can refuse them.
    fn layer_the_scan_misses(dir: &Path, src: &str) -> (PathBuf, CheckCtx) {
        let (layer, ctx) = confined_layer(dir, src, src);
        for entry in ["packages/p/build.ncl", "stacks/s/stack.ncl"] {
            let scanned = decode::Confinement::new(&layer, &[layer.join(entry)], &ctx.stdlib_dir);
            assert!(scanned.is_ok(), "the scan refused {entry}: {scanned:?}");
        }
        (layer, ctx)
    }

    /// The package and the stack typecheck and compile; the check after
    /// loading refuses the outside file they read.
    #[tokio::test]
    async fn check_refuses_an_import_the_scan_misses() {
        let dir = tempfile::tempdir().unwrap();
        let src = scan_missed_import(&dir.path().join("secret.ncl"), "{ name = leak.leaked }");
        let (layer, ctx) = layer_the_scan_misses(dir.path(), &src);

        let (pkg, pkg_text, stk, stk_text) = parse_results(&layer, ctx).await;
        assert_refused(&pkg, &pkg_text);
        assert_refused(&stk, &stk_text);
    }

    /// The package and the stack read the outside file, then fail to
    /// typecheck: the refusal comes before the type error is reported.
    #[tokio::test]
    async fn check_refuses_an_import_the_scan_misses_when_typechecking_fails() {
        let dir = tempfile::tempdir().unwrap();
        let src = scan_missed_import(
            &dir.path().join("secret.ncl"),
            "{ name = leak.leaked, bad = (1 : String) }",
        );
        let (layer, ctx) = layer_the_scan_misses(dir.path(), &src);

        let (pkg, pkg_text, stk, stk_text) = parse_results(&layer, ctx).await;
        assert_refused(&pkg, &pkg_text);
        assert_refused(&stk, &stk_text);
    }

    /// The outside file is JSON that does not parse. Typechecking skips it;
    /// compiling parses it and fails with an error that would quote it. The
    /// refusal comes before that error is reported.
    #[tokio::test]
    async fn check_refuses_an_import_the_scan_misses_when_compiling_fails() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret.json");
        std::fs::write(&secret, format!("{SECRET} ) {{ not json")).unwrap();
        let src = scan_missed_import(&secret, "{ name = leak }");
        let (layer, ctx) = layer_the_scan_misses(dir.path(), &src);

        let (pkg, pkg_text, stk, stk_text) = parse_results(&layer, ctx).await;
        assert_refused(&pkg, &pkg_text);
        assert_refused(&stk, &stk_text);
    }

    /// A helper inside the package and a sibling package reached with `..`
    /// still evaluate.
    #[tokio::test]
    async fn check_still_evaluates_imports_inside_the_layer() {
        let dir = tempfile::tempdir().unwrap();
        let (layer, ctx) = confined_layer(
            dir.path(),
            "let helper = import \"./lib/helper.ncl\" in\n\
             let q = import \"../q/build.ncl\" in\n\
             { name = helper.name, sibling = q.name }\n",
            "{ name = \"s\" }\n",
        );
        let lib = layer.join("packages/p/lib");
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::write(lib.join("helper.ncl"), "{ name = \"p\" }\n").unwrap();
        let q = layer.join("packages/q");
        std::fs::create_dir_all(&q).unwrap();
        std::fs::write(q.join("build.ncl"), "{ name = \"q\" }\n").unwrap();

        let ctx = CheckCtx {
            filter_names: vec!["p".into()],
            ..ctx
        };
        let _span_lock = CHECK_PACKAGE_SPAN_LOCK.lock().await;
        let mut stream = run_checks(Some(layer.join("packages")), None, ctx)
            .expect("run_checks enumerates the layer");
        let (obj, result) = stream.next().await.expect("one package result");
        let results = result.unwrap_or_else(|e| panic!("{obj}: {e}"));
        let parse = results
            .iter()
            .find(|r| r.check == "parse")
            .expect("a parse result");
        assert!(
            matches!(parse.verdict, CheckVerdict::Pass),
            "{:?}",
            parse.err
        );
        assert!(stream.next().await.is_none(), "only package p is checked");
    }

    /// A package checked against a graph says on its `check_package` span
    /// where the time went: every file-based checker in run order, the
    /// graph-based checkers' totals, and any `checkers` and `offloaded`
    /// lists in the documented shape, each bounded by its total. Measuring
    /// changes nothing the check returns: its results are those of the same
    /// check run with the span disabled.
    #[test]
    fn check_package_records_where_its_time_went() {
        let _span_lock = CHECK_PACKAGE_SPAN_LOCK.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        let src = "let { BuildSpec, .. } = import \"minimal.ncl\" in\n\
                   { name = \"p\", build_deps = [], cmd = \"\" } | BuildSpec\n";
        let pkg_dir = dir.path().join("layer/packages/p");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join("build.ncl"), src).unwrap();
        let cache_dir = dir.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();

        let stdlib = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../stdlib/minimal-ncl")
            .canonicalize()
            .expect("the stdlib crate ships minimal-ncl");
        let layer = decode::Layer::new_for_test_with(
            src.to_string(),
            &decode::LoadOptions {
                minimal_lib_path: stdlib.clone(),
                from: common::SpecOrigin::Inline,
                target: common::Target::default(),
                params: None,
                confine_to: None,
            },
        )
        .expect("parse the package");
        let graph = Graph::new().ingest(layer).expect("ingest the package");
        let ctx = CheckCtx::new(
            vec![],
            vec![],
            false,
            Some(Arc::new(RwLock::new(graph))),
            stdlib,
            Cache::at_dir(&cache_dir).expect("Cache::at_dir"),
            None,
            None,
        );

        // Multi-threaded: `EnumerateBins` calls `block_in_place`.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        // Checks the package under `subscriber`, returning its results as
        // text: the error is not `Send`, so can't leave the task.
        let check_under = |subscriber: tracing::Dispatch| {
            let packages = dir.path().join("layer/packages");
            let ctx = ctx.clone();
            let check = tracing::instrument::WithSubscriber::with_subscriber(
                async move {
                    let mut stream = run_checks(Some(packages), None, ctx)
                        .expect("run_checks enumerates the layer");
                    let (_, result) = stream.next().await.expect("one package result");
                    result
                        .map(|results| format!("{results:?}"))
                        .map_err(|e| e.to_string())
                },
                subscriber,
            );
            // Settles the span site's interest now that this subscriber exists.
            tracing::callsite::rebuild_interest_cache();
            rt.block_on(rt.spawn(check))
                .expect("the check task ran")
                .expect("the package was checked")
        };

        let fields = poll_timing::capture::SpanFields::named("check_package");
        let measured = check_under(tracing::Dispatch::new(
            tracing_subscriber::layer::SubscriberExt::with(
                tracing_subscriber::registry(),
                fields.clone(),
            ),
        ));
        let unmeasured = check_under(tracing::Dispatch::new(
            tracing_subscriber::layer::SubscriberExt::with(
                tracing_subscriber::registry(),
                tracing_subscriber::filter::LevelFilter::OFF,
            ),
        ));
        assert_eq!(measured, unmeasured);

        let fields = fields.get();
        let number = |name: &str| -> u64 {
            fields
                .get(name)
                .unwrap_or_else(|| panic!("no {name} in {fields:?}"))
                .parse()
                .unwrap_or_else(|e| panic!("{name}: {e} in {fields:?}"))
        };
        // The entries of list field `name` as (checker, first number), each
        // well formed and naming a checker at most once; none if it is absent.
        let entry = Regex::new(r"^([A-Za-z]+)=(\d+)/(\d+)$").unwrap();
        let entries = |name: &str| -> Vec<(String, u64)> {
            let Some(list) = fields.get(name) else {
                return vec![];
            };
            let parsed: Vec<(String, u64)> = list
                .split(',')
                // A `+N` count of entries that did not fit.
                .filter(|e| {
                    e.strip_prefix('+')
                        .is_none_or(|n| n.parse::<u64>().is_err())
                })
                .map(|e| {
                    let c = entry
                        .captures(e)
                        .unwrap_or_else(|| panic!("{name}: {e} in {list}"));
                    (c[1].to_string(), c[2].parse().unwrap())
                })
                .collect();
            let distinct: HashSet<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(distinct.len(), parsed.len(), "{name}: {list}");
            parsed
        };
        // Each entry is rounded down on its own, the total once, so the
        // entries never add up to more than the total.
        let bounded = |list: &str, total: &str| {
            let sum: u64 = entries(list).iter().map(|(_, ms)| ms).sum();
            assert!(sum <= number(total), "{list} vs {total}: {fields:?}");
        };

        let ran: Vec<String> = entries("file_checkers")
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        let file_based: Vec<&str> = file_based_checkers(PathBuf::new())
            .iter()
            .map(|(name, _)| *name)
            .collect();
        assert_eq!(ran, file_based, "every file-based checker ran, in order");
        bounded("file_checkers", "file_checkers_ms");
        assert!(
            number("file_checkers_cpu_ms") <= number("file_checkers_ms") + 1,
            "{fields:?}"
        );
        bounded("checkers", "checkers_poll_ms");
        bounded("offloaded", "offloaded_ms");
        number("checkers_cpu_ms");
        number("offloaded_cpu_ms");

        // The fixture's build is not in the cache, so the graph-based checkers
        // skip quickly: their totals are there, but no checker may have held
        // the thread long enough to be named. That a slow checker is named,
        // with its time, is `poll_timing`'s
        // `a_join_of_checkers_charges_each_its_own_time`.
        if let Some(top) = fields.get("checker_top") {
            assert!(
                entries("checkers").first().is_some_and(|(n, _)| n == top),
                "checker_top heads checkers: {fields:?}"
            );
            assert!(number("checker_top_poll_ms") >= 1, "{fields:?}");
            assert!(
                number("checker_top_poll_ms") <= number("checkers_poll_ms"),
                "{fields:?}"
            );
        }
    }

    /// Writes what a fmt layer prints into a shared buffer.
    struct PrintedTo(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for PrintedTo {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// What `mip`'s fmt layer prints for a package whose check fails is the
    /// error under the package's name alone, as before the timing fields
    /// existed, while the span still carries those fields for an exporter
    /// that reads it when it closes.
    #[tokio::test]
    async fn a_failing_package_prints_its_error_without_the_timing_fields() {
        let dir = tempfile::tempdir().unwrap();
        let (layer, ctx) = confined_layer(dir.path(), "{ name = \"p\" }\n", "{ name = \"s\" }\n");
        // `ImportLineCheck` reads every `.ncl` file as UTF-8, and fails the
        // check on one that is not.
        std::fs::write(layer.join("packages/p/bad.ncl"), [0xff, 0xfe, 0xfd]).unwrap();

        let printed = Arc::new(Mutex::new(Vec::new()));
        let fields = poll_timing::capture::SpanFields::named("check_package");
        let subscriber = tracing_subscriber::layer::SubscriberExt::with(
            tracing_subscriber::layer::SubscriberExt::with(
                tracing_subscriber::registry(),
                fields.clone(),
            ),
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer({
                    let printed = printed.clone();
                    move || PrintedTo(printed.clone())
                }),
        );
        let _span_lock = CHECK_PACKAGE_SPAN_LOCK.lock().await;
        let check = tracing::instrument::WithSubscriber::with_subscriber(
            async move {
                let mut stream = run_checks(Some(layer.join("packages")), None, ctx)
                    .expect("run_checks enumerates the layer");
                let (_, result) = stream.next().await.expect("one package result");
                result.map(|results| format!("{results:?}"))
            },
            subscriber,
        );
        // Settles the span site's interest now that a subscriber exists.
        tracing::callsite::rebuild_interest_cache();
        let result = check.await;
        assert!(
            result.is_err(),
            "bad.ncl fails the check: {:?}",
            result.ok()
        );

        let printed = String::from_utf8(printed.lock().unwrap().clone()).unwrap();
        assert!(
            printed
                .lines()
                .any(|l| l.contains("check_package{pkg=p}: ") && l.contains("error=")),
            "the error is printed under the package alone: {printed}"
        );
        let fields = fields.get();
        assert!(
            fields.contains_key("file_checkers"),
            "the span carries the timings: {fields:?}"
        );
        for name in fields.keys().filter(|name| *name != "pkg") {
            assert!(
                !printed.contains(&format!("{name}=")),
                "{name} printed: {printed}"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod open_output_tests {
    /// An artifact truncated while a check holds it open (a build writing
    /// through a hardlink can do that) is a parse error for that file. With a
    /// shared mapping, the read past the new end was SIGBUS for the process,
    /// and this test would kill the test runner.
    #[test]
    fn a_file_truncated_under_the_reader_is_an_error_not_a_crash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lib.so");
        std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
        let data = super::open_output(&path).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(64)
            .unwrap();
        assert!(object::File::parse(&data).is_err());
    }
}
