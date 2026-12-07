//! Workspace-change detection for the shell-exit prompt.
//!
//! A [`DeltaSource`] pairs a baseline snapshot of the session's workspace,
//! taken before the session process launches, with the workspace root, so the
//! shell-exit prompt can lead with the files that changed during the session.
//! Detection is best-effort throughout: both walks are bounded by
//! [`WALK_TIMEOUT`], and a workspace that cannot be walked in time yields no
//! [`DeltaSource`] (at activation) or no delta (at exit), so the prompt falls
//! back to its plain form rather than blocking or failing teardown.
//!
//! File comparison is exact for regular files up to [`DIGEST_CAP_BYTES`]:
//! their signatures carry a content digest, so a same-length edit that
//! preserves the modification time is still reported. Above the cap the
//! comparison falls back to (length, mtime).
//!
//! The workspace root's `.git` directory is excluded from both walks: the
//! delta reports working-tree files, and git-internal churn (index, refs,
//! objects) no longer appears in it or in the save archive — without the
//! exclusion, any in-session git operation floods the capped row list with
//! `.git` noise. Only the root-level `.git` is skipped; a nested one (a
//! vendored subrepo) is ordinary workspace content.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use walkdir::WalkDir;

/// Upper bound on either workspace walk (the baseline at activation, the
/// re-walk at exit). On expiry the walk's result is discarded: arming yields
/// no [`DeltaSource`], and the exit prompt renders its plain form — neither
/// activation nor teardown ever blocks on a wedged or oversized workspace.
/// The abandoned walk keeps running on the blocking pool until it finishes;
/// nothing awaits it.
const WALK_TIMEOUT: Duration = Duration::from_secs(5);

/// Largest file that gets a content digest in its signature. Above the cap
/// the digest is `None` and comparison falls back to (length, mtime):
/// hashing scales with workspace bytes rather than entries, and an unbounded
/// hash pass would blow [`WALK_TIMEOUT`] on large workspaces, while a
/// same-length, mtime-preserved edit to a multi-megabyte file is outside
/// this guard's realistic threat model.
const DIGEST_CAP_BYTES: u64 = 4 * 1024 * 1024;

/// Per-file signature used to detect changes: byte length, mtime, and — for
/// regular files up to [`DIGEST_CAP_BYTES`] — a blake3 content digest, so a
/// same-length mtime-preserved edit cannot masquerade as "no files changed".
/// Symlinks are signed by their own (link) metadata and carry no digest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sig {
    len: u64,
    mtime: Option<SystemTime>,
    digest: Option<blake3::Hash>,
}

/// Relative path -> signature for every regular file and symlink under the
/// root. Directories are traversal structure, not entries: an empty added
/// directory does not count as a change, matching what "files changed" means
/// to the person reading the prompt.
type Snapshot = BTreeMap<PathBuf, Sig>;

/// A workspace root plus the baseline snapshot taken before the session
/// process launched. Shared with each attached binding so the shell-exit
/// prompt can compute the delta at exit time.
pub(crate) struct DeltaSource {
    root: PathBuf,
    baseline: Snapshot,
}

impl DeltaSource {
    /// Takes the baseline snapshot of `root` on the blocking pool, bounded by
    /// [`WALK_TIMEOUT`]. Returns `None` when the workspace cannot be walked
    /// in time — change detection is then disabled for the session's lifetime
    /// rather than misreporting or stalling activation.
    pub(crate) async fn arm(root: PathBuf) -> Option<Arc<Self>> {
        let walk_root = root.clone();
        let walk = crate::traced::spawn_blocking(move || snapshot(&walk_root));
        let baseline = tokio::time::timeout(WALK_TIMEOUT, walk)
            .await
            .ok()?
            .ok()?
            .ok()?;
        Some(Arc::new(Self { root, baseline }))
    }

    /// Re-walks the workspace and renders one row per changed file, sorted by
    /// path: `A <path>` added, `M <path>` modified, `D <path>` deleted. An
    /// empty vec means nothing changed; `None` means the delta could not be
    /// computed — including a re-walk that overruns [`WALK_TIMEOUT`] — and
    /// the caller should not claim anything about the workspace.
    pub(crate) async fn changed_files(self: &Arc<Self>) -> Option<Vec<String>> {
        self.changed_rows().await.ok()
    }

    /// [`Self::changed_files`], with what failed when the delta could not
    /// be computed.
    async fn changed_rows(self: &Arc<Self>) -> Result<Vec<String>, Unread> {
        let src = Arc::clone(self);
        let walk = crate::traced::spawn_blocking(move || {
            snapshot(&src.root).map(|now| diff(&src.baseline, &now))
        });
        match tokio::time::timeout(WALK_TIMEOUT, walk).await {
            Err(_) => Err(Unread::too_slow(&self.root)),
            Ok(Err(_)) => Err(Unread::stopped(&self.root)),
            Ok(Ok(rows)) => rows,
        }
    }

    /// Re-walks the workspace and returns the workspace-relative paths of the
    /// added and modified files, sorted by path — the files a save archive
    /// must carry (deleted files have no content to save). `None` means the
    /// delta could not be computed.
    pub(crate) async fn changed_paths(self: &Arc<Self>) -> Option<Vec<PathBuf>> {
        let src = Arc::clone(self);
        crate::traced::spawn_blocking(move || {
            let now = snapshot(&src.root).ok()?;
            Some(changed_rel_paths(&src.baseline, &now))
        })
        .await
        .ok()
        .flatten()
    }

    /// Packs `files` (workspace-relative, as [`Self::changed_paths`] returns
    /// them) into a zstd-compressed tar at `dest` on the blocking pool,
    /// creating `dest`'s directory on demand. Entry paths inside the archive
    /// stay workspace-relative, so the archive unpacks as the same tree shape
    /// the workspace had.
    pub(crate) async fn archive_changed(
        self: &Arc<Self>,
        files: Vec<PathBuf>,
        dest: PathBuf,
    ) -> std::io::Result<()> {
        let src = Arc::clone(self);
        crate::traced::spawn_blocking(move || write_archive(&src.root, &files, &dest))
            .await
            .map_err(std::io::Error::other)?
    }
}

/// Current [`WireBaseline`] format version. A reader that finds any other
/// version treats the sidecar as unparseable and falls back to a fresh arm.
const WIRE_BASELINE_VERSION: u32 = 1;

/// On-disk form of a session's arm result: the `delta-baseline.json`
/// sidecar the session actor persists at first arm and reloads after a
/// daemon restart, so the shell-exit prompt keeps diffing against the
/// activation-time snapshot instead of re-walking an already-modified
/// tree.
///
/// The workspace root is deliberately not part of the payload: the loader
/// rebinds the snapshot to the session's current workspace path, so a
/// relocated state dir cannot resurrect a stale absolute path.
#[derive(serde::Serialize, serde::Deserialize)]
struct WireBaseline {
    version: u32,
    /// One row per baseline entry, or `None` for an arm that yielded no
    /// baseline (the walk timed out). Persisting that outcome keeps
    /// change detection disabled across restarts — the alternative,
    /// re-arming after a restart, would snapshot a tree the session has
    /// already modified and misreport it as clean.
    baseline: Option<Vec<WireSigRow>>,
}

/// One `(path, signature)` baseline row. A list of rows rather than a
/// map, so the payload never rides on JSON object-key encoding of
/// arbitrary paths.
#[derive(serde::Serialize, serde::Deserialize)]
struct WireSigRow {
    path: PathBuf,
    len: u64,
    mtime: Option<SystemTime>,
    digest: Option<blake3::Hash>,
}

/// Serializes an arm result for the sidecar; `None` records a failed arm
/// verbatim. Errors only on a snapshot JSON cannot represent (a non-UTF-8
/// path) — persistence is best-effort, and the caller logs and continues
/// with the in-memory baseline.
pub(crate) fn to_sidecar_bytes(
    delta: Option<&Arc<DeltaSource>>,
) -> Result<Vec<u8>, std::io::Error> {
    let baseline = delta.map(|d| {
        d.baseline
            .iter()
            .map(|(path, sig)| WireSigRow {
                path: path.clone(),
                len: sig.len,
                mtime: sig.mtime,
                digest: sig.digest,
            })
            .collect()
    });
    serde_json_lenient::to_vec(&WireBaseline {
        version: WIRE_BASELINE_VERSION,
        baseline,
    })
    .map_err(|e| std::io::Error::other(format!("serializing delta baseline: {e}")))
}

/// Parses a sidecar payload back into an arm result, rebinding the
/// snapshot to `root`. `Ok(None)` reproduces a persisted failed arm;
/// `Err` means the payload is unreadable (corrupt, or a future version)
/// and the caller should fall back to arming afresh.
pub(crate) fn from_sidecar_bytes(
    bytes: &[u8],
    root: PathBuf,
) -> Result<Option<Arc<DeltaSource>>, std::io::Error> {
    let wire: WireBaseline = serde_json_lenient::from_slice(bytes)
        .map_err(|e| std::io::Error::other(format!("parsing delta baseline: {e}")))?;
    if wire.version != WIRE_BASELINE_VERSION {
        return Err(std::io::Error::other(format!(
            "unknown delta baseline version {}",
            wire.version
        )));
    }
    Ok(wire.baseline.map(|rows| {
        let baseline = rows
            .into_iter()
            .map(|row| {
                (
                    row.path,
                    Sig {
                        len: row.len,
                        mtime: row.mtime,
                        digest: row.digest,
                    },
                )
            })
            .collect();
        Arc::new(DeltaSource { root, baseline })
    }))
}

/// Assesses what a destroy of the workspace at `root` would permanently
/// lose, for the `SessionDelta` RPC.
///
/// Precision ladder: when the workspace has a root `.git` and git answers,
/// the report is VCS-exact — uncommitted files and unpushed commits, so a
/// fully committed-and-pushed tree is proven clean even though it differs
/// from the activation baseline. Otherwise it falls back to the
/// activation-delta walk (which may include committed work), and when that
/// too fails it answers `Unchecked` with the path and the failure. An
/// empty walk of a repository the daemon did not assess
/// ([`VcsDecline::Unassessed`]: refused, or a git command in it that gave no
/// answer) is `Unchecked` too: the walk cannot see its commits. Every arm
/// is bounded by [`WALK_TIMEOUT`], and failures degrade down the ladder,
/// never error.
pub(crate) async fn assess(
    root: PathBuf,
    delta: Option<Arc<DeltaSource>>,
) -> minimald_rpc::SessionDeltaResponse {
    assess_with(root, delta, crate::box_git::git_supported).await
}

/// [`assess`], with `supported` in place of the host's git version check
/// ([`crate::box_git::git_supported`]), so a test can stand in an old git.
async fn assess_with(
    root: PathBuf,
    delta: Option<Arc<DeltaSource>>,
    supported: VersionCheck,
) -> minimald_rpc::SessionDeltaResponse {
    let git = match vcs_at_risk_with(&root, supported).await {
        Ok(vcs) => return vcs,
        Err(decline) => decline,
    };
    match delta {
        Some(delta) => match (delta.changed_rows().await, git) {
            // The walk leaves `.git` out, so no changed file says nothing
            // about the commits of a repository git did not assess.
            (Ok(rows), VcsDecline::Unassessed(why)) if rows.is_empty() => Unread {
                path: root,
                error: format!("{why}, so commits that were not pushed could not be counted"),
            }
            .into_response(),
            (Ok(rows), _) => minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows },
            (Err(unread), _) => unread.into_response(),
        },
        None => Unread {
            path: root,
            error: git.without_baseline(),
        }
        .into_response(),
    }
}

/// [`assess`] for a box that is not running (BCLI-004; owner ruling
/// 2026-12-03, gominimal/minimal#3994): when the box has a first-launch
/// baseline, the baseline alone decides whether it has changed files, so a
/// project that was already dirty or unpushed when the box was created does
/// not read as changed. Git state decides only when there is no baseline.
pub(crate) async fn assess_baseline_first(
    root: PathBuf,
    delta: Option<Arc<DeltaSource>>,
) -> minimald_rpc::SessionDeltaResponse {
    if let Some(delta) = delta {
        return match delta.changed_rows().await {
            Ok(rows) => minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows },
            Err(unread) => unread.into_response(),
        };
    }
    match vcs_at_risk_or_why(&root).await {
        Ok(vcs) => vcs,
        Err(git) => Unread {
            path: root,
            error: git.without_baseline(),
        }
        .into_response(),
    }
}

/// What failed when a check of the workspace could not finish: the path it
/// could not check, and the failure in plain words, lower-case.
#[derive(Debug)]
struct Unread {
    path: PathBuf,
    error: String,
}

impl Unread {
    /// The failure of a walk of `root` that overran [`WALK_TIMEOUT`].
    fn too_slow(root: &Path) -> Self {
        Self {
            path: root.to_path_buf(),
            error: format!(
                "reading the files took longer than {} seconds",
                WALK_TIMEOUT.as_secs()
            ),
        }
    }

    /// The failure of a walk of `root` whose task ended before it answered.
    fn stopped(root: &Path) -> Self {
        Self {
            path: root.to_path_buf(),
            error: "reading the files stopped before it finished".to_owned(),
        }
    }

    /// The failure of the walk entry error `e`, under `root`.
    fn of_walk(root: &Path, e: &walkdir::Error) -> Self {
        Self {
            path: e.path().unwrap_or(root).to_path_buf(),
            error: e.io_error().map_or_else(|| e.to_string(), plain_io_error),
        }
    }

    /// The `SessionDelta` answer for this failure.
    fn into_response(self) -> minimald_rpc::SessionDeltaResponse {
        minimald_rpc::SessionDeltaResponse::Unchecked {
            path: self.path.display().to_string(),
            error: self.error,
        }
    }
}

/// `e` in plain words: its text without the trailing `(os error N)`, with a
/// lower-case first letter so it reads after a colon.
fn plain_io_error(e: &std::io::Error) -> String {
    let text = e.to_string();
    let text = match text.rsplit_once(" (os error ") {
        Some((head, _)) if text.ends_with(')') => head,
        _ => text.as_str(),
    };
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_lowercase().chain(chars).collect()
    })
}

/// Why the VCS mode gave no answer for a workspace.
#[derive(Debug, PartialEq, Eq)]
enum VcsDecline {
    /// The workspace is not the root of a git repository.
    NoRepository,
    /// It may be, but git gave no answer before it saw a repository there
    /// (the host's git could not be run, opening the repository did not
    /// finish, or the `.git` is an empty marker): why, in plain words.
    GitFailed(String),
    /// It is, and may hold commits no one pushed, but the daemon did not
    /// assess it (a refused layout, submodules, a configuration that changed
    /// during the check, a git command in it that gave no answer): why, in
    /// plain words. An empty activation delta does not prove such a
    /// workspace clean.
    Unassessed(String),
}

impl VcsDecline {
    /// The failure to report when there is also no activation baseline to
    /// fall back to.
    fn without_baseline(self) -> String {
        const NO_BASELINE: &str =
            "there is no readable record of the files from when the box started";
        match self {
            Self::NoRepository => format!("it is not a git repository, and {NO_BASELINE}"),
            Self::GitFailed(why) | Self::Unassessed(why) => format!("{why}, and {NO_BASELINE}"),
        }
    }
}

/// VCS-mode assessment: `Some` only when `root` has a `.git` directory the
/// daemon uses (see [`crate::box_git::BoxRepo::open`]) and every git command
/// succeeds in time; any failure (no git binary, a `.git` that isn't a real
/// repository or is refused, a timeout) yields `None` and the caller falls
/// back to the activation delta.
///
/// The repository is the box's: its commands run through
/// [`crate::box_git::BoxRepo`], so no program its configuration, hooks or
/// attributes name runs, and submodules (whose repositories are not checked)
/// are not looked into. Since status then hides a submodule's own work and a
/// change to its recorded commit, a repository whose index has any submodule
/// (gitlink) is not assessed here either: the caller falls back.
#[cfg(test)]
async fn vcs_at_risk(root: &Path) -> Option<minimald_rpc::SessionDeltaResponse> {
    vcs_at_risk_or_why(root).await.ok()
}

/// [`vcs_at_risk`], with the reason when the VCS mode gives no answer.
async fn vcs_at_risk_or_why(root: &Path) -> Result<minimald_rpc::SessionDeltaResponse, VcsDecline> {
    vcs_at_risk_with(root, crate::box_git::git_supported).await
}

/// The host's git version check an assessment runs first.
type VersionCheck = fn() -> Result<(), crate::box_git::Refusal>;

/// [`vcs_at_risk_or_why`], with `supported` in place of the host's git
/// version check.
async fn vcs_at_risk_with(
    root: &Path,
    supported: VersionCheck,
) -> Result<minimald_rpc::SessionDeltaResponse, VcsDecline> {
    use crate::box_git::Refusal;
    let open_root = root.to_path_buf();
    let open = crate::traced::spawn_blocking(move || {
        crate::box_git::BoxRepo::open_with(&open_root, supported)
    });
    let repo = match tokio::time::timeout(WALK_TIMEOUT, open).await {
        Err(_) => {
            return Err(VcsDecline::GitFailed(format!(
                "checking its git repository took longer than {} seconds",
                WALK_TIMEOUT.as_secs()
            )));
        }
        Ok(Err(_)) => {
            return Err(VcsDecline::GitFailed(
                "checking its git repository stopped before it finished".to_owned(),
            ));
        }
        Ok(Ok(Ok(repo))) => Arc::new(repo),
        Ok(Ok(Err(Refusal::NoRepository))) => {
            return Err(VcsDecline::NoRepository);
        }
        Ok(Ok(Err(refusal))) => {
            tracing::debug!(
                %refusal,
                detail = refusal.detail().unwrap_or_default(),
                "workspace repository not assessed"
            );
            // The version check runs before `.git` is looked at. An old git
            // in a workspace with a `.git` leaves a repository that may hold
            // commits no one pushed, which the activation walk cannot see, so
            // it is not assessed, as for any other refusal of a repository.
            // A host git that cannot be run or read says nothing about the
            // repository, so the activation walk answers.
            let has_dot_git = std::fs::symlink_metadata(root.join(".git")).is_ok();
            return Err(match refusal {
                Refusal::OldGit(_) if !has_dot_git => VcsDecline::NoRepository,
                Refusal::HostGit(_) => VcsDecline::GitFailed(refusal.to_string()),
                _ => VcsDecline::Unassessed(refusal.to_string()),
            });
        }
    };
    // The git directory and work tree are named on the command line, so git
    // never walks up to an enclosing repository; the check stays as a guard
    // that the work tree git reports is this one.
    let top = match run_git(&repo, &["rev-parse", "--show-toplevel"]).await {
        Ok(top) => top,
        // Git sees no repository in a `.git` that holds none of its data (an
        // empty marker directory), which the walk answers for. One
        // that holds some may hold commits no one pushed: a box can damage
        // its HEAD.
        Err(VcsDecline::GitFailed(why)) if !holds_git_data(&root.join(".git")) => {
            return Err(VcsDecline::GitFailed(why));
        }
        Err(decline) => return Err(not_assessed(decline)),
    };
    if !is_same_dir(Path::new(top.trim()), root) {
        return Err(VcsDecline::NoRepository);
    }
    // Git sees a repository here, so a command in it that gives no answer (a
    // damaged object store, a timeout) leaves commits no one pushed
    // uncounted, which the walk cannot see either.
    count_at_risk(&repo).await.map_err(not_assessed)
}

/// What a destroy of `repo`'s workspace would lose, once git sees the
/// repository ([`vcs_at_risk_with`]): its uncommitted files and unpushed
/// commits.
async fn count_at_risk(
    repo: &Arc<crate::box_git::BoxRepo>,
) -> Result<minimald_rpc::SessionDeltaResponse, VcsDecline> {
    // A commit reachable only from a detached HEAD is unpushed too, so HEAD
    // is counted beside the branches when the repository has one. A
    // repository with no commit yet has no HEAD to name.
    let has_head =
        head_exists(run_git_output(repo, &["rev-parse", "--verify", "--quiet", "HEAD"]).await)?;
    // A gitlink is looked for both before the status and after it, and
    // either one declines: the status hides a submodule, so a gitlink
    // removed while it ran (by a reset in the box, say) would otherwise
    // leave an answer that never saw it.
    if gitlink_recorded(repo, has_head).await? {
        return Err(submodules_declined());
    }
    #[cfg(test)]
    assess_seam::reached(repo.root(), assess_seam::Point::BeforeStatus);
    let status = run_git(
        repo,
        &[
            "status",
            "--porcelain=v1",
            "-unormal",
            "--ignore-submodules=all",
        ],
    )
    .await?;
    #[cfg(test)]
    assess_seam::reached(repo.root(), assess_seam::Point::AfterStatus);
    // `--ignore-submodules=all` above hides everything about a submodule:
    // a staged removal of one, and a gitlink staged by `git add` of an
    // embedded repository. So a repository with a gitlink in its index or
    // in HEAD is not proven clean by it. Read after the status too, so a
    // gitlink staged while the status ran is still in the index here.
    if gitlink_recorded(repo, has_head).await? {
        return Err(submodules_declined());
    }
    let mut rev_list = vec!["rev-list"];
    if has_head {
        rev_list.push("HEAD");
    }
    rev_list.extend(["--branches", "--not", "--remotes", "--count"]);
    let count = run_git(repo, &rev_list).await?;
    let unpushed_commits = count.trim().parse::<u64>().map_err(|e| {
        VcsDecline::GitFailed(format!(
            "git rev-list printed a count that is not a number: {e}"
        ))
    })?;
    Ok(minimald_rpc::SessionDeltaResponse::Vcs {
        uncommitted: parse_porcelain(&status),
        unpushed_commits,
    })
}

/// `decline` for a repository git sees: a git command in it that gave no
/// answer leaves it not assessed ([`VcsDecline::Unassessed`]).
fn not_assessed(decline: VcsDecline) -> VcsDecline {
    match decline {
        VcsDecline::GitFailed(why) => VcsDecline::Unassessed(why),
        other => other,
    }
}

/// Whether the `.git` directory `git_dir` holds any of what git keeps
/// commits in or finds them by (`HEAD`, `refs`, `objects`,
/// `packed-refs`). An empty marker directory holds none.
fn holds_git_data(git_dir: &Path) -> bool {
    ["HEAD", "refs", "objects", "packed-refs"]
        .iter()
        .any(|name| std::fs::symlink_metadata(git_dir.join(name)).is_ok())
}

/// Whether HEAD names a commit, from `git rev-parse --verify --quiet HEAD`:
/// exit 0 is yes, and exit 1 (an unborn HEAD, in a repository with no commit
/// yet) is no. Any other outcome (another exit, a timeout, a git that could
/// not run) leaves HEAD unknown, and with it the gitlinks HEAD records and
/// the commits only HEAD reaches, so the repository is not assessed.
fn head_exists(probe: Result<std::process::Output, VcsDecline>) -> Result<bool, VcsDecline> {
    match probe {
        Ok(out) if out.status.success() => Ok(true),
        Ok(out) if out.status.code() == Some(1) => Ok(false),
        Ok(out) => Err(VcsDecline::Unassessed(format!(
            "git rev-parse HEAD failed ({})",
            out.status
        ))),
        Err(VcsDecline::GitFailed(why) | VcsDecline::Unassessed(why)) => {
            Err(VcsDecline::Unassessed(why))
        }
        Err(VcsDecline::NoRepository) => Err(VcsDecline::NoRepository),
    }
}

/// Whether the index, or HEAD when there is one, records a submodule (a
/// gitlink). Both listings are read as bytes: a path need not be UTF-8.
async fn gitlink_recorded(
    repo: &Arc<crate::box_git::BoxRepo>,
    has_head: bool,
) -> Result<bool, VcsDecline> {
    if has_gitlink(&run_git_bytes(repo, &["ls-files", "--stage", "-z"]).await?) {
        return Ok(true);
    }
    Ok(has_head && has_gitlink(&run_git_bytes(repo, &["ls-tree", "-r", "-z", "HEAD"]).await?))
}

/// The decline of a repository that records a submodule.
fn submodules_declined() -> VcsDecline {
    tracing::debug!("workspace repository has submodules; not assessed");
    VcsDecline::Unassessed("its git repository has submodules, which are not checked".to_owned())
}

/// The test seams of an assessment, around its status: a test changes the
/// repository there, as a box may while it runs. Keyed by the workspace root
/// and the point, so tests running beside each other never meet.
#[cfg(test)]
mod assess_seam {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    type Action = Box<dyn FnOnce() + Send>;

    /// Where in an assessment a seam is.
    #[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
    pub(super) enum Point {
        /// After the HEAD probe and the first gitlink check.
        BeforeStatus,
        /// After the status, before the second gitlink check.
        AfterStatus,
    }

    static ACTIONS: Mutex<Option<HashMap<(PathBuf, Point), Action>>> = Mutex::new(None);

    /// Runs `action` once, when the next assessment of `root` reaches
    /// `point`.
    pub(super) fn set(root: &Path, point: Point, action: Action) {
        ACTIONS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashMap::new)
            .insert((root.to_path_buf(), point), action);
    }

    /// Runs the action a test set for `root` at `point`, if any.
    pub(super) fn reached(root: &Path, point: Point) {
        if let Some(action) = take(root, point) {
            action();
        }
    }

    /// The action set for `root` at `point` that no assessment reached,
    /// removed.
    pub(super) fn take(root: &Path, point: Point) -> Option<Action> {
        ACTIONS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_mut()
            .and_then(|actions| actions.remove(&(root.to_path_buf(), point)))
    }
}

/// Whether `git ls-files --stage -z` or `git ls-tree -r -z` output lists a
/// gitlink (mode 160000, a submodule's recorded commit). Each entry starts
/// with its mode; the path after it is bytes, and need not be UTF-8.
fn has_gitlink(listing: &[u8]) -> bool {
    listing
        .split(|byte| *byte == 0)
        .any(|entry| entry.starts_with(b"160000 "))
}

/// Compares two directory paths by what they name rather than how they are
/// spelled: git reports the work tree with symlinks resolved (`/tmp` ->
/// `/private/tmp` on macOS), so the strings need not match even when both
/// sides mean the same directory. A path that cannot be canonicalized has
/// nothing to compare and is not a match.
fn is_same_dir(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Runs one git command in `repo`'s tree, on the blocking pool with the walk
/// timeout. The git directory and work tree are named on the command line
/// ([`crate::box_git::BoxRepo::command`]), so no setting or program of the
/// repository's runs, and the repository is checked against what those
/// settings were derived from right before and right after the command
/// ([`crate::box_git::BoxRepo::recheck`]): a change in between is
/// [`VcsDecline::Unassessed`] and the output is not used. Any other `Err`
/// says in plain words why it gave no output: spawn failure (no git
/// binary), non-zero exit, non-UTF-8 output, or timeout; in a repository
/// git sees, [`vcs_at_risk_with`] reads it as not assessed. The abandoned
/// process keeps running detached until it finishes; nothing awaits it.
async fn run_git(repo: &Arc<crate::box_git::BoxRepo>, args: &[&str]) -> Result<String, VcsDecline> {
    let sub = args.first().copied().unwrap_or_default();
    String::from_utf8(run_git_bytes(repo, args).await?).map_err(|e| {
        VcsDecline::GitFailed(format!("git {sub} printed text that is not UTF-8: {e}"))
    })
}

/// [`run_git`]'s output as bytes, for a listing of paths.
async fn run_git_bytes(
    repo: &Arc<crate::box_git::BoxRepo>,
    args: &[&str],
) -> Result<Vec<u8>, VcsDecline> {
    let sub = args.first().copied().unwrap_or_default();
    let out = run_git_output(repo, args).await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(VcsDecline::GitFailed(
            match stderr.lines().map(str::trim).find(|l| !l.is_empty()) {
                Some(line) => format!("git {sub} failed: {line}"),
                None => format!("git {sub} failed"),
            },
        ));
    }
    Ok(out.stdout)
}

/// One git command as [`run_git`] runs it, with its output whatever its
/// exit status: the caller reads the status.
async fn run_git_output(
    repo: &Arc<crate::box_git::BoxRepo>,
    args: &[&str],
) -> Result<std::process::Output, VcsDecline> {
    /// Why one command gave no output.
    enum Failed {
        Changed(crate::box_git::Refusal),
        Run(std::io::Error),
    }
    let sub = args.first().copied().unwrap_or_default();
    let mut cmd = repo.command();
    cmd.args(args);
    let checked = Arc::clone(repo);
    let task = crate::traced::spawn_blocking(move || -> Result<std::process::Output, Failed> {
        checked.recheck().map_err(Failed::Changed)?;
        let out = cmd.output().map_err(Failed::Run)?;
        checked.recheck().map_err(Failed::Changed)?;
        Ok(out)
    });
    match tokio::time::timeout(WALK_TIMEOUT, task).await {
        Err(_) => Err(VcsDecline::GitFailed(format!(
            "git {sub} took longer than {} seconds",
            WALK_TIMEOUT.as_secs()
        ))),
        Ok(Err(_)) => Err(VcsDecline::GitFailed(format!(
            "git {sub} stopped before it finished"
        ))),
        Ok(Ok(Err(Failed::Changed(refusal)))) => {
            tracing::debug!(%refusal, "workspace repository changed during its assessment");
            Err(VcsDecline::Unassessed(refusal.to_string()))
        }
        Ok(Ok(Err(Failed::Run(e)))) => Err(VcsDecline::GitFailed(format!(
            "git could not run: {}",
            plain_io_error(&e)
        ))),
        Ok(Ok(Ok(out))) => Ok(out),
    }
}

/// Renders `git status --porcelain=v1` output as the delta's `A/M/D <path>`
/// rows, sorted by path: untracked (`??`) and added entries render as `A`,
/// deletions in either column as `D`, everything else as `M`. Rename/copy
/// entries render their new path.
fn parse_porcelain(status: &str) -> Vec<String> {
    let mut rows = Vec::new();
    for line in status.lines() {
        if line.len() < 4 {
            continue;
        }
        // Format: `XY <path>` — X the index column, Y the worktree column,
        // both ASCII, so the byte split is a char split.
        let (code, path) = line.split_at(3);
        let path = match path.split_once(" -> ") {
            Some((_, new)) => new,
            None => path,
        };
        let marker = if code.starts_with("??") {
            'A'
        } else if code[..2].contains('D') {
            'D'
        } else if code[..2].contains('A') {
            'A'
        } else {
            'M'
        };
        rows.push(format!("{marker} {path}"));
    }
    rows.sort_by(|a, b| a[2..].cmp(&b[2..]));
    rows
}

/// Walks `root` without following symlinks (walkdir's default), recording
/// every non-directory entry keyed by its root-relative path. A symlink is
/// recorded via its own metadata — never traversed, even when it points at a
/// directory — so links out of the root or link cycles cannot widen or wedge
/// the walk. The root-level `.git` directory is skipped entirely (see the
/// module docs for the tradeoff). Unreadable entries fail the whole
/// snapshot: a partial baseline would misreport their contents as added
/// later.
fn snapshot(root: &Path) -> Result<Snapshot, Unread> {
    let mut out = Snapshot::new();
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| !(e.depth() == 1 && e.file_name() == ".git"))
    {
        let entry = entry.map_err(|e| Unread::of_walk(root, &e))?;
        if entry.file_type().is_dir() {
            continue;
        }
        // With symlink-following off, this is the entry's own (symlink)
        // metadata, matching what the walk saw rather than the link target.
        let meta = entry.metadata().map_err(|e| Unread::of_walk(root, &e))?;
        let digest = if entry.file_type().is_file() && meta.len() <= DIGEST_CAP_BYTES {
            Some(hash_file(entry.path()).map_err(|e| Unread {
                path: entry.path().to_path_buf(),
                error: plain_io_error(&e),
            })?)
        } else {
            None
        };
        let rel = entry
            .path()
            .strip_prefix(root)
            .expect("walk stays under root")
            .to_path_buf();
        out.insert(
            rel,
            Sig {
                len: meta.len(),
                mtime: meta.modified().ok(),
                digest,
            },
        );
    }
    Ok(out)
}

fn hash_file(path: &Path) -> std::io::Result<blake3::Hash> {
    let mut hasher = blake3::Hasher::new();
    hasher.update_reader(std::fs::File::open(path)?)?;
    Ok(hasher.finalize())
}

/// The added + modified half of [`diff`], as relative paths instead of
/// rendered rows: what an archive of "the changes" should contain. Sorted by
/// path via the snapshot's `BTreeMap` order.
fn changed_rel_paths(before: &Snapshot, after: &Snapshot) -> Vec<PathBuf> {
    after
        .iter()
        .filter(|(path, sig)| before.get(*path) != Some(*sig))
        .map(|(path, _)| path.clone())
        .collect()
}

/// Writes a zstd-compressed tar of `files` (paths relative to `root`) at
/// `dest`, creating the destination directory on demand. Fails eagerly on the
/// first unreadable file rather than shipping a partial archive — the caller
/// treats any error as "nothing was saved".
fn write_archive(root: &Path, files: &[PathBuf], dest: &Path) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let out = std::fs::File::create(dest)?;
    let encoder = zstd::stream::Encoder::new(out, zstd::DEFAULT_COMPRESSION_LEVEL)?;
    let mut tar = tar::Builder::new(encoder);
    for rel in files {
        tar.append_path_with_name(root.join(rel), rel)?;
    }
    tar.into_inner()?.finish()?.sync_all()
}

fn diff(before: &Snapshot, after: &Snapshot) -> Vec<String> {
    let mut rows = Vec::new();
    for (path, sig) in after {
        match before.get(path) {
            None => rows.push(format!("A {}", path.display())),
            Some(old) if old != sig => rows.push(format!("M {}", path.display())),
            Some(_) => {}
        }
    }
    for path in before.keys() {
        if !after.contains_key(path) {
            rows.push(format!("D {}", path.display()));
        }
    }
    rows.sort_by(|a, b| a[2..].cmp(&b[2..]));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, contents: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    #[test]
    fn diff_reports_adds_modifies_and_deletes_sorted_by_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "kept.txt", "same");
        write(root, "sub/edited.txt", "v1");
        write(root, "removed.txt", "bye");

        let before = snapshot(root).unwrap();
        write(root, "sub/edited.txt", "v2 longer");
        write(root, "added.txt", "new");
        std::fs::remove_file(root.join("removed.txt")).unwrap();
        let after = snapshot(root).unwrap();

        assert_eq!(
            diff(&before, &after),
            vec![
                "A added.txt".to_string(),
                "D removed.txt".to_string(),
                "M sub/edited.txt".to_string(),
            ],
        );
    }

    #[test]
    fn unchanged_workspace_diffs_empty() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a/b.txt", "x");
        let snap = snapshot(dir.path()).unwrap();
        assert!(diff(&snap, &snapshot(dir.path()).unwrap()).is_empty());
        assert_eq!(snap.len(), 1);
    }

    #[test]
    fn empty_added_directory_is_not_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let before = snapshot(dir.path()).unwrap();
        std::fs::create_dir(dir.path().join("newdir")).unwrap();
        assert!(diff(&before, &snapshot(dir.path()).unwrap()).is_empty());
    }

    #[test]
    fn changed_rel_paths_reports_added_and_modified_but_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "kept.txt", "same");
        write(root, "sub/edited.txt", "v1");
        write(root, "removed.txt", "bye");

        let before = snapshot(root).unwrap();
        write(root, "sub/edited.txt", "v2 longer");
        write(root, "added.txt", "new");
        std::fs::remove_file(root.join("removed.txt")).unwrap();
        let after = snapshot(root).unwrap();

        assert_eq!(
            changed_rel_paths(&before, &after),
            vec![PathBuf::from("added.txt"), PathBuf::from("sub/edited.txt")],
        );
    }

    /// The archive writer creates the destination directory on demand and
    /// packs exactly the given files, keyed inside the tar by their
    /// workspace-relative paths.
    #[test]
    fn write_archive_packs_exactly_the_changed_files() {
        use std::io::Read as _;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        write(&root, "unchanged.txt", "not archived");
        write(&root, "added.txt", "new");
        write(&root, "sub/edited.txt", "v2");

        let files = vec![PathBuf::from("added.txt"), PathBuf::from("sub/edited.txt")];
        // `archives/` does not exist yet — the writer must create it.
        let dest = dir
            .path()
            .join("archives")
            .join("s-20260101T000000Z.tar.zst");
        write_archive(&root, &files, &dest).unwrap();

        let mut archive =
            tar::Archive::new(zstd::Decoder::new(std::fs::File::open(&dest).unwrap()).unwrap());
        let mut entries = std::collections::BTreeMap::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            let mut contents = String::new();
            entry.read_to_string(&mut contents).unwrap();
            entries.insert(path, contents);
        }
        assert_eq!(
            entries,
            [
                (PathBuf::from("added.txt"), "new".to_string()),
                (PathBuf::from("sub/edited.txt"), "v2".to_string()),
            ]
            .into_iter()
            .collect(),
        );
    }

    /// An unwritable destination surfaces as an error (here: the would-be
    /// archives directory is blocked by a regular file), and a missing source
    /// file does too — the caller must be able to tell nothing was saved.
    #[test]
    fn write_archive_surfaces_errors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        write(&root, "a.txt", "x");

        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "not a directory").unwrap();
        assert!(
            write_archive(
                &root,
                &[PathBuf::from("a.txt")],
                &blocker.join("nested.tar.zst"),
            )
            .is_err(),
            "a file where the destination directory should be must error",
        );

        assert!(
            write_archive(
                &root,
                &[PathBuf::from("does-not-exist.txt")],
                &dir.path().join("out.tar.zst"),
            )
            .is_err(),
            "an unreadable source file must error",
        );
    }

    /// The CodeRabbit regression: an edit that keeps the byte length AND
    /// restores the mtime must still be reported, via the content digest.
    #[test]
    fn same_length_mtime_preserved_edit_is_reported_as_modified() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "sneaky.txt", "aaaa");
        let orig_mtime = std::fs::metadata(root.join("sneaky.txt"))
            .unwrap()
            .modified()
            .unwrap();
        let before = snapshot(root).unwrap();

        write(root, "sneaky.txt", "bbbb");
        let file = std::fs::File::options()
            .write(true)
            .open(root.join("sneaky.txt"))
            .unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(orig_mtime))
            .unwrap();
        drop(file);
        // The metadata guard must be genuinely defeated for this test to
        // prove anything: same length, same mtime as the baseline.
        let meta = std::fs::metadata(root.join("sneaky.txt")).unwrap();
        assert_eq!(meta.len(), 4);
        assert_eq!(meta.modified().unwrap(), orig_mtime);

        assert_eq!(
            diff(&before, &snapshot(root).unwrap()),
            vec!["M sneaky.txt".to_string()],
        );
    }

    /// The root `.git` directory is invisible to the walk: git-internal churn
    /// must not appear in the delta, while a working-tree change — and a
    /// nested (vendored) `.git` — still must.
    #[test]
    fn root_git_dir_is_excluded_from_the_delta() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, ".git/index", "v1");
        write(root, "tracked.txt", "v1");
        let before = snapshot(root).unwrap();
        assert!(
            !before.keys().any(|p| p.starts_with(".git")),
            "the baseline must not contain root .git entries",
        );

        write(root, ".git/index", "v2 grown");
        write(root, ".git/objects/aa/blob", "obj");
        write(root, "tracked.txt", "v2 longer");
        write(root, "vendor/dep/.git/config", "vendored");
        let after = snapshot(root).unwrap();

        assert_eq!(
            diff(&before, &after),
            vec![
                "M tracked.txt".to_string(),
                "A vendor/dep/.git/config".to_string(),
            ],
        );
    }

    /// Porcelain-v1 status codes map onto the delta's `A/M/D` marker style,
    /// sorted by path: untracked and added are `A`, deletions in either
    /// column are `D`, edits (staged or not) are `M`, and renames render
    /// their new path.
    #[test]
    fn parse_porcelain_maps_status_codes_to_delta_markers() {
        let status = "?? new.txt\n M edited.txt\nM  staged.txt\nD  gone.txt\n\
                      A  staged-add.txt\nR  old.txt -> renamed.txt\n";
        assert_eq!(
            parse_porcelain(status),
            vec![
                "M edited.txt".to_string(),
                "D gone.txt".to_string(),
                "A new.txt".to_string(),
                "M renamed.txt".to_string(),
                "A staged-add.txt".to_string(),
                "M staged.txt".to_string(),
            ],
        );
        assert!(parse_porcelain("").is_empty());
    }

    /// A box with no baseline whose tree is not a git repository: the check
    /// of a box that is not running answers `Unchecked`, naming the tree and
    /// both reasons. A baseline walk that timed out (`Armed(None)`) and a box
    /// that an earlier daemon finalized with no sidecar reach this answer.
    #[tokio::test]
    async fn assess_baseline_first_without_baseline_or_repository_is_unchecked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.txt"), b"kept").unwrap();
        let root = dir.path().to_path_buf();
        assert_eq!(
            assess_baseline_first(root.clone(), None).await,
            minimald_rpc::SessionDeltaResponse::Unchecked {
                path: root.display().to_string(),
                error: "it is not a git repository, and there is no readable record of the \
                        files from when the box started"
                    .to_owned(),
            }
        );
    }

    /// The VCS assessment ladder against a real repository: committed but
    /// unpushed work is at risk via the commit count, pushing makes the
    /// tree proven-clean, new work lists as uncommitted — and a `.git`
    /// that is not a repository (the e2e seed's marker dir) declines VCS
    /// mode so the caller falls back to the activation delta.
    #[tokio::test]
    async fn vcs_at_risk_distinguishes_clean_uncommitted_and_unpushed() {
        use minimald_rpc::SessionDeltaResponse as R;

        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            eprintln!("skipping: no git binary in this environment");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "tracked.txt", "v1");
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-b", "main"]);
        git(&["add", "-A"]);
        git(&["commit", "-m", "initial"]);

        // Committed but nowhere pushed: the commit itself is at risk.
        assert_eq!(
            vcs_at_risk(root).await,
            Some(R::Vcs {
                uncommitted: vec![],
                unpushed_commits: 1
            }),
        );

        // Push to a bare remote: proven clean.
        let bare = tempfile::tempdir().unwrap();
        let init = std::process::Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(bare.path())
            .output()
            .unwrap();
        assert!(init.status.success(), "git init --bare failed");
        git(&["remote", "add", "origin", bare.path().to_str().unwrap()]);
        git(&["push", "origin", "main"]);
        assert_eq!(
            vcs_at_risk(root).await,
            Some(R::Vcs {
                uncommitted: vec![],
                unpushed_commits: 0
            }),
        );

        // New work since: an edit and an untracked file list as at risk.
        write(root, "tracked.txt", "v2");
        write(root, "wip.txt", "unsaved");
        assert_eq!(
            vcs_at_risk(root).await,
            Some(R::Vcs {
                uncommitted: vec!["M tracked.txt".to_string(), "A wip.txt".to_string()],
                unpushed_commits: 0
            }),
        );

        // An empty `.git` marker dir is not a repository: VCS mode declines.
        // Nested inside the repo above, so this holds wherever the tempdir
        // lives — including under a `TMPDIR` that is itself in a checkout,
        // where git would otherwise answer for the enclosing repo.
        let fake = root.join("not-a-repo");
        std::fs::create_dir(&fake).unwrap();
        std::fs::create_dir(fake.join(".git")).unwrap();
        assert_eq!(vcs_at_risk(&fake).await, None);

        // Nor does a directory that is merely *inside* a repository report
        // that repository's state as its own.
        let plain = root.join("no-marker");
        std::fs::create_dir(&plain).unwrap();
        assert_eq!(vcs_at_risk(&plain).await, None);
    }

    /// The assessment runs in the box's repository without running any program
    /// its configuration, hooks or attributes name, and declines a repository
    /// whose `.git` leads out of the workspace.
    #[tokio::test]
    async fn vcs_at_risk_runs_no_program_the_repository_names() {
        use crate::box_git::test_fixture::{Hostile, git_available};
        use minimald_rpc::SessionDeltaResponse as R;

        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let fixture = Hostile::new();
        fixture.touch();
        assert_eq!(
            vcs_at_risk(&fixture.root).await,
            Some(R::Vcs {
                uncommitted: vec![],
                unpushed_commits: 2
            }),
        );
        assert_eq!(fixture.ran(), Vec::<String>::new());

        let linked = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(fixture.root.join(".git"), linked.path().join(".git")).unwrap();
        assert_eq!(vcs_at_risk(linked.path()).await, None);
        assert_eq!(fixture.ran(), Vec::<String>::new());
    }

    /// A repository with a submodule is not assessed by git: status leaves
    /// submodules out, so an uncommitted edit inside one would otherwise be
    /// reported as no work at risk. The control: the same superproject
    /// without the submodule is assessed, and plain git sees the edit.
    #[tokio::test]
    async fn vcs_at_risk_declines_a_repository_with_a_submodule() {
        use crate::box_git::test_fixture::{git_available, plain_git, run};
        use minimald_rpc::SessionDeltaResponse as R;

        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        let root = dir.path().join("workspace");
        std::fs::create_dir(&sub).unwrap();
        std::fs::create_dir(&root).unwrap();
        let git = |cwd: &Path, args: &[&str]| {
            let mut cmd = plain_git(cwd);
            cmd.args(args);
            run(cmd)
        };
        git(&sub, &["init", "-q", "-b", "main"]);
        write(&sub, "s.txt", "s1");
        git(&sub, &["add", "-A"]);
        git(&sub, &["commit", "-q", "-m", "sub"]);
        git(&root, &["init", "-q", "-b", "main"]);
        write(&root, "top.txt", "t1");
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-q", "-m", "top"]);
        assert_eq!(
            vcs_at_risk(&root).await,
            Some(R::Vcs {
                uncommitted: vec![],
                unpushed_commits: 1
            }),
        );

        git(
            &root,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub.to_str().unwrap(),
                "sub",
            ],
        );
        git(&root, &["commit", "-q", "-m", "add sub"]);
        write(&root.join("sub"), "s.txt", "uncommitted");
        assert_eq!(vcs_at_risk(&root).await, None);

        // Control: plain git reports the submodule's work.
        let status = git(&root, &["status", "--porcelain=v1"]);
        assert!(status.contains(" M sub"), "{status:?}");
    }

    /// A staged removal of a submodule is not reported clean: the index has
    /// no gitlink then, but HEAD has, so the repository is not assessed.
    /// The control: plain git shows the staged removal, and once it is
    /// committed (no gitlink in the index or in HEAD) the repository is
    /// assessed.
    #[tokio::test]
    async fn vcs_at_risk_declines_a_staged_submodule_removal() {
        use crate::box_git::test_fixture::{git_available, plain_git, run};
        use minimald_rpc::SessionDeltaResponse as R;

        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let git = |args: &[&str]| {
            let mut cmd = plain_git(root);
            cmd.args(args);
            run(cmd)
        };
        git(&["init", "-q", "-b", "main"]);
        write(root, "top.txt", "t1");
        git(&["add", "top.txt"]);
        let gitlink = format!("160000,{},sub", "1".repeat(40));
        git(&["update-index", "--add", "--cacheinfo", &gitlink]);
        git(&["commit", "-q", "-m", "with sub"]);
        git(&["update-index", "--force-remove", "sub"]);

        let status = git(&["status", "--porcelain=v1"]);
        assert!(status.contains("D  sub"), "{status:?}");
        let declined = vcs_at_risk_or_why(root).await;
        assert!(
            matches!(&declined, Err(VcsDecline::Unassessed(why)) if why.contains("submodules")),
            "{declined:?}"
        );

        git(&["commit", "-q", "-m", "drop sub"]);
        assert_eq!(
            vcs_at_risk(root).await,
            Some(R::Vcs {
                uncommitted: vec![],
                unpushed_commits: 2
            }),
        );
    }

    /// The HEAD probe reads only exit 1 as an unborn HEAD. Any other exit,
    /// and a probe that timed out or could not run, leaves the repository
    /// not assessed, rather than skipping the HEAD gitlink scan and the
    /// commits only HEAD reaches. (An unborn HEAD read through the entry
    /// point is `a_detached_head_commit_counts_as_unpushed`'s first case.)
    #[test]
    fn the_head_probe_reads_only_exit_1_as_unborn() {
        use std::os::unix::process::ExitStatusExt as _;

        let exited = |code: i32| std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        assert_eq!(head_exists(Ok(exited(0))), Ok(true));
        assert_eq!(head_exists(Ok(exited(1))), Ok(false));
        assert!(matches!(
            head_exists(Ok(exited(128))),
            Err(VcsDecline::Unassessed(_))
        ));
        for why in [
            "git rev-parse took longer than 5 seconds",
            "git rev-parse stopped before it finished",
            "git could not run: no such file or directory",
        ] {
            assert_eq!(
                head_exists(Err(VcsDecline::GitFailed(why.to_owned()))),
                Err(VcsDecline::Unassessed(why.to_owned()))
            );
        }
    }

    /// A gitlink staged while the assessment runs (`git add` of an embedded
    /// repository in the box, after the HEAD probe and before the status) is
    /// caught: the status hides it, and the gitlink listings are read after
    /// the status. The control: status with `--ignore-submodules=all` does
    /// not list the staged gitlink, and plain status does.
    #[tokio::test]
    async fn a_gitlink_staged_during_the_assessment_is_caught() {
        use crate::box_git::test_fixture::{git_available, plain_git, run};

        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        let inner = root.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        let git = |cwd: &Path, args: &[&str]| {
            let mut cmd = plain_git(cwd);
            cmd.args(args);
            run(cmd)
        };
        git(&root, &["init", "-q", "-b", "main"]);
        write(&root, "top.txt", "t1");
        git(&root, &["add", "top.txt"]);
        git(&root, &["commit", "-q", "-m", "top"]);
        git(&inner, &["init", "-q", "-b", "main"]);
        write(&inner, "x.txt", "x");
        git(&inner, &["add", "x.txt"]);
        git(&inner, &["commit", "-q", "-m", "inner"]);

        let add_root = root.clone();
        assess_seam::set(
            &root,
            assess_seam::Point::BeforeStatus,
            Box::new(move || {
                let mut add = plain_git(&add_root);
                add.args(["-c", "advice.addEmbeddedRepo=false", "add", "inner"]);
                run(add);
            }),
        );
        let declined = vcs_at_risk_or_why(&root).await;
        assert!(
            matches!(&declined, Err(VcsDecline::Unassessed(why)) if why.contains("submodules")),
            "{declined:?}"
        );

        let hidden = git(
            &root,
            &["status", "--porcelain=v1", "--ignore-submodules=all"],
        );
        assert!(!hidden.contains("inner"), "{hidden:?}");
        let plain = git(&root, &["status", "--porcelain=v1"]);
        assert!(plain.contains("A  inner"), "{plain:?}");
    }

    /// A gitlink removed while the assessment runs (a reset in the box to a
    /// commit without the submodule, after the status and before the
    /// gitlink listings read after it) cannot make the assessment read clean:
    /// the listings read before the status decline it, so it never reaches
    /// the status, and the reset set for after the status is still pending.
    /// Without that first check, the status (which hides the submodule) and
    /// the later listings (which no longer show it) would answer no
    /// uncommitted files and no unpushed commits. The control: once the
    /// reset is done, the submodule's directory is untracked work, so a
    /// fresh assessment never reads clean.
    #[tokio::test]
    async fn a_gitlink_removed_during_the_assessment_is_caught() {
        use crate::box_git::test_fixture::{git_available, plain_git, run};
        use minimald_rpc::SessionDeltaResponse as R;

        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        let inner = root.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        let git = |cwd: &Path, args: &[&str]| {
            let mut cmd = plain_git(cwd);
            cmd.args(args);
            run(cmd)
        };
        git(&root, &["init", "-q", "-b", "main"]);
        write(&root, "top.txt", "t1");
        git(&root, &["add", "top.txt"]);
        git(&root, &["commit", "-q", "-m", "top"]);
        git(&inner, &["init", "-q", "-b", "main"]);
        write(&inner, "x.txt", "x");
        git(&inner, &["add", "x.txt"]);
        git(&inner, &["commit", "-q", "-m", "inner, never pushed"]);
        git(
            &root,
            &["-c", "advice.addEmbeddedRepo=false", "add", "inner"],
        );
        git(&root, &["commit", "-q", "-m", "submodule"]);
        git(&root, &["update-ref", "refs/remotes/origin/main", "HEAD"]);

        let reset_root = root.clone();
        assess_seam::set(
            &root,
            assess_seam::Point::AfterStatus,
            Box::new(move || {
                let mut reset = plain_git(&reset_root);
                reset.args(["reset", "-q", "--mixed", "HEAD~1"]);
                run(reset);
            }),
        );
        let declined = vcs_at_risk_or_why(&root).await;
        assert!(
            matches!(&declined, Err(VcsDecline::Unassessed(why)) if why.contains("submodules")),
            "{declined:?}"
        );
        let reset = assess_seam::take(&root, assess_seam::Point::AfterStatus)
            .expect("the assessment declined before its status");
        reset();

        let after = vcs_at_risk_or_why(&root).await;
        assert!(
            matches!(
                &after,
                Ok(R::Vcs { uncommitted, unpushed_commits: 0 })
                    if uncommitted.iter().any(|row| row.contains("inner"))
            ),
            "{after:?}"
        );
    }

    /// A destroy of a running box whose repository the daemon did not
    /// assess (one with a submodule, or one on a host whose git is older
    /// than the daemon uses) is not told the box is clean when no file
    /// changed since activation: the walk leaves `.git` out, so it cannot
    /// see an unpushed commit. The controls: the same history with neither
    /// is assessed and counts the commit, and an old git in a workspace with
    /// no `.git` leaves the answer to the walk.
    #[tokio::test]
    async fn assess_does_not_call_an_unassessed_repository_clean() {
        use crate::box_git::Refusal;
        use crate::box_git::test_fixture::{git_available, plain_git, run};
        use minimald_rpc::SessionDeltaResponse as R;

        /// What stops the assessment, if anything.
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Case {
            Submodule,
            OldGit,
            Neither,
        }
        fn old_git() -> Result<(), Refusal> {
            Err(Refusal::OldGit("git version 2.31.0".to_owned()))
        }

        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        for case in [Case::Submodule, Case::OldGit, Case::Neither] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().to_path_buf();
            let git = |args: &[&str]| {
                let mut cmd = plain_git(&root);
                cmd.args(args);
                run(cmd)
            };
            git(&["init", "-q", "-b", "main"]);
            write(&root, "top.txt", "t1");
            git(&["add", "top.txt"]);
            if case == Case::Submodule {
                let gitlink = format!("160000,{},sub", "1".repeat(40));
                git(&["update-index", "--add", "--cacheinfo", &gitlink]);
            }
            git(&["commit", "-q", "-m", "one"]);
            let delta = DeltaSource::arm(root.clone())
                .await
                .expect("an armed baseline");
            git(&["commit", "-q", "--allow-empty", "-m", "not pushed"]);
            assert_eq!(
                delta.changed_files().await,
                Some(vec![]),
                "the walk sees no change"
            );

            let supported: VersionCheck = if case == Case::OldGit {
                old_git
            } else {
                crate::box_git::git_supported
            };
            let resp = assess_with(root.clone(), Some(delta), supported).await;
            match case {
                Case::Submodule | Case::OldGit => match resp {
                    R::Unchecked { path, error } => {
                        assert_eq!(path, root.display().to_string());
                        let why = if case == Case::Submodule {
                            "submodules"
                        } else {
                            "2.31.0"
                        };
                        assert!(
                            error.contains(why) && error.contains("not pushed"),
                            "{case:?}: {error}"
                        );
                    }
                    other => panic!("{case:?}: expected Unchecked, got {other:?}"),
                },
                Case::Neither => assert_eq!(
                    resp,
                    R::Vcs {
                        uncommitted: vec![],
                        unpushed_commits: 2
                    }
                ),
            }
        }

        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "plain.txt", "p");
        let delta = DeltaSource::arm(dir.path().to_path_buf())
            .await
            .expect("an armed baseline");
        assert_eq!(
            assess_with(dir.path().to_path_buf(), Some(delta), old_git).await,
            R::ChangedSinceActivation { rows: vec![] }
        );
    }

    /// A repository git cannot read to the end, as a box can leave it, is
    /// not called clean by an empty walk: a commit no one pushed that is
    /// corrupt fails the listing of HEAD, and a HEAD that is not a ref or a
    /// commit makes git see no repository. Both answer `Unchecked`. The
    /// controls: the same history undamaged counts both commits, and an
    /// empty `.git` marker, which git sees no repository in either, leaves
    /// the answer to the walk.
    #[tokio::test]
    async fn assess_does_not_call_a_damaged_repository_clean() {
        use crate::box_git::test_fixture::{git_available, plain_git, run};
        use minimald_rpc::SessionDeltaResponse as R;
        use std::os::unix::fs::PermissionsExt as _;

        /// What is done to the repository after the unpushed commit.
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Damage {
            CorruptCommit,
            BadHead,
            Nothing,
        }

        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        for damage in [Damage::CorruptCommit, Damage::BadHead, Damage::Nothing] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().to_path_buf();
            let git = |args: &[&str]| {
                let mut cmd = plain_git(&root);
                cmd.args(args);
                run(cmd)
            };
            git(&["init", "-q", "-b", "main"]);
            write(&root, "top.txt", "t1");
            git(&["add", "top.txt"]);
            git(&["commit", "-q", "-m", "one"]);
            let delta = DeltaSource::arm(root.clone())
                .await
                .expect("an armed baseline");
            git(&["commit", "-q", "--allow-empty", "-m", "not pushed"]);
            let head = git(&["rev-parse", "HEAD"]).trim().to_owned();
            match damage {
                Damage::CorruptCommit => {
                    let object = root.join(".git/objects").join(&head[..2]).join(&head[2..]);
                    std::fs::set_permissions(&object, std::fs::Permissions::from_mode(0o644))
                        .unwrap();
                    std::fs::write(&object, "garbage").unwrap();
                }
                Damage::BadHead => std::fs::write(root.join(".git/HEAD"), "garbage\n").unwrap(),
                Damage::Nothing => {}
            }
            assert_eq!(
                delta.changed_files().await,
                Some(vec![]),
                "{damage:?}: the walk sees no change"
            );

            let resp = assess(root.clone(), Some(delta)).await;
            match damage {
                Damage::CorruptCommit | Damage::BadHead => match resp {
                    R::Unchecked { path, error } => {
                        assert_eq!(path, root.display().to_string());
                        assert!(
                            error.contains("failed") && error.contains("not pushed"),
                            "{damage:?}: {error}"
                        );
                    }
                    other => panic!("{damage:?}: expected Unchecked, got {other:?}"),
                },
                Damage::Nothing => assert_eq!(
                    resp,
                    R::Vcs {
                        uncommitted: vec![],
                        unpushed_commits: 2
                    }
                ),
            }
        }

        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "plain.txt", "p");
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let delta = DeltaSource::arm(dir.path().to_path_buf())
            .await
            .expect("an armed baseline");
        assert_eq!(
            assess(dir.path().to_path_buf(), Some(delta)).await,
            R::ChangedSinceActivation { rows: vec![] }
        );
    }

    /// A tracked path that is not UTF-8 (Linux allows one) does not stop the
    /// assessment: the index listing is read as bytes. The control: that
    /// listing is not UTF-8.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn vcs_at_risk_reads_a_path_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt as _;

        use crate::box_git::test_fixture::{git_available, plain_git, run};
        use minimald_rpc::SessionDeltaResponse as R;

        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let name = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
        std::fs::write(root.join(name), "x").unwrap();
        let mut init = plain_git(root);
        init.args(["init", "-q", "-b", "main"]);
        run(init);
        let mut add = plain_git(root);
        add.arg("add").arg(name);
        run(add);
        let mut commit = plain_git(root);
        commit.args(["commit", "-q", "-m", "one"]);
        run(commit);

        let listing = plain_git(root)
            .args(["ls-files", "--stage", "-z"])
            .output()
            .unwrap();
        assert!(String::from_utf8(listing.stdout).is_err());
        assert_eq!(
            vcs_at_risk(root).await,
            Some(R::Vcs {
                uncommitted: vec![],
                unpushed_commits: 1
            }),
        );
    }

    /// A configuration that changes after the repository was opened is
    /// caught at the next command: its output is not used, and the
    /// repository counts as not assessed. The control: put back, the same
    /// command answers.
    #[tokio::test]
    async fn a_repository_changed_during_its_assessment_is_unassessed() {
        use crate::box_git::test_fixture::{git_available, plain_git, run};

        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut init = plain_git(dir.path());
        init.args(["init", "-q"]);
        run(init);
        let repo = Arc::new(crate::box_git::BoxRepo::open(dir.path()).unwrap());
        let config = dir.path().join(".git/config");
        let original = std::fs::read(&config).unwrap();
        let mut added = original.clone();
        added.extend_from_slice(b"[filter \"late\"]\n\tclean = /bin/false\n");
        std::fs::write(&config, &added).unwrap();
        let args = ["rev-parse", "--show-toplevel"];
        let changed = run_git(&repo, &args).await;
        assert!(
            matches!(&changed, Err(VcsDecline::Unassessed(_))),
            "{changed:?}"
        );
        std::fs::write(&config, &original).unwrap();
        assert!(run_git(&repo, &args).await.is_ok());
    }

    /// An io error reads in plain words after a colon: no `(os error N)`,
    /// and a lower-case first letter.
    #[test]
    fn plain_io_error_drops_the_os_code_and_lowers_the_first_letter() {
        let e = std::io::Error::from_raw_os_error(13);
        assert_eq!(plain_io_error(&e), "permission denied");
        let e = std::io::Error::other("Disk on fire");
        assert_eq!(plain_io_error(&e), "disk on fire");
    }

    /// A commit reachable only from a detached HEAD counts as unpushed, and
    /// a repository with no commit yet still answers.
    #[tokio::test]
    async fn a_detached_head_commit_counts_as_unpushed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(args)
                .current_dir(&root)
                .output()
                .expect("git runs")
        };
        if !git(&["init", "-q"]).status.success() {
            eprintln!("skipping: git is not available");
            return;
        }
        assert!(
            matches!(
                vcs_at_risk_or_why(&root).await,
                Ok(minimald_rpc::SessionDeltaResponse::Vcs {
                    unpushed_commits: 0,
                    ..
                })
            ),
            "a repository with no commit answers"
        );
        write(&root, "a.txt", "1");
        assert!(git(&["add", "a.txt"]).status.success());
        assert!(git(&["commit", "-q", "-m", "one"]).status.success());
        assert!(git(&["checkout", "-q", "--detach"]).status.success());
        assert!(
            git(&["branch", "-q", "-D", "master"]).status.success()
                || git(&["branch", "-q", "-D", "main"]).status.success()
        );
        write(&root, "b.txt", "2");
        assert!(git(&["add", "b.txt"]).status.success());
        assert!(git(&["commit", "-q", "-m", "two"]).status.success());
        assert!(
            matches!(
                vcs_at_risk_or_why(&root).await,
                Ok(minimald_rpc::SessionDeltaResponse::Vcs {
                    unpushed_commits: 2,
                    ..
                })
            ),
            "both commits are only on the detached HEAD"
        );
    }

    /// gominimal/minimal#3994: for a box that is not running, a first-launch
    /// baseline decides. A tree whose git state was already dirty when the
    /// box first launched, and that is unchanged since, has no changed files.
    #[tokio::test]
    async fn a_stopped_box_with_a_baseline_ignores_a_dirty_git_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(&root)
                .output()
                .expect("git runs")
        };
        if !git(&["init", "-q"]).status.success() {
            eprintln!("skipping: git is not available");
            return;
        }
        write(&root, "uncommitted.txt", "dirty before the box started");
        let delta = DeltaSource::arm(root.clone())
            .await
            .expect("an armed baseline");

        assert_eq!(
            assess_baseline_first(root.clone(), Some(Arc::clone(&delta))).await,
            minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows: Vec::new() },
            "unchanged since the first launch"
        );
        // A file the box adds after its launch is still a changed file.
        write(&root, "made-in-the-box.txt", "new");
        assert!(matches!(
            assess_baseline_first(root.clone(), Some(delta)).await,
            minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows } if !rows.is_empty()
        ));
    }

    /// gominimal/minimal#3991: a walk that cannot read a directory names
    /// that directory and the failure, so the client can say what failed.
    #[tokio::test]
    async fn a_failed_re_walk_names_the_path_and_the_failure() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        write(&root, "kept.txt", "same");
        let delta = DeltaSource::arm(root.clone())
            .await
            .expect("an armed baseline");
        let locked = root.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&locked).is_ok() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            eprintln!("skipping: this user reads a directory with mode 000");
            return;
        }
        let resp = assess(root.clone(), Some(delta)).await;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            resp,
            minimald_rpc::SessionDeltaResponse::Unchecked {
                path: locked.display().to_string(),
                error: "permission denied".to_owned(),
            }
        );
    }

    /// Symlinks are entries, never traversal: a link out of the root must not
    /// pull outside files into the snapshot, and a link cycle must not wedge
    /// the walk.
    #[test]
    fn symlinks_are_recorded_but_never_traversed() {
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "secret.txt", "outside");

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "real.txt", "inside");
        std::os::unix::fs::symlink(outside.path(), root.join("escape")).unwrap();
        std::os::unix::fs::symlink(root, root.join("cycle")).unwrap();

        let snap = snapshot(root).unwrap();
        let paths: Vec<_> = snap.keys().cloned().collect();
        assert_eq!(
            paths,
            vec![
                PathBuf::from("cycle"),
                PathBuf::from("escape"),
                PathBuf::from("real.txt"),
            ],
        );
        // Nothing behind the links was walked.
        assert!(!snap.keys().any(|p| p.to_string_lossy().contains("secret")));
    }

    /// The sidecar round-trip is behavior-preserving: a reloaded baseline
    /// detects the same changes the original would have — including a
    /// same-length, mtime-preserving edit, which only survives if the
    /// content digests came back intact.
    #[test]
    fn sidecar_round_trip_preserves_change_detection() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "kept.txt", "same");
        write(root, "edited.txt", "v1");

        let source = Arc::new(DeltaSource {
            root: root.to_path_buf(),
            baseline: snapshot(root).unwrap(),
        });
        let bytes = to_sidecar_bytes(Some(&source)).unwrap();
        let loaded = from_sidecar_bytes(&bytes, root.to_path_buf())
            .unwrap()
            .expect("an armed baseline must reload as armed");

        // A same-length edit with the original mtime restored: only the
        // digest can tell, so this proves digests survived the round-trip.
        let edited = root.join("edited.txt");
        let mtime = std::fs::metadata(&edited).unwrap().modified().unwrap();
        std::fs::write(&edited, "v2").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&edited)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        write(root, "added.txt", "new");

        assert_eq!(
            diff(&loaded.baseline, &snapshot(root).unwrap()),
            vec!["A added.txt".to_string(), "M edited.txt".to_string()],
        );
    }

    /// A persisted failed arm reloads as a failed arm, and unreadable
    /// payloads — corrupt bytes or an unknown format version — error so
    /// the caller can fall back to arming afresh.
    #[test]
    fn sidecar_reproduces_failed_arms_and_rejects_unreadable_payloads() {
        let bytes = to_sidecar_bytes(None).unwrap();
        assert!(
            from_sidecar_bytes(&bytes, PathBuf::from("/w"))
                .unwrap()
                .is_none()
        );

        assert!(from_sidecar_bytes(b"not json", PathBuf::from("/w")).is_err());
        assert!(
            from_sidecar_bytes(br#"{"version":999,"baseline":null}"#, PathBuf::from("/w")).is_err()
        );
    }
}
