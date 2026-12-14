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
    /// The commits the workspace's refs and HEAD named when the box started
    /// (#4179), so a stopped box's report can name the commits made in the
    /// box that no remote has, without counting work that was already
    /// unpushed at the start (#3994). Empty when the workspace was not a git
    /// repository then. `None` when git did not answer at the start, or the
    /// baseline was saved before the tips were recorded.
    start_tips: Option<Vec<String>>,
    /// A digest of the repository's ref files when the box started
    /// ([`ref_digest`]), read without git. When git cannot run at removal,
    /// refs that moved since then mean the box may hold commits that no
    /// remote has, so it is not read as clean. `None` when there was no
    /// `.git` directory to read, or the baseline predates it.
    start_refs: Option<blake3::Hash>,
    /// A digest of the ref files of the repository's submodules, under
    /// `.git/modules`, when the box started ([`modules_digest`]). A commit
    /// made in a submodule changes only these: the file walk leaves `.git`
    /// out, and the commit count reads the top repository. `None` when there
    /// was nothing to read, or the baseline predates it.
    start_modules: Option<blake3::Hash>,
}

impl DeltaSource {
    /// What removing the box would lose, read as `min box rm` reads a box
    /// that is not running (#4309): the files that changed since the box
    /// started, and the commits made in it that no remote has, through
    /// [`assess_baseline_first`]. Every answer but a clean one is work that
    /// a removal deletes, an answer that could not be read included.
    pub(crate) async fn at_risk(self: &Arc<Self>) -> minimald_rpc::SessionDeltaResponse {
        assess_baseline_first(self.root.clone(), Some(Arc::clone(self))).await
    }

    /// Takes the baseline snapshot of `root` on the blocking pool, bounded by
    /// [`WALK_TIMEOUT`]. Returns `None` when the workspace cannot be walked
    /// in time — change detection is then disabled for the session's lifetime
    /// rather than misreporting or stalling activation.
    pub(crate) async fn arm(root: PathBuf) -> Option<Arc<Self>> {
        let tips_root = root.clone();
        Self::arm_with_tips(root, async move { start_tips(&tips_root).await }).await
    }

    /// [`Self::arm`], with `tips` as the read of the start tips, the one
    /// part that needs git.
    async fn arm_with_tips(
        root: PathBuf,
        tips: impl std::future::Future<Output = Option<Vec<String>>>,
    ) -> Option<Arc<Self>> {
        let walk_root = root.clone();
        let walk = crate::traced::spawn_blocking(move || snapshot(&walk_root));
        let baseline = tokio::time::timeout(WALK_TIMEOUT, walk)
            .await
            .ok()?
            .ok()?
            .ok()?;
        // The three reads run together, each bounded by the walk's bound, so
        // the activation waits at most one bound for all of them. The tips
        // need git, and a git that does not answer in time leaves them
        // unrecorded. The two digests are read without git, so they are
        // recorded even then: they are what tells, at removal, that a box
        // whose git cannot answer has moved its refs.
        let (start_tips, start_refs, start_modules) = tokio::join!(
            async {
                tokio::time::timeout(WALK_TIMEOUT, tips)
                    .await
                    .ok()
                    .flatten()
            },
            ref_digest_of(&root),
            modules_digest_of(&root),
        );
        Some(Arc::new(Self {
            root,
            baseline,
            start_tips,
            start_refs,
            start_modules,
        }))
    }

    /// Re-walks the workspace and renders one row per changed file, sorted by
    /// path: `A <path>` added, `M <path>` modified, `D <path>` deleted. An
    /// empty vec means nothing changed. An error says what failed when the
    /// delta could not be computed, including a re-walk that overruns
    /// [`WALK_TIMEOUT`].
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
    /// [`DeltaSource::start_tips`]. Absent from a baseline saved before the
    /// tips were recorded, which reads as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start_tips: Option<Vec<String>>,
    /// [`DeltaSource::start_refs`]; absent reads as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start_refs: Option<blake3::Hash>,
    /// [`DeltaSource::start_modules`]; absent reads as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start_modules: Option<blake3::Hash>,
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
    let start_tips = delta.and_then(|d| d.start_tips.clone());
    let start_refs = delta.and_then(|d| d.start_refs);
    let start_modules = delta.and_then(|d| d.start_modules);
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
        start_tips,
        start_refs,
        start_modules,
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
    let start_tips = wire.start_tips;
    let start_refs = wire.start_refs;
    let start_modules = wire.start_modules;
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
        Arc::new(DeltaSource {
            root,
            baseline,
            start_tips,
            start_refs,
            start_modules,
        })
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
/// too fails it answers `Unchecked` with the path and the failure. Every arm
/// is bounded by [`WALK_TIMEOUT`], and failures degrade down the ladder,
/// never error.
pub(crate) async fn assess(
    root: PathBuf,
    delta: Option<Arc<DeltaSource>>,
) -> minimald_rpc::SessionDeltaResponse {
    let git = match vcs_at_risk_or_why(&root).await {
        Ok(vcs) => return vcs,
        Err(decline) => decline,
    };
    match delta {
        Some(delta) => match delta.changed_rows().await {
            Ok(rows) => minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows },
            Err(unread) => unread.into_response(),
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
///
/// The baseline leaves `.git` out, so it cannot see a commit. Beside it,
/// the commits made in the box that no remote has are counted against the
/// tips the box started with (#4179): a box whose files match its start
/// but which holds such a commit still has work that a removal deletes.
pub(crate) async fn assess_baseline_first(
    root: PathBuf,
    delta: Option<Arc<DeltaSource>>,
) -> minimald_rpc::SessionDeltaResponse {
    if let Some(delta) = delta {
        let rows = match delta.changed_rows().await {
            Ok(rows) => rows,
            Err(unread) => return unread.into_response(),
        };
        // A commit made in a submodule changes no file the walk reads and
        // no ref the count reads. A box with submodules whose refs moved
        // since the start, or that has no record of them, is not checked
        // rather than clean (#4179).
        if git_repository_at(&root).await.is_ok()
            && submodules_in_use(&root).await
            && (delta.start_modules.is_none()
                || !submodule_gitdirs_covered(&root).await
                || modules_digest_of(&root).await != delta.start_modules)
        {
            return Unread {
                path: root.join(".git").join("modules"),
                error: "a submodule's commits changed or cannot be compared, and this check \
                        does not count them"
                    .to_owned(),
            }
            .into_response();
        }
        // Refs git would not read, such as a ref folder that is a link,
        // can hold commits the count does not see: the box is not checked.
        if git_repository_at(&root).await.is_ok() && ref_digest_of(&root).await.is_none() {
            return Unread {
                path: root.join(".git").join("refs"),
                error: "the repository's refs cannot be read safely".to_owned(),
            }
            .into_response();
        }
        return match new_commits(&root, delta.start_tips.as_deref()).await {
            Ok(commits) if commits.count > 0 => {
                minimald_rpc::SessionDeltaResponse::ChangedWithCommits {
                    rows,
                    unpushed_commits: commits.count,
                    commits: commits.subjects,
                }
            }
            // A `.git` that git no longer reads as this box's repository,
            // in a box that started with one: its commits cannot be
            // counted, so the box is not read as clean (#4179).
            Err(VcsDecline::NoRepository)
                if root.join(".git").exists()
                    && (delta
                        .start_tips
                        .as_ref()
                        .is_some_and(|tips| !tips.is_empty())
                        || delta.start_refs.is_some()) =>
            {
                Unread {
                    path: root.join(".git"),
                    error: "git does not read it as this box's repository".to_owned(),
                }
                .into_response()
            }
            Ok(_) | Err(VcsDecline::NoRepository) => {
                minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows }
            }
            // Git does not answer, so the commits cannot be counted. The box
            // is not reported clean when git answered at the start, or when
            // the refs moved since then, read without git: either way it
            // may hold commits that no remote has.
            Err(VcsDecline::GitFailed(error))
                if delta.start_tips.is_some() || refs_moved(&root, delta.start_refs).await =>
            {
                Unread {
                    path: root.join(".git"),
                    error,
                }
                .into_response()
            }
            // Git answers neither now nor at the start, and the refs are as
            // the box started with them: the baseline decides, as before.
            Err(VcsDecline::GitFailed(_)) => {
                minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows }
            }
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
    /// It is, but git did not answer: why, in plain words.
    GitFailed(String),
}

impl VcsDecline {
    /// The failure to report when there is also no activation baseline to
    /// fall back to.
    fn without_baseline(self) -> String {
        const NO_BASELINE: &str =
            "there is no readable record of the files from when the box started";
        match self {
            Self::NoRepository => format!("it is not a git repository, and {NO_BASELINE}"),
            Self::GitFailed(why) => format!("{why}, and {NO_BASELINE}"),
        }
    }
}

/// VCS-mode assessment: `Some` only when `root` has a `.git` entry and both
/// git commands succeed in time; any failure (no git binary, a `.git` that
/// isn't a real repository, a timeout) yields `None` and the caller falls
/// back to the activation delta.
#[cfg(test)]
async fn vcs_at_risk(root: &Path) -> Option<minimald_rpc::SessionDeltaResponse> {
    vcs_at_risk_or_why(root).await.ok()
}

/// [`vcs_at_risk`], with the reason when the VCS mode gives no answer.
async fn vcs_at_risk_or_why(root: &Path) -> Result<minimald_rpc::SessionDeltaResponse, VcsDecline> {
    git_repository_at(root).await?;
    // Submodules are not read below, so their own config cannot run a
    // program either. That leaves their work unseen, so a repository with a
    // submodule is not one this check can read: the box is not checked,
    // rather than clean (#4179).
    if submodules_in_use(root).await {
        return Err(VcsDecline::GitFailed(
            "it has git submodules, which this check does not read".to_owned(),
        ));
    }
    if ref_digest_of(root).await.is_none() {
        return Err(VcsDecline::GitFailed(
            "the repository's refs cannot be read safely".to_owned(),
        ));
    }
    // `git status` hashes a changed file through its filter driver, a
    // program the box's config names (#4179). Every driver the config
    // defines is set to nothing for this command, and submodules, whose own
    // config could name more, are not read.
    let overrides = filters_off(root).await.map_err(VcsDecline::GitFailed)?;
    let status = run_git_overriding(
        root,
        &[
            "status",
            "--porcelain=v1",
            "-unormal",
            "--ignore-submodules=all",
        ],
        None,
        &overrides,
    )
    .await
    .map_err(VcsDecline::GitFailed)?;
    let commits = unpushed_commits(root, &[]).await?;
    Ok(minimald_rpc::SessionDeltaResponse::Vcs {
        uncommitted: parse_porcelain(&status),
        unpushed_commits: commits.count,
        commits: commits.subjects,
    })
}

/// The most bytes of one ref file the digests read: far above any real
/// `packed-refs`, and a bound on a file the box made endless.
const REF_FILE_MAX: u64 = 256 * 1024 * 1024;

/// The bytes of the ref file at `path`, read as untrusted input: the box
/// wrote it. `Ok(None)` when nothing is there. `Err` when it is not a
/// regular file (a link, a FIFO, a device), is larger than
/// [`REF_FILE_MAX`], or cannot be read: such a file cannot be compared.
/// The open does not follow a link and does not wait on a FIFO.
fn read_ref_file(path: &Path) -> Result<Option<Vec<u8>>, ()> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
        Ok(meta) if !meta.file_type().is_file() => return Err(()),
        Ok(_) => {}
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ())?;
    if !file.metadata().map_err(|_| ())?.file_type().is_file() {
        return Err(());
    }
    let mut contents = Vec::new();
    file.take(REF_FILE_MAX + 1)
        .read_to_end(&mut contents)
        .map_err(|_| ())?;
    if contents.len() as u64 > REF_FILE_MAX {
        return Err(());
    }
    Ok(Some(contents))
}

/// A digest of the ref files of the repository at `root`, read without
/// git: `.git/HEAD`, `.git/packed-refs` and every file under `.git/refs`,
/// each with its path. A commit, a new branch or a moved HEAD changes it.
/// `None` when `root` has no `.git` directory, or reading it failed.
fn ref_digest(root: &Path) -> Option<blake3::Hash> {
    let git_dir = root.join(".git");
    // A `.git` folder with no `HEAD` is a marker, not a repository.
    if !git_dir.is_dir() || !git_dir.join("HEAD").is_file() {
        return None;
    }
    let mut files = vec![git_dir.join("HEAD"), git_dir.join("packed-refs")];
    let refs = git_dir.join("refs");
    match std::fs::symlink_metadata(&refs) {
        Ok(meta) if meta.file_type().is_dir() => {
            for entry in WalkDir::new(refs)
                .follow_links(false)
                .max_open(common::walk::MAX_OPEN)
            {
                let entry = entry.ok()?;
                // A ref folder or file that is a link names refs elsewhere,
                // which the digest would not read: it cannot be compared.
                if entry.path_is_symlink() {
                    return None;
                }
                if entry.file_type().is_file() {
                    files.push(entry.into_path());
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return None,
    }
    files.sort();
    let mut hasher = blake3::Hasher::new();
    for file in files {
        // `packed-refs` is often absent, and that is no failure. A ref that
        // cannot be read safely cannot be compared: the refs count as moved
        // (`refs_moved`).
        let Some(contents) = read_ref_file(&file).ok()? else {
            continue;
        };
        let rel = file.strip_prefix(&git_dir).unwrap_or(&file);
        hasher.update(rel.as_os_str().as_encoded_bytes());
        hasher.update(&[0]);
        hasher.update(&(contents.len() as u64).to_le_bytes());
        hasher.update(&contents);
    }
    Some(hasher.finalize())
}

/// A digest of the ref files of the submodules' git folders under
/// `root/.git/modules`, read without git: each `HEAD`, `packed-refs` and
/// file under a `refs` folder, with its path. With no such folder, as in
/// a clone whose submodules were never initialised, it is the digest of no
/// file, so an absent folder compares equal to an absent one. `None` when
/// reading it failed.
fn modules_digest(root: &Path) -> Option<blake3::Hash> {
    let modules = root.join(".git").join("modules");
    match std::fs::symlink_metadata(&modules) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Some(blake3::Hasher::new().finalize());
        }
        Ok(meta) if meta.file_type().is_dir() => {}
        _ => return None,
    }
    let mut files = Vec::new();
    for entry in WalkDir::new(&modules)
        .follow_links(false)
        .max_open(common::walk::MAX_OPEN)
    {
        let entry = entry.ok()?;
        // A link names refs elsewhere, which the digest would not read.
        if entry.path_is_symlink() {
            return None;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let rel = entry.path().strip_prefix(&modules).ok()?.to_path_buf();
        let is_ref = rel
            .file_name()
            .is_some_and(|n| n == "HEAD" || n == "packed-refs")
            || rel.components().any(|c| c.as_os_str() == "refs");
        if is_ref {
            files.push(rel);
        }
    }
    files.sort();
    let mut hasher = blake3::Hasher::new();
    for rel in files {
        let contents = read_ref_file(&modules.join(&rel)).ok()??;
        hasher.update(rel.as_os_str().as_encoded_bytes());
        hasher.update(&[0]);
        hasher.update(&(contents.len() as u64).to_le_bytes());
        hasher.update(&contents);
    }
    Some(hasher.finalize())
}

/// [`modules_digest`] on the blocking pool, bounded by [`WALK_TIMEOUT`].
async fn modules_digest_of(root: &Path) -> Option<blake3::Hash> {
    let root = root.to_path_buf();
    let read = crate::traced::spawn_blocking(move || modules_digest(&root));
    tokio::time::timeout(WALK_TIMEOUT, read).await.ok()?.ok()?
}

/// The entries of the index of the repository at `root`, as (mode, path)
/// pairs, from `git ls-files -s -z`, which every git has: `--format` is
/// newer than git 2.34, which Ubuntu 22.04 ships. Listing them runs nothing.
async fn index_entries(root: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let out = run_git_raw(root, &["ls-files", "-s", "-z"], None, &[]).await?;
    parse_staged_entries(&out)
        .ok_or_else(|| "git ls-files printed an entry it does not explain".into())
}

/// Parses `git ls-files -s -z` output: one `<mode> <object> <stage>\t<path>`
/// record per entry, each ended by a NUL. The path is everything after the
/// first TAB, as bytes, so a space, a TAB or a newline in it survives, and so
/// does a name that is not UTF-8. `None` for a record of another shape.
fn parse_staged_entries(out: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    out.split(|&b| b == 0)
        .filter(|record| !record.is_empty())
        .map(|record| {
            let tab = record.iter().position(|&b| b == b'\t')?;
            let (meta, path) = (&record[..tab], &record[tab + 1..]);
            let mode = meta.split(|&b| b == b' ').next()?;
            if mode.is_empty() || !mode.iter().all(u8::is_ascii_digit) {
                return None;
            }
            Some((String::from_utf8(mode.to_vec()).ok()?, path.to_vec()))
        })
        .collect()
}

/// The paths of the submodule entries (mode 160000) of the index of the
/// repository at `root`. `Err` when git cannot list them, or when a
/// submodule's path is not UTF-8. Other entries' names are not decoded.
async fn submodule_paths(root: &Path) -> Result<Vec<String>, String> {
    let entries = index_entries(root).await?;
    let mut paths = Vec::new();
    for (mode, path) in entries {
        if mode == "160000" {
            paths.push(String::from_utf8(path).map_err(|e| {
                format!("git ls-files printed a submodule path that is not UTF-8: {e}")
            })?);
        }
    }
    Ok(paths)
}

/// Whether the index of the repository at `root` holds a submodule entry
/// (mode 160000). Only the modes are compared, which are ASCII whatever
/// the file names are, and listing them runs nothing. When git cannot say, a
/// submodule is assumed, which errs toward a refusal.
async fn has_submodules(root: &Path) -> bool {
    index_entries(root).await.map_or(true, |entries| {
        entries.iter().any(|(mode, _)| mode == "160000")
    })
}

/// Whether a submodule of the repository at `root` has a repository of its
/// own to hold work: `.git/modules` exists, or a submodule's path holds a
/// `.git`. A submodule listed in the index but never initialised has none,
/// and the status reads the rest as before. When git cannot list them, one
/// is assumed, which errs toward a refusal.
async fn submodules_in_use(root: &Path) -> bool {
    if !has_submodules(root).await {
        return false;
    }
    if std::fs::symlink_metadata(root.join(".git").join("modules")).is_ok() {
        return true;
    }
    match submodule_paths(root).await {
        Ok(paths) => paths
            .iter()
            .any(|path| std::fs::symlink_metadata(root.join(path).join(".git")).is_ok()),
        Err(_) => true,
    }
}

/// Whether every initialised submodule of the repository at `root` keeps
/// its git folder where a check reads it: an embedded `sub/.git` folder,
/// which the file walk reads, or a `gitdir:` that resolves under
/// `.git/modules`, which [`modules_digest`] reads. A git folder anywhere
/// else in `.git`, outside the workspace, behind a link, or one that cannot
/// be read, is not covered.
async fn submodule_gitdirs_covered(root: &Path) -> bool {
    let Ok(paths) = submodule_paths(root).await else {
        return false;
    };
    let root = root.to_path_buf();
    let check = crate::traced::spawn_blocking(move || {
        let Ok(top) = root.canonicalize() else {
            return false;
        };
        let git = top.join(".git");
        let modules = git.join("modules");
        paths.iter().all(|path| {
            let dotgit = top.join(path).join(".git");
            match std::fs::symlink_metadata(&dotgit) {
                // Not initialised: no work to hold.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
                // An embedded repository: the file walk reads it.
                Ok(meta) if meta.file_type().is_dir() => true,
                Ok(meta) if meta.file_type().is_file() => {
                    let Ok(Some(bytes)) = read_ref_file(&dotgit) else {
                        return false;
                    };
                    let Some(gitdir) = git_pointer(&bytes, b"gitdir: ") else {
                        return false;
                    };
                    let Ok(real) = top.join(path).join(gitdir).canonicalize() else {
                        return false;
                    };
                    real.starts_with(&modules) && !real.is_symlink()
                }
                // A link, or anything else.
                Ok(_) => false,
            }
        })
    });
    tokio::time::timeout(WALK_TIMEOUT, check)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(false)
}

/// The path in a `.git` file: the bytes after `prefix`, without the line
/// ends git strips. `None` when the file does not start with `prefix`.
fn git_pointer(bytes: &[u8], prefix: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut path = bytes.strip_prefix(prefix)?;
    while let Some(rest) = path
        .strip_suffix(b"\n")
        .or_else(|| path.strip_suffix(b"\r"))
    {
        path = rest;
    }
    (!path.is_empty()).then(|| PathBuf::from(std::ffi::OsStr::from_bytes(path)))
}

/// [`ref_digest`] on the blocking pool, bounded by [`WALK_TIMEOUT`].
async fn ref_digest_of(root: &Path) -> Option<blake3::Hash> {
    let root = root.to_path_buf();
    let read = crate::traced::spawn_blocking(move || ref_digest(&root));
    tokio::time::timeout(WALK_TIMEOUT, read).await.ok()?.ok()?
}

/// Whether the refs of the repository at `root` moved since the box
/// started with `start`. Refs that cannot be read now, beside a digest
/// taken then, count as moved.
async fn refs_moved(root: &Path, start: Option<blake3::Hash>) -> bool {
    match start {
        Some(start) => ref_digest_of(root).await != Some(start),
        None => false,
    }
}

/// Config that turns off every filter driver the repository at `root`
/// defines, its includes read too: an empty `clean`, `smudge` and `process`
/// for each, and `required` off, so git runs none of them. Reading the
/// config starts no program.
async fn filters_off(root: &Path) -> Result<Vec<(String, String)>, String> {
    // The whole list, which a readable config gives with success even when
    // it names no filter, so any failure declines the check rather than
    // reading as "no filter".
    let keys = run_git(root, &["config", "--list", "--name-only", "--null"]).await?;
    let mut drivers: Vec<&str> = keys
        .split('\0')
        .filter_map(|key| key.strip_prefix("filter.")?.rsplit_once('.'))
        .filter(|(_, setting)| matches!(*setting, "clean" | "smudge" | "process" | "required"))
        .map(|(driver, _)| driver)
        .collect();
    drivers.sort_unstable();
    drivers.dedup();
    Ok(drivers
        .into_iter()
        .flat_map(|driver| {
            [
                (format!("filter.{driver}.clean"), String::new()),
                (format!("filter.{driver}.smudge"), String::new()),
                (format!("filter.{driver}.process"), String::new()),
                (format!("filter.{driver}.required"), "false".to_owned()),
            ]
        })
        .collect())
}

/// The most characters of a commit subject a report carries.
const SUBJECT_CHARS: usize = 200;

/// The most commit subjects a report names; the count covers the rest.
const SUBJECTS_SHOWN: usize = 10;

/// Commits that no remote has: how many, and the subjects of the newest
/// [`SUBJECTS_SHOWN`] of them, newest first.
#[derive(Debug, Default, PartialEq, Eq)]
struct Commits {
    count: u64,
    subjects: Vec<String>,
}

/// Whether `root` is the top of a git repository git can read: `Ok(())`,
/// or why not.
async fn git_repository_at(root: &Path) -> Result<(), VcsDecline> {
    if !root.join(".git").exists() {
        return Err(VcsDecline::NoRepository);
    }
    // A `.git` entry is only a marker. When it is not a real repository, git
    // does not fail: it keeps walking up and answers for the nearest enclosing
    // repo, which would report an unrelated tree's state as this box's. So
    // the work tree git found has to be this one.
    let top = run_git(root, &["rev-parse", "--show-toplevel"])
        .await
        .map_err(VcsDecline::GitFailed)?;
    if is_same_dir(Path::new(top.trim()), root) {
        Ok(())
    } else {
        Err(VcsDecline::NoRepository)
    }
}

/// The commits `root`'s refs and HEAD name now, for
/// [`DeltaSource::start_tips`]: empty when `root` is no git repository,
/// `None` when git does not answer.
async fn start_tips(root: &Path) -> Option<Vec<String>> {
    match git_repository_at(root).await {
        Ok(()) => {}
        Err(VcsDecline::NoRepository) => return Some(Vec::new()),
        Err(VcsDecline::GitFailed(_)) => return None,
    }
    let refs = run_git(root, &["for-each-ref", "--format=%(objectname)"])
        .await
        .ok()?;
    let head = run_git(root, &["rev-parse", "--verify", "--quiet", "HEAD"])
        .await
        .unwrap_or_default();
    let mut tips: Vec<String> = refs
        .lines()
        .chain(head.lines())
        .map(str::trim)
        .filter(|tip| !tip.is_empty())
        .map(str::to_owned)
        .collect();
    tips.sort();
    tips.dedup();
    Some(tips)
}

/// The commits on any branch or on HEAD of `root` that no remote has and
/// that none of `start_tips` reaches: the commits made in the box that a
/// removal deletes. With no recorded tips (a baseline saved before they
/// were, or git did not answer at the start), every commit that no remote
/// has counts, those the box started with included: #3994's rule needs the
/// tips, and without them the box errs toward being refused, never toward
/// being removed with commits in it.
async fn new_commits(root: &Path, start_tips: Option<&[String]>) -> Result<Commits, VcsDecline> {
    git_repository_at(root).await?;
    unpushed_commits(root, start_tips.unwrap_or_default()).await
}

/// The commits on any branch or on HEAD of `root` that no remote has and
/// none of `known` reaches. `root` is a git repository.
async fn unpushed_commits(root: &Path, known: &[String]) -> Result<Commits, VcsDecline> {
    // A commit reachable only from a detached HEAD is unpushed too, so HEAD
    // is counted beside the branches when the repository has one. A
    // repository with no commit yet has no HEAD to name.
    let has_head = run_git(root, &["rev-parse", "--verify", "--quiet", "HEAD"])
        .await
        .is_ok();
    // A tip gone since the start (a branch deleted and its objects pruned)
    // is skipped, not an error. The tips go on standard input, one `^<tip>`
    // a line, so a repository with many refs stays within the argument
    // limit.
    let mut revs = vec!["--ignore-missing", "--stdin"];
    if has_head {
        revs.push("HEAD");
    }
    // Every ref but the remote-tracking ones: a branch, a tag, a stash, a
    // note. A commit only `git stash` names is as lost as one on a branch.
    revs.extend(["--exclude=refs/remotes/*", "--all", "--not", "--remotes"]);
    let excluded: Vec<u8> = known
        .iter()
        .flat_map(|tip| format!("^{tip}\n").into_bytes())
        .collect();

    let mut count_args = vec!["rev-list", "--count"];
    count_args.extend(&revs);
    let count = run_git_with_input(root, &count_args, Some(excluded.clone()))
        .await
        .map_err(VcsDecline::GitFailed)?;
    let count = count.trim().parse::<u64>().map_err(|e| {
        VcsDecline::GitFailed(format!(
            "git rev-list printed a count that is not a number: {e}"
        ))
    })?;
    if count == 0 {
        return Ok(Commits::default());
    }
    let shown = format!("--max-count={SUBJECTS_SHOWN}");
    let mut log_args = vec!["log", "--format=%s", shown.as_str()];
    log_args.extend(&revs);
    // A subject is the box's text, of any length: each is cut to
    // [`SUBJECT_CHARS`] characters.
    let subjects = run_git_with_input(root, &log_args, Some(excluded))
        .await
        .map_err(VcsDecline::GitFailed)?
        .lines()
        .map(|subject| match subject.char_indices().nth(SUBJECT_CHARS) {
            Some((cut, _)) => format!("{}…", &subject[..cut]),
            None => subject.to_owned(),
        })
        .collect();
    Ok(Commits { count, subjects })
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

/// Runs one git command against `root`'s tree, mirroring the `checkouts`
/// crate's shell-out precedent, on the blocking pool with the walk timeout.
/// `Err` says in plain words why it gave no output: spawn failure (no git
/// binary), non-zero exit, non-UTF-8 output, or timeout. The abandoned
/// process keeps running detached until it finishes; nothing awaits it.
async fn run_git(root: &Path, args: &[&str]) -> Result<String, String> {
    run_git_with_input(root, args, None).await
}

/// [`run_git`], with `input` written to git's standard input.
///
/// The repository is the box's: the box wrote its config and its objects,
/// so git runs with nothing in them able to start another program as the
/// daemon (#4179). No fsmonitor, no signature check (`gpg.program`), no
/// transport (an `ext::` remote), no lazy fetch of a partial clone's
/// missing object, and no pager.
async fn run_git_with_input(
    root: &Path,
    args: &[&str],
    input: Option<Vec<u8>>,
) -> Result<String, String> {
    run_git_overriding(root, args, input, &[]).await
}

/// [`run_git_with_input`], with each of `overrides` set as config for this
/// one command. They go in the environment (`GIT_CONFIG_COUNT`), where a
/// key with any character in it reaches git as it is, and they outrank the
/// repository's own config.
async fn run_git_overriding(
    root: &Path,
    args: &[&str],
    input: Option<Vec<u8>>,
    overrides: &[(String, String)],
) -> Result<String, String> {
    let sub = args.first().copied().unwrap_or_default();
    String::from_utf8(run_git_raw(root, args, input, overrides).await?)
        .map_err(|e| format!("git {sub} printed text that is not UTF-8: {e}"))
}

/// [`run_git_overriding`], with git's output as the bytes it printed.
async fn run_git_raw(
    root: &Path,
    args: &[&str],
    input: Option<Vec<u8>>,
    overrides: &[(String, String)],
) -> Result<Vec<u8>, String> {
    let sub = args.first().copied().unwrap_or_default();
    let mut cmd = std::process::Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        // A git that writes the index runs `post-index-change`, and the box
        // wrote the hooks folder. No hook runs, and no command takes the
        // index lock to write it.
        "-c",
        "core.hooksPath=/dev/null",
        "--no-optional-locks",
        "-c",
        "log.showSignature=false",
        // No transport: a per-protocol setting outranks `protocol.allow`,
        // and the box's config can set any of them to `always`.
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "protocol.ssh.allow=never",
        "-c",
        "protocol.git.allow=never",
        "-c",
        "protocol.http.allow=never",
        "-c",
        "protocol.https.allow=never",
        "--no-pager",
    ])
    .arg("-C")
    .arg(root)
    .args(args)
    .env("GIT_NO_LAZY_FETCH", "1")
    // Outranks every `protocol.*` setting, on gits that predate
    // `GIT_NO_LAZY_FETCH` too: only a protocol named here is allowed, and no
    // protocol has this name.
    .env("GIT_ALLOW_PROTOCOL", "none")
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("GIT_CONFIG_COUNT", overrides.len().to_string())
    .stdin(if input.is_some() {
        std::process::Stdio::piped()
    } else {
        std::process::Stdio::null()
    });
    for (n, (key, value)) in overrides.iter().enumerate() {
        cmd.env(format!("GIT_CONFIG_KEY_{n}"), key)
            .env(format!("GIT_CONFIG_VALUE_{n}"), value);
    }
    let task = crate::traced::spawn_blocking(move || {
        let mut child = cmd
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        if let (Some(input), Some(mut stdin)) = (input, child.stdin.take()) {
            use std::io::Write as _;
            // A git that exits before reading it all has said why on stderr.
            let _ = stdin.write_all(&input);
        }
        child.wait_with_output()
    });
    let out = match tokio::time::timeout(WALK_TIMEOUT, task).await {
        Err(_) => {
            return Err(format!(
                "git {sub} took longer than {} seconds",
                WALK_TIMEOUT.as_secs()
            ));
        }
        Ok(Err(_)) => return Err(format!("git {sub} stopped before it finished")),
        Ok(Ok(Err(e))) => return Err(format!("git could not run: {}", plain_io_error(&e))),
        Ok(Ok(Ok(out))) => out,
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(
            match stderr.lines().map(str::trim).find(|l| !l.is_empty()) {
                Some(line) => format!("git {sub} failed: {line}"),
                None => format!("git {sub} failed"),
            },
        );
    }
    Ok(out.stdout)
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
        .max_open(common::walk::MAX_OPEN)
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
                unpushed_commits: 1,
                commits: vec!["initial".to_owned()]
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
                unpushed_commits: 0,
                commits: vec![]
            }),
        );

        // New work since: an edit and an untracked file list as at risk.
        write(root, "tracked.txt", "v2");
        write(root, "wip.txt", "unsaved");
        assert_eq!(
            vcs_at_risk(root).await,
            Some(R::Vcs {
                uncommitted: vec!["M tracked.txt".to_string(), "A wip.txt".to_string()],
                unpushed_commits: 0,
                commits: vec![]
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

    /// Runs git in `root` with a fixed identity and no signing, and says
    /// whether it succeeded.
    fn git_in(root: &Path, args: &[&str]) -> bool {
        std::process::Command::new("git")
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
            .is_ok_and(|out| out.status.success())
    }

    /// A repository at a new temporary directory with one commit,
    /// `initial`, on `main`. `None` when git is not available.
    fn repo() -> Option<tempfile::TempDir> {
        let dir = tempfile::tempdir().unwrap();
        if !git_in(dir.path(), &["init", "-q", "-b", "main"]) {
            return None;
        }
        write(dir.path(), "tracked.txt", "v1");
        assert!(git_in(dir.path(), &["add", "-A"]));
        assert!(git_in(dir.path(), &["commit", "-qm", "initial"]));
        Some(dir)
    }

    /// The report for a stopped box whose files match its start and which
    /// holds `subjects` as commits no remote has.
    fn commits_only(subjects: &[&str]) -> minimald_rpc::SessionDeltaResponse {
        minimald_rpc::SessionDeltaResponse::ChangedWithCommits {
            rows: Vec::new(),
            unpushed_commits: subjects.len() as u64,
            commits: subjects.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    /// gominimal/minimal#4179: a stopped box whose files match its start
    /// but which holds a commit made in it that no remote has is not clean,
    /// whether the commit is on a branch that is not checked out, on a
    /// detached HEAD, on a branch ahead of its remote, or commits work that
    /// was already there when the box started. Commits the box started with
    /// still do not count (#3994).
    #[tokio::test]
    async fn a_stopped_box_names_the_commits_it_made_that_no_remote_has() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        // Already unpushed and dirty before the box started.
        write(&root, "dirty.txt", "dirty before the box started");
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert_eq!(
            assess_baseline_first(root.clone(), Some(Arc::clone(&delta))).await,
            minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows: Vec::new() },
            "the commit and the dirty file the box started with do not count"
        );

        // A commit on a branch that is not checked out: the files go back
        // to what they were.
        assert!(git_in(&root, &["checkout", "-qb", "side"]));
        write(&root, "side.txt", "work");
        assert!(git_in(&root, &["add", "side.txt"]));
        assert!(git_in(&root, &["commit", "-qm", "side work"]));
        assert!(git_in(&root, &["checkout", "-q", "main"]));
        assert_eq!(
            assess_baseline_first(root.clone(), Some(Arc::clone(&delta))).await,
            commits_only(&["side work"])
        );

        // A commit of the work that was dirty at the start: no file
        // changes.
        assert!(git_in(&root, &["add", "dirty.txt"]));
        assert!(git_in(&root, &["commit", "-qm", "commit the dirty work"]));
        assert_eq!(
            assess_baseline_first(root.clone(), Some(Arc::clone(&delta))).await,
            commits_only(&["commit the dirty work", "side work"])
        );

        // A commit on a detached HEAD.
        let Some(detached) = repo() else { return };
        let root = detached.path().to_path_buf();
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert!(git_in(&root, &["checkout", "-q", "--detach"]));
        assert!(git_in(
            &root,
            &["commit", "-q", "--allow-empty", "-m", "detached work"]
        ));
        assert_eq!(
            assess_baseline_first(root.clone(), Some(delta)).await,
            commits_only(&["detached work"])
        );

        // A branch ahead of its remote, until it is pushed.
        let Some(pushed) = repo() else { return };
        let root = pushed.path().to_path_buf();
        let remote = tempfile::tempdir().unwrap();
        assert!(git_in(remote.path(), &["init", "-q", "--bare"]));
        let remote_path = remote.path().to_str().unwrap();
        assert!(git_in(&root, &["remote", "add", "origin", remote_path]));
        assert!(git_in(&root, &["push", "-q", "-u", "origin", "main"]));
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert!(git_in(
            &root,
            &["commit", "-q", "--allow-empty", "-m", "ahead"]
        ));
        assert_eq!(
            assess_baseline_first(root.clone(), Some(Arc::clone(&delta))).await,
            commits_only(&["ahead"])
        );
        assert!(git_in(&root, &["push", "-q", "origin", "main"]));
        assert_eq!(
            assess_baseline_first(root.clone(), Some(delta)).await,
            minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows: Vec::new() },
            "pushed: nothing is lost"
        );
    }

    /// The repository is the box's, so nothing in its config starts a
    /// program as the daemon: not an fsmonitor hook when git reads the
    /// status, and not `gpg.program` when `log.showSignature` is set and a
    /// commit made in the box carries a signature (#4179).
    #[tokio::test]
    async fn git_runs_nothing_the_box_s_config_names() {
        use std::os::unix::fs::PermissionsExt as _;
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        let marks = tempfile::tempdir().unwrap();
        let ran = marks.path().join("ran");
        let script = marks.path().join("hook.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch {}\nexit 1\n", ran.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = script.to_str().unwrap();
        assert!(git_in(&root, &["config", "core.fsmonitor", script]));
        assert!(git_in(&root, &["config", "gpg.program", script]));
        assert!(git_in(&root, &["config", "log.showSignature", "true"]));
        // A commit with a signature header, made by hand: git asks
        // `gpg.program` to check it when it shows the signature.
        let head = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["cat-file", "commit", "HEAD"])
            .output()
            .unwrap()
            .stdout;
        let head = String::from_utf8(head).unwrap();
        let (headers, _) = head.split_once("\n\n").unwrap();
        let signed = format!(
            "{headers}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n -----END PGP SIGNATURE-----\n\nsigned work\n"
        );
        let mut hash = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args([
                "hash-object",
                "-t",
                "commit",
                "-w",
                "--stdin",
                "--literally",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::Write as _;
            hash.stdin
                .take()
                .unwrap()
                .write_all(signed.as_bytes())
                .unwrap();
        }
        let id = String::from_utf8(hash.wait_with_output().unwrap().stdout).unwrap();
        assert!(git_in(
            &root,
            &["update-ref", "refs/heads/signed", id.trim()]
        ));
        // A new commit with another message, which no start tip reaches.
        let answer = assess_baseline_first(root.clone(), Some(delta)).await;
        assert!(
            matches!(&answer, minimald_rpc::SessionDeltaResponse::ChangedWithCommits { commits, .. }
                if commits == &["signed work".to_owned()]),
            "{answer:?}"
        );
        assert!(vcs_at_risk(&root).await.is_some(), "git answers");
        assert!(!ran.exists(), "git ran a program the box's config names");

        // A partial clone whose promisor remote is an `ext::` command, and a
        // branch that names an object the clone lacks: git would fetch it
        // lazily, through the command.
        let Some(partial) = repo() else { return };
        let root = partial.path().to_path_buf();
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        let fetched = marks.path().join("fetched");
        let ext = format!("ext::sh -c touch% {}", fetched.display());
        assert!(git_in(&root, &["config", "remote.origin.url", &ext]));
        assert!(git_in(
            &root,
            &["config", "core.repositoryformatversion", "1"]
        ));
        assert!(git_in(&root, &["config", "remote.origin.promisor", "true"]));
        // Git refuses `ext::` unless the config allows it, which the box's
        // own config can.
        assert!(git_in(&root, &["config", "protocol.ext.allow", "always"]));
        assert!(git_in(
            &root,
            &["config", "extensions.partialClone", "origin"]
        ));
        write(
            &root,
            ".git/refs/heads/ghost",
            &format!("{}\n", "1".repeat(40)),
        );
        let _ = assess_baseline_first(root.clone(), Some(delta)).await;
        let _ = vcs_at_risk(&root).await;
        assert!(!fetched.exists(), "git ran the promisor remote's command");
    }

    /// A repository with a submodule is not checked: the status leaves the
    /// submodule out, so work in it is unseen, and the answer is not clean
    /// (#4179).
    #[tokio::test]
    async fn a_repository_with_a_submodule_is_not_read_as_clean() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let Some(sub) = repo() else { return };
        assert!(git_in(
            &root,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub.path().to_str().unwrap(),
                "sub",
            ]
        ));
        assert!(git_in(&root, &["commit", "-qm", "add sub"]));
        // Work in the submodule only.
        write(&root.join("sub"), "tracked.txt", "changed in the submodule");
        assert_eq!(vcs_at_risk(&root).await, None, "the VCS check declines");
        assert!(matches!(
            assess_baseline_first(root.clone(), None).await,
            minimald_rpc::SessionDeltaResponse::Unchecked { .. }
        ));
    }

    /// A hook the box wrote never runs: a `git status` that refreshes the
    /// index after a file's stat data changed would write it and run
    /// `post-index-change` (#4179).
    #[tokio::test]
    async fn git_runs_no_hook_the_box_wrote() {
        use std::os::unix::fs::PermissionsExt as _;
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let marks = tempfile::tempdir().unwrap();
        let ran = marks.path().join("hook-ran");
        let hook = root.join(".git/hooks/post-index-change");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        std::fs::write(&hook, format!("#!/bin/sh\ntouch {}\n", ran.display())).unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        // The same content with a new mtime: status refreshes the index.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        write(&root, "tracked.txt", "v1");
        assert!(vcs_at_risk(&root).await.is_some(), "git answers");
        assert!(!ran.exists(), "git ran the box's post-index-change hook");
    }

    /// No transport runs for a lazy fetch, whichever one the box's config
    /// allows: a promisor remote on a local path with its own
    /// `uploadpack`, and one over ssh with its own `core.sshCommand`
    /// (#4179).
    #[tokio::test]
    async fn no_transport_the_box_allows_runs() {
        use std::os::unix::fs::PermissionsExt as _;
        let marks = tempfile::tempdir().unwrap();
        let script = marks.path().join("transport.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch {}/ran\nexit 1\n", marks.path().display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = script.to_str().unwrap();
        let other = tempfile::tempdir().unwrap();
        for (protocol, url, program_key) in [
            (
                "file",
                other.path().to_str().unwrap().to_owned(),
                "remote.origin.uploadpack",
            ),
            (
                "ssh",
                "ssh://example.invalid/repo".to_owned(),
                "core.sshCommand",
            ),
        ] {
            let Some(dir) = repo() else {
                eprintln!("skipping: git is not available");
                return;
            };
            let root = dir.path().to_path_buf();
            let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
            for (key, value) in [
                ("core.repositoryformatversion", "1"),
                ("extensions.partialClone", "origin"),
                ("remote.origin.url", url.as_str()),
                ("remote.origin.promisor", "true"),
                (program_key, script),
                (&format!("protocol.{protocol}.allow"), "always"),
            ] {
                assert!(git_in(&root, &["config", key, value]), "{key}");
            }
            write(
                &root,
                ".git/refs/heads/ghost",
                &format!("{}\n", "1".repeat(40)),
            );
            let _ = assess_baseline_first(root.clone(), Some(delta)).await;
            let _ = vcs_at_risk(&root).await;
            assert!(
                !marks.path().join("ran").exists(),
                "git ran the {protocol} transport's program"
            );
        }
    }

    /// A commit only `git stash` names counts: the files go back to the
    /// start, and the stash is as lost as a branch when the box goes
    /// (#4179).
    #[tokio::test]
    async fn a_stash_counts_as_commits_no_remote_has() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        write(&root, "tracked.txt", "work in progress");
        assert!(git_in(&root, &["stash", "-q"]));
        let answer = assess_baseline_first(root.clone(), Some(delta)).await;
        // The stash puts the content back with a new mtime, so the file can
        // still read as changed: what matters is that the stash counts.
        let minimald_rpc::SessionDeltaResponse::ChangedWithCommits { commits, .. } = &answer else {
            panic!("a stash is work no remote has: {answer:?}");
        };
        assert!(
            commits
                .iter()
                .any(|subject| subject.starts_with("WIP on main")),
            "{commits:?}"
        );
    }

    /// A commit subject is the box's text: each is cut to
    /// [`SUBJECT_CHARS`] characters (#4179).
    #[tokio::test]
    async fn a_long_subject_is_cut() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        let long = "é".repeat(5000);
        assert!(git_in(
            &root,
            &["commit", "-q", "--allow-empty", "-m", &long]
        ));
        let minimald_rpc::SessionDeltaResponse::ChangedWithCommits { commits, .. } =
            assess_baseline_first(root.clone(), Some(delta)).await
        else {
            panic!("a commit no remote has");
        };
        assert_eq!(commits.len(), 1);
        assert_eq!(
            commits[0].chars().count(),
            SUBJECT_CHARS + 1,
            "200 and the ellipsis"
        );
        assert!(commits[0].ends_with('…'));
    }

    /// With a baseline, a commit made in a submodule changes no file the
    /// walk reads and no ref the count reads, so the submodules' refs are
    /// compared with the start: moved, the box is not checked rather than
    /// clean, and untouched, it reads by its baseline as before (#4179).
    #[tokio::test]
    async fn a_commit_in_a_submodule_is_not_read_as_clean() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let Some(sub) = repo() else { return };
        assert!(git_in(
            &root,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub.path().to_str().unwrap(),
                "sub",
            ]
        ));
        assert!(git_in(&root, &["commit", "-qm", "add sub"]));
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert!(
            delta.start_modules.is_some(),
            "the submodule's refs are recorded"
        );
        assert_eq!(
            assess_baseline_first(root.clone(), Some(Arc::clone(&delta))).await,
            minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows: Vec::new() },
            "an untouched submodule reads by the baseline"
        );
        assert!(git_in(
            &root.join("sub"),
            &[
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "work in the submodule"
            ]
        ));
        let minimald_rpc::SessionDeltaResponse::Unchecked { path, .. } =
            assess_baseline_first(root.clone(), Some(delta)).await
        else {
            panic!("a commit in a submodule is not clean");
        };
        assert_eq!(Path::new(&path), root.join(".git/modules"));
    }

    /// A submodule listed in the index but never initialised holds no work:
    /// with a baseline it reads by the baseline, and with none the VCS
    /// check answers, as for a repository with no submodule (#4179).
    #[tokio::test]
    async fn an_uninitialised_submodule_is_read_as_before() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let Some(sub) = repo() else { return };
        let head = std::process::Command::new("git")
            .arg("-C")
            .arg(sub.path())
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout;
        let head = String::from_utf8(head).unwrap();
        // A gitlink in the index, as a clone without
        // `--recurse-submodules` leaves it: no `.git/modules`, no `sub/.git`.
        assert!(git_in(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{},sub", head.trim())
            ]
        ));
        assert!(git_in(&root, &["commit", "-qm", "gitlink"]));
        assert!(has_submodules(&root).await);
        assert!(!submodules_in_use(&root).await);
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert_eq!(
            assess_baseline_first(root.clone(), Some(delta)).await,
            minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows: Vec::new() }
        );
        assert!(vcs_at_risk(&root).await.is_some(), "the VCS check answers");

        // A submodule with a repository of its own in `sub/.git`, which the
        // file walk reads, and no `.git/modules`: it is in use, its
        // absent module folder compares equal to the start's, and
        // untouched it reads by the baseline.
        let Some(nested) = repo() else { return };
        let root = nested.path().to_path_buf();
        let inner = root.join("sub");
        std::fs::create_dir(&inner).unwrap();
        assert!(git_in(&inner, &["init", "-q", "-b", "main"]));
        assert!(git_in(
            &inner,
            &["commit", "-q", "--allow-empty", "-m", "inner"]
        ));
        let inner_head = std::process::Command::new("git")
            .arg("-C")
            .arg(&inner)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout;
        let inner_head = String::from_utf8(inner_head).unwrap();
        assert!(git_in(
            &root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{},sub", inner_head.trim())
            ]
        ));
        assert!(git_in(&root, &["commit", "-qm", "gitlink"]));
        assert!(submodules_in_use(&root).await);
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert_eq!(
            assess_baseline_first(root.clone(), Some(delta)).await,
            minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows: Vec::new() },
            "an untouched submodule outside .git/modules reads by the baseline"
        );
    }

    /// A submodule whose git folder sits in `.git` but outside
    /// `.git/modules` is where neither the file walk nor the digest reads,
    /// so the box is not checked rather than clean (#4179).
    #[tokio::test]
    async fn a_submodule_gitdir_outside_the_modules_folder_is_not_read_as_clean() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let Some(sub) = repo() else { return };
        assert!(git_in(
            &root,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub.path().to_str().unwrap(),
                "sub",
            ]
        ));
        assert!(git_in(&root, &["commit", "-qm", "add sub"]));
        assert!(
            submodule_gitdirs_covered(&root).await,
            "the usual layout is covered"
        );
        // The submodule's git folder sits within `.git`, out of `modules`,
        // from before the box started, so the modules digest is the same
        // at the start and at removal: only the layout tells.
        std::fs::create_dir_all(root.join(".git/custom")).unwrap();
        std::fs::rename(root.join(".git/modules/sub"), root.join(".git/custom/sub")).unwrap();
        write(&root, "sub/.git", "gitdir: ../.git/custom/sub\n");
        assert!(!submodule_gitdirs_covered(&root).await);
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert!(matches!(
            assess_baseline_first(root.clone(), Some(delta)).await,
            minimald_rpc::SessionDeltaResponse::Unchecked { .. }
        ));
    }

    /// A ref folder that is a link names refs the digest would not read, and
    /// git may not read them either: the digest gives nothing, and the box
    /// is not checked rather than clean (#4179).
    #[tokio::test]
    async fn a_linked_ref_folder_is_not_read_as_clean() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        let heads = root.join(".git/refs/heads");
        let elsewhere = root.join(".git/elsewhere");
        std::fs::rename(&heads, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &heads).unwrap();
        assert_eq!(ref_digest(&root), None);
        let minimald_rpc::SessionDeltaResponse::Unchecked { path, .. } =
            assess_baseline_first(root.clone(), Some(delta)).await
        else {
            panic!("a linked ref folder is not clean");
        };
        assert_eq!(Path::new(&path), root.join(".git/refs"));
        assert_eq!(vcs_at_risk(&root).await, None, "the VCS check declines");
    }

    /// The ref files are the box's: a `packed-refs` that is a link to an
    /// endless device or a FIFO is not read, and gives no digest, so the
    /// refs count as moved (#4179).
    #[test]
    fn a_planted_ref_file_is_not_read() {
        for plant in ["/dev/zero", "fifo"] {
            let Some(dir) = repo() else {
                eprintln!("skipping: git is not available");
                return;
            };
            let root = dir.path();
            assert!(ref_digest(root).is_some());
            let packed = root.join(".git/packed-refs");
            if plant == "fifo" {
                nix::unistd::mkfifo(&packed, nix::sys::stat::Mode::S_IRWXU).unwrap();
            } else {
                std::os::unix::fs::symlink(plant, &packed).unwrap();
            }
            let (done, read) = std::sync::mpsc::channel();
            let at = root.to_path_buf();
            std::thread::spawn(move || {
                let _ = done.send(ref_digest(&at));
            });
            assert_eq!(
                read.recv_timeout(std::time::Duration::from_secs(5)),
                Ok(None),
                "{plant}: not read, and no digest"
            );
        }
    }

    /// A tracked file whose name is not UTF-8 does not stop the check: the
    /// submodule test reads the index's modes alone (#4179).
    #[tokio::test]
    async fn a_file_name_that_is_not_utf8_does_not_stop_the_check() {
        use std::os::unix::ffi::OsStrExt as _;
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path();
        let name = std::ffi::OsStr::from_bytes(b"bad\xff.txt");
        std::fs::write(root.join(name), "x").unwrap();
        assert!(git_in(root, &["add", "-A"]));
        assert!(git_in(root, &["commit", "-qm", "odd name"]));
        assert!(!has_submodules(root).await);
        assert!(vcs_at_risk(root).await.is_some(), "the VCS check answers");
    }

    /// `git ls-files -s -z` output parses into (mode, path) pairs: a path
    /// keeps its spaces, TABs and newlines, and bytes that are not UTF-8, and
    /// each stage of a conflicted entry is its own pair.
    #[test]
    fn staged_entries_parse_with_any_path() {
        let oid = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
        let records: [(&str, u8, &[u8]); 8] = [
            ("100644", 0, b"plain.txt"),
            ("160000", 0, b"vendor/sub"),
            ("100644", 0, b"with space.txt"),
            ("100755", 0, b"line\nbreak\tand tab"),
            ("100644", 0, b"bad\xff.txt"),
            ("100644", 1, b"conflicted"),
            ("100644", 2, b"conflicted"),
            ("100644", 3, b"conflicted"),
        ];
        let mut out = Vec::new();
        for (mode, stage, path) in records {
            out.extend_from_slice(format!("{mode} {oid} {stage}\t").as_bytes());
            out.extend_from_slice(path);
            out.push(0);
        }
        let entries = parse_staged_entries(&out).expect("every record parses");
        let expected: Vec<(String, Vec<u8>)> = records
            .iter()
            .map(|(mode, _, path)| ((*mode).to_owned(), path.to_vec()))
            .collect();
        assert_eq!(entries, expected);
        assert_eq!(parse_staged_entries(b""), Some(Vec::new()));
        assert_eq!(parse_staged_entries(b"no tab in this record\0"), None);
        assert_eq!(
            parse_staged_entries(b"\t100644 no mode before the tab\0"),
            None
        );
    }

    /// A submodule at a path with a space is found, in use and covered,
    /// beside a tracked file whose name holds a newline (#4179).
    #[tokio::test]
    async fn a_submodule_at_a_path_with_a_space_is_found() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let Some(sub) = repo() else { return };
        write(&root, "odd\nname.txt", "x");
        assert!(git_in(&root, &["add", "-A"]));
        assert!(git_in(
            &root,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub.path().to_str().unwrap(),
                "my sub",
            ]
        ));
        assert!(git_in(&root, &["commit", "-qm", "add my sub"]));
        assert_eq!(submodule_paths(&root).await, Ok(vec!["my sub".to_owned()]));
        assert!(has_submodules(&root).await);
        assert!(submodules_in_use(&root).await);
        assert!(submodule_gitdirs_covered(&root).await);
    }

    /// A repository with a submodule and a tracked file whose name is not
    /// UTF-8: the submodule is found, in use and covered, and the other
    /// name is never decoded.
    #[tokio::test]
    async fn a_submodule_beside_a_file_name_that_is_not_utf8_is_found() {
        use std::os::unix::ffi::OsStrExt as _;
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let Some(sub) = repo() else { return };
        let name = std::ffi::OsStr::from_bytes(b"bad\xff.txt");
        std::fs::write(root.join(name), "x").unwrap();
        assert!(git_in(&root, &["add", "-A"]));
        assert!(git_in(
            &root,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                sub.path().to_str().unwrap(),
                "sub",
            ]
        ));
        assert!(git_in(&root, &["commit", "-qm", "odd name and sub"]));
        assert_eq!(submodule_paths(&root).await, Ok(vec!["sub".to_owned()]));
        assert!(has_submodules(&root).await);
        assert!(submodules_in_use(&root).await);
        assert!(submodule_gitdirs_covered(&root).await);
    }

    /// Set in the re-run of this test binary that has a git with no
    /// `ls-files --format` first on its PATH.
    const OLD_GIT_ROLE_ENV: &str = "MINIMALD_DELTA_TEST_OLD_GIT";

    /// A git with no `ls-files --format`, as git 2.34 (Ubuntu 22.04's)
    /// is: it exits 129 on that option and runs `real` for everything else.
    fn old_git_script(real: &Path) -> String {
        let real = real.display();
        format!(
            "#!/bin/sh\n\
             ls_files=0\n\
             format=0\n\
             for arg in \"$@\"; do\n\
             \x20   case \"$arg\" in\n\
             \x20       ls-files) ls_files=1 ;;\n\
             \x20       --format*) format=1 ;;\n\
             \x20   esac\n\
             done\n\
             if [ \"$ls_files\" = 1 ] && [ \"$format\" = 1 ]; then\n\
             \x20   echo \"error: unknown option \\`format'\" >&2\n\
             \x20   exit 129\n\
             fi\n\
             exec '{real}' \"$@\"\n"
        )
    }

    /// On a host whose git has no `ls-files --format` (git 2.34, Ubuntu
    /// 22.04), a repository with no submodule has none, and a stopped box
    /// with no work reads as clean, not as not checked. The old git is
    /// first on the PATH of a re-run of this test binary, so no other test
    /// sees it.
    #[test]
    fn a_git_without_ls_files_format_finds_no_submodule() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = std::env::var_os("PATH").unwrap_or_default();
        let Some(real) = std::env::split_paths(&path)
            .map(|dir| dir.join("git"))
            .find(|git| git.is_file())
        else {
            eprintln!("skipping: git is not available");
            return;
        };
        let bin = tempfile::tempdir().unwrap();
        let old_git = bin.path().join("git");
        std::fs::write(&old_git, old_git_script(&real)).unwrap();
        std::fs::set_permissions(&old_git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = std::env::join_paths(
            std::iter::once(bin.path().to_path_buf()).chain(std::env::split_paths(&path)),
        )
        .unwrap();
        let output =
            std::process::Command::new(std::env::current_exe().expect("locating the test binary"))
                .args([
                    "workspace_delta::tests::old_git_half",
                    "--exact",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(OLD_GIT_ROLE_ENV, "1")
                .env("PATH", path)
                .output()
                .expect("running the old git half");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "the old git half failed ({}):\n--- stdout\n{stdout}\n--- stderr\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// The half of the test above that runs with the old git: only does
    /// anything when re-run by it.
    #[tokio::test]
    async fn old_git_half() {
        if std::env::var_os(OLD_GIT_ROLE_ENV).is_none() {
            return;
        }
        let dir = repo().expect("a repository, made through the old git");
        let root = dir.path().to_path_buf();
        let refused = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["ls-files", "--format=%(objectmode)"])
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(129), "this git has no --format");
        assert!(!has_submodules(&root).await, "no submodule");
        assert!(!submodules_in_use(&root).await);
        assert!(submodule_gitdirs_covered(&root).await);
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert_eq!(
            assess_baseline_first(root.clone(), Some(delta)).await,
            minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows: Vec::new() },
            "a box with no work reads as clean"
        );
        assert!(vcs_at_risk(&root).await.is_some(), "the VCS check answers");
    }

    /// A filter driver the box's config names, through `.gitattributes` and
    /// through a config file the repository includes, never runs when git
    /// reads the status of a changed file (#4179).
    #[tokio::test]
    async fn git_status_runs_no_filter_driver_the_box_names() {
        use std::os::unix::fs::PermissionsExt as _;
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let marks = tempfile::tempdir().unwrap();
        let script = marks.path().join("filter.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\ntouch {}/ran-$1\ncat\n", marks.path().display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = script.to_str().unwrap();
        write(
            &root,
            ".gitattributes",
            "tracked.txt filter=x\nother.txt filter=y\n",
        );
        write(&root, "other.txt", "o1");
        assert!(git_in(&root, &["add", "-A"]));
        assert!(git_in(&root, &["commit", "-qm", "attributes"]));
        assert!(git_in(
            &root,
            &["config", "filter.x.clean", &format!("{script} x-clean")]
        ));
        assert!(git_in(
            &root,
            &["config", "filter.x.process", &format!("{script} x-process")]
        ));
        // A driver that only an included config file defines.
        let included = marks.path().join("included.cfg");
        std::fs::write(
            &included,
            format!("[filter \"y\"]\n\tclean = {script} y-clean\n"),
        )
        .unwrap();
        assert!(git_in(
            &root,
            &["config", "include.path", included.to_str().unwrap()]
        ));
        // Changed files, so git hashes them through the filter.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        write(&root, "tracked.txt", "v2");
        write(&root, "other.txt", "o2");
        assert!(vcs_at_risk(&root).await.is_some(), "git answers");
        let ran: Vec<_> = std::fs::read_dir(marks.path())
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|name| name.starts_with("ran-"))
            .collect();
        assert_eq!(ran, Vec::<String>::new(), "a filter driver ran");
    }

    /// A ref file that cannot be read gives no digest, so the refs count as
    /// moved rather than as the same.
    #[test]
    fn an_unreadable_ref_gives_no_digest() {
        use std::os::unix::fs::PermissionsExt as _;
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path();
        assert!(ref_digest(root).is_some());
        let main = root.join(".git/refs/heads/main");
        std::fs::set_permissions(&main, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable = std::fs::read(&main).is_ok();
        let digest = ref_digest(root);
        std::fs::set_permissions(&main, std::fs::Permissions::from_mode(0o644)).unwrap();
        if readable {
            eprintln!("skipping: this user reads a file with no permissions");
            return;
        }
        assert_eq!(digest, None);
        // A `.git` with no HEAD is a marker, with no digest either.
        let marker = tempfile::tempdir().unwrap();
        std::fs::create_dir(marker.path().join(".git")).unwrap();
        assert_eq!(ref_digest(marker.path()), None);
    }

    /// A box that breaks its `.git` inside an enclosing repository: git
    /// answers for the enclosing one, and the box's commits cannot be
    /// counted, so the box is not read as clean (#4179).
    #[tokio::test]
    async fn a_broken_git_folder_is_not_read_as_clean() {
        let Some(outer) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = outer.path().join("box");
        std::fs::create_dir(&root).unwrap();
        assert!(git_in(&root, &["init", "-q", "-b", "main"]));
        write(&root, "tracked.txt", "v1");
        assert!(git_in(&root, &["add", "-A"]));
        assert!(git_in(&root, &["commit", "-qm", "box start"]));
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert!(
            delta
                .start_tips
                .as_ref()
                .is_some_and(|tips| !tips.is_empty())
        );
        write(&root, ".git/HEAD", "not a ref\n");
        let minimald_rpc::SessionDeltaResponse::Unchecked { path, .. } =
            assess_baseline_first(root.clone(), Some(delta)).await
        else {
            panic!("a broken .git is not clean");
        };
        assert_eq!(Path::new(&path), root.join(".git"));

        // A box that started with a repository with no commit yet, so no
        // tips: once its `.git` breaks, it is not clean either.
        let empty = outer.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        assert!(git_in(&empty, &["init", "-q", "-b", "main"]));
        let delta = DeltaSource::arm(empty.clone()).await.expect("a baseline");
        assert_eq!(delta.start_tips.as_deref(), Some(&[][..]));
        write(&empty, ".git/HEAD", "not a ref\n");
        assert!(matches!(
            assess_baseline_first(empty.clone(), Some(delta)).await,
            minimald_rpc::SessionDeltaResponse::Unchecked { .. }
        ));
    }

    /// A baseline with no recorded tips (saved before they were recorded)
    /// counts every commit no remote has, so a box is never read as clean
    /// for want of them. A recorded tip whose commit is gone is skipped.
    #[tokio::test]
    async fn without_start_tips_every_unpushed_commit_counts() {
        let Some(dir) = repo() else {
            eprintln!("skipping: git is not available");
            return;
        };
        let root = dir.path().to_path_buf();
        let armed = DeltaSource::arm(root.clone()).await.expect("a baseline");
        let untipped = Arc::new(DeltaSource {
            root: root.clone(),
            baseline: armed.baseline.clone(),
            start_tips: None,
            start_refs: armed.start_refs,
            start_modules: armed.start_modules,
        });
        assert_eq!(
            assess_baseline_first(root.clone(), Some(untipped)).await,
            commits_only(&["initial"])
        );
        let gone = Arc::new(DeltaSource {
            root: root.clone(),
            baseline: armed.baseline.clone(),
            start_tips: Some(vec!["0".repeat(40)]),
            start_refs: armed.start_refs,
            start_modules: armed.start_modules,
        });
        assert_eq!(
            assess_baseline_first(root.clone(), Some(gone)).await,
            commits_only(&["initial"]),
            "a missing tip is skipped, not an error"
        );
    }

    /// A git that overruns the bound at the start loses only the tips: the
    /// ref digest, read without git, is still recorded, so a box whose git
    /// cannot answer at removal either and whose refs moved, by a commit
    /// with no file change, is not read as clean (#4179).
    #[tokio::test(start_paused = true)]
    async fn a_git_that_overruns_at_the_start_keeps_the_ref_digest() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        // Refs that git does not read (no objects), so git fails at removal.
        write(&root, ".git/HEAD", "ref: refs/heads/main\n");
        write(
            &root,
            ".git/refs/heads/main",
            &format!("{}\n", "a".repeat(40)),
        );
        write(&root, "tracked.txt", "v1");
        // A tips read that never answers: the bound runs out.
        let delta = DeltaSource::arm_with_tips(root.clone(), std::future::pending())
            .await
            .expect("a baseline");
        assert_eq!(delta.start_tips, None, "the tips ran out");
        assert!(
            delta.start_refs.is_some(),
            "the ref digest is still recorded"
        );

        // A commit: the ref moves, no file changes.
        write(
            &root,
            ".git/refs/heads/main",
            &format!("{}\n", "b".repeat(40)),
        );
        assert!(matches!(
            assess_baseline_first(root.clone(), Some(delta)).await,
            minimald_rpc::SessionDeltaResponse::Unchecked { .. }
        ));
    }

    /// Where git cannot answer, the refs are read as files: a box whose refs
    /// are as it started reads by its baseline, as before, and one whose
    /// refs moved may hold commits no remote has, so it is reported as not
    /// checked, naming `.git`. A `.git` with refs but no objects stands in
    /// for a host where git does not answer: git does not read it.
    #[tokio::test]
    async fn without_git_moved_refs_are_not_read_as_clean() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        write(&root, ".git/HEAD", "ref: refs/heads/main\n");
        write(
            &root,
            ".git/refs/heads/main",
            &format!("{}\n", "a".repeat(40)),
        );
        write(&root, "tracked.txt", "v1");
        let delta = DeltaSource::arm(root.clone()).await.expect("a baseline");
        assert_eq!(delta.start_tips, None, "git does not answer for this .git");
        assert!(delta.start_refs.is_some());
        assert_eq!(
            assess_baseline_first(root.clone(), Some(Arc::clone(&delta))).await,
            minimald_rpc::SessionDeltaResponse::ChangedSinceActivation { rows: Vec::new() },
            "refs as the box started them"
        );

        write(
            &root,
            ".git/refs/heads/side",
            &format!("{}\n", "b".repeat(40)),
        );
        let minimald_rpc::SessionDeltaResponse::Unchecked { path, error } =
            assess_baseline_first(root.clone(), Some(delta)).await
        else {
            panic!("moved refs without git are not clean");
        };
        assert_eq!(Path::new(&path), root.join(".git"));
        assert!(error.starts_with("git "), "{error}");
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
            start_tips: Some(vec!["0123abcd".to_owned()]),
            start_refs: Some(blake3::hash(b"refs")),
            start_modules: Some(blake3::hash(b"modules")),
        });
        let bytes = to_sidecar_bytes(Some(&source)).unwrap();
        let loaded = from_sidecar_bytes(&bytes, root.to_path_buf())
            .unwrap()
            .expect("an armed baseline must reload as armed");
        assert_eq!(
            loaded.start_tips, source.start_tips,
            "the start tips reload"
        );
        assert_eq!(
            loaded.start_refs, source.start_refs,
            "the start refs reload"
        );
        // A baseline saved before the tips were recorded reloads without
        // them.
        let older = from_sidecar_bytes(br#"{"version":1,"baseline":[]}"#, root.to_path_buf())
            .unwrap()
            .expect("an older baseline reloads");
        assert_eq!(older.start_tips, None);
        assert_eq!(older.start_refs, None);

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
