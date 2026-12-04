use crate::{Checkout, Error, GitRef};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tracing::trace;

/// Prepended to every git command this crate runs: the two in [`Repo::new`]
/// and whatever `run_git_bare` and `run_git_checkout` run. The `ext`
/// transport is turned off whatever the host's git config says.
const GIT_SEC_ARGS: [&str; 5] = [
    "--no-optional-locks",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.ext.allow=never",
];

/// Refuses a `value` git would not take as a URL or a ref: an empty one,
/// or one starting with `-`, which git would parse as an option. The error
/// names the one condition that failed; `shown` renders the value for it.
fn refuse_option_like(
    what: &'static str,
    value: &str,
    shown: impl FnOnce() -> String,
) -> Result<(), Error> {
    if value.is_empty() {
        return Err(Error::EmptyValue { what });
    }
    if value.starts_with('-') {
        return Err(Error::OptionLike {
            what,
            value: shown(),
        });
    }
    Ok(())
}

/// Refuses a repository URL that git would read as an option. The error
/// keeps the URL as [`crate::scrubbed_remote`] gives it, so a credential in a
/// malformed URL reaches neither its Display nor its Debug.
pub(crate) fn refuse_option_like_url(url: &str) -> Result<(), Error> {
    refuse_option_like("repository URL", url, || {
        crate::scrubbed_remote(url).into_owned()
    })
}

/// Refuses a ref that git would read as an option.
pub(crate) fn refuse_option_like_ref(git_ref: &GitRef) -> Result<(), Error> {
    refuse_option_like("ref", git_ref.as_str(), || git_ref.as_str().to_owned())
}

/// A git repository of some remote.
pub struct Repo {
    /// The path to the bare repository.
    bare: PathBuf,
    /// The remote URL of the repository.
    url: String,
}

impl Repo {
    /// Creates a new repository for the given URL and bare repository. The
    /// given path with be re-used if it is already initialized.
    pub fn new<S: Into<String>, P: Into<PathBuf>>(url: S, base: P) -> Result<Self, Error> {
        let url = url.into();
        refuse_option_like_url(&url)?;
        // Absolute, because every git call below pairs `current_dir(base)`
        // with `GIT_DIR=base`, and git resolves a relative `GIT_DIR` against
        // that new working directory.
        let base = std::path::absolute(base.into())?;

        if base.join("HEAD").exists() {
            // Double-check its the right remote. Read the clone's stored value,
            // not `git remote get-url`: the latter applies `url.<base>.insteadOf`
            // rewrites from any config level, so a rewritten clone would never
            // match and every cache open would fail with InvalidPath.
            // `--local` so a `remote.origin.url` in global or system config
            // cannot stand in for a cache whose own config lacks one.
            let output = Command::new("git")
                .args(GIT_SEC_ARGS)
                .args(["config", "--local", "--get", "remote.origin.url"])
                .current_dir(&base)
                // Explicit GIT_DIR so git recognises the bare repo as
                // intentional even when `safe.bareRepository = explicit` is
                // configured (planned as the default in Git 3.0). Under that
                // setting, missing it makes this command fail and fall
                // through to a clone into the already-populated directory,
                // which can surface as `clone ... already exists`.
                .env("GIT_DIR", &base)
                .output()?;

            if output.status.success() {
                let remote = String::from_utf8_lossy(&output.stdout).trim().to_string();
                return if remote != url {
                    Err(Error::InvalidPath)
                } else {
                    Ok(Self { url, bare: base })
                };
            }
        }

        // Create parent directory if it doesn't exist
        if let Some(parent) = base.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Clone the repository
        let output = Command::new("git")
            .args(
                GIT_SEC_ARGS
                    .into_iter()
                    .chain(["clone", "--quiet", "--bare", "--"])
                    .chain([url.as_str(), base.to_str().ok_or(Error::InvalidPath)?])
                    .collect::<Vec<_>>(),
            )
            .output()?;
        if !output.status.success() {
            return Err(Error::GitCommandFailed {
                command: "clone".to_string(),
                stderr: scrub_stderr(&url, &output.stderr),
                status: output.status.to_string(),
            });
        }

        // A bare clone writes only `refs/heads/*`; every branch lookup in this
        // crate goes through `refs/remotes/origin/*`, so populate those now
        // rather than leaving the first branch checkout to fail on a ref the
        // clone never wrote. A clone that cannot be fetched is not a usable
        // cache entry: take the directory with the error.
        let mut repo = Self { url, bare: base };
        if let Err(err) = repo.fetch() {
            let _ = std::fs::remove_dir_all(&repo.bare);
            return Err(err);
        }
        Ok(repo)
    }

    /// Returns the path to the bare git repository.
    pub fn bare_repo_path(&self) -> &Path {
        &self.bare
    }

    /// Returns the remote URL of the repository.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Fetches updates from the remote repository.
    ///
    /// This updates the remote-tracking branches but does not modify any checkouts.
    pub fn fetch(&mut self) -> Result<(), Error> {
        self.run_git_bare(vec![
            "fetch",
            "--quiet",
            "origin",
            "+refs/heads/*:refs/remotes/origin/*",
        ])?;
        Ok(())
    }

    /// Returns the current commit hash of the repositories' default branch.
    pub fn bare_revision(&self) -> Result<String, Error> {
        let output = self.run_git_bare(["rev-parse", "HEAD"].into())?;
        let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(commit)
    }

    /// Checks out the given ref in the given worktree, returning the git hash.
    pub fn worktree_checkout(
        &self,
        worktree_path: &Path,
        git_ref: &GitRef,
    ) -> Result<String, Error> {
        refuse_option_like_ref(git_ref)?;
        match git_ref {
            GitRef::Branch(b) => self.run_git_checkout(
                worktree_path,
                vec!["checkout", format!("origin/{}", b).as_str()],
            ),
            GitRef::Commit(s) | GitRef::Tag(s) => {
                self.run_git_checkout(worktree_path, vec!["checkout", s])
            }
        }?;

        let output = self.run_git_checkout(worktree_path, ["rev-parse", "HEAD"].into())?;
        let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(commit)
    }

    /// Creates a new worktree at the given path, checked-out to the given ref.
    ///
    /// Every worktree is a detached checkout, a branch included. Git lets a
    /// branch be checked out by at most one worktree of a repository, so a
    /// worktree *on* `main` makes the next `new_worktree` for `main` fail
    /// (`cannot force update the branch 'main' used by worktree at ...`) —
    /// and that next request is routine, because every [`crate::Manager`]
    /// over a shared cache dir carries its own snapshot of the checkout
    /// registry, and one that predates another's checkout asks for its own.
    /// Detached, the worktrees are independent; a branch checkout is
    /// refreshed by [`Self::worktree_checkout`] via `origin/<branch>`
    /// regardless, which detaches too.
    ///
    /// A branch is added at `origin/<branch>`, the ref [`Self::fetch`]
    /// updates, not at the bare name: that resolves to the bare clone's own
    /// `refs/heads/<branch>`, which nothing refreshes after the clone, so the
    /// worktree would land on the clone-time tip and a branch created
    /// upstream since would not resolve at all.
    pub fn new_worktree(&mut self, path: PathBuf, git_ref: GitRef) -> Result<Checkout, Error> {
        refuse_option_like_ref(&git_ref)?;
        // Drop registrations whose directories are gone first, so a stale
        // entry cannot claim the path this add is about to use.
        self.run_git_bare(vec!["worktree", "prune"])?;
        let target = match &git_ref {
            // A cache cloned before remote-tracking refs were fetched at clone
            // time, and never updated since, carries only `refs/heads/<b>`;
            // offline that is the only copy of the branch there is.
            GitRef::Branch(b) => {
                let tracking = format!("refs/remotes/origin/{b}");
                if self.ref_exists(&tracking) {
                    tracking
                } else {
                    format!("refs/heads/{b}")
                }
            }
            GitRef::Commit(s) | GitRef::Tag(s) => s.clone(),
        };
        self.run_git_bare(vec![
            "worktree",
            "add",
            "-f",
            "--detach",
            path.to_str().unwrap(),
            target.as_str(),
        ])?;

        let output = self.run_git_checkout(&path, ["rev-parse", "HEAD"].into())?;
        Ok(Checkout {
            version: git_ref,
            rev: String::from_utf8_lossy(&output.stdout).trim().to_string(),
        })
    }

    /// Whether the bare repository has the given fully-qualified ref.
    fn ref_exists(&self, full_ref: &str) -> bool {
        self.run_git_bare(["show-ref", "--verify", "--quiet", full_ref].into())
            .is_ok()
    }

    /// Returns a list of all tags in the repository.
    pub fn list_tags(&self) -> Result<Vec<String>, Error> {
        let output = self.run_git_bare(["tag", "--list"].into())?;
        let tags = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|s| s.to_string())
            .collect();
        Ok(tags)
    }

    /// Returns a list of all remote branches.
    pub fn list_remote_branches(&self) -> Result<Vec<String>, Error> {
        let output = self.run_git_bare(["branch", "--remote", "--list"].into())?;
        let branches = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|s| {
                let trimmed = s.trim();
                // Skip HEAD pointer
                if trimmed.starts_with("origin/HEAD") {
                    None
                } else {
                    // Remove "origin/" prefix
                    trimmed.strip_prefix("origin/").map(|b| b.to_string())
                }
            })
            .collect();
        Ok(branches)
    }

    /// Runs a git command in the bare repository directory, behind
    /// [`GIT_SEC_ARGS`].
    fn run_git_bare(&self, args: Vec<&str>) -> Result<Output, Error> {
        // The subcommand and a count, not the arguments: a remote's URL can
        // carry a credential, and a log line gets only the list scrub.
        trace!(
            "Running bare git command: git {} ({} arguments)",
            args.first().copied().unwrap_or_default(),
            args.len()
        );

        let output = Command::new("git")
            .args(GIT_SEC_ARGS)
            .current_dir(self.bare_repo_path())
            // Explicitly set GIT_DIR so git recognises the bare repo as
            // intentional even when `safe.bareRepository = explicit` is set
            // in the system or global config (planned as the default in
            // Git 3.0).
            .env("GIT_DIR", self.bare_repo_path())
            .args(&args)
            .output()?;

        if !output.status.success() {
            let stderr = scrub_stderr(&self.url, &output.stderr);
            return Err(Error::GitCommandFailed {
                command: args.join(" "),
                stderr,
                status: output.status.to_string(),
            });
        }
        Ok(output)
    }

    /// Runs a git command in a specific checkout directory, behind
    /// [`GIT_SEC_ARGS`].
    fn run_git_checkout<P: AsRef<Path>>(
        &self,
        checkout: P,
        args: Vec<&str>,
    ) -> Result<Output, Error> {
        trace!(
            "Running worktree git command: git {} ({} arguments)",
            args.first().copied().unwrap_or_default(),
            args.len()
        );

        let output = Command::new("git")
            .args(GIT_SEC_ARGS)
            .current_dir(checkout)
            .args(&args)
            .output()?;

        if !output.status.success() {
            let stderr = scrub_stderr(&self.url, &output.stderr);
            return Err(Error::GitCommandFailed {
                command: args.join(" "),
                stderr,
                status: output.status.to_string(),
            });
        }
        Ok(output)
    }
}

impl std::fmt::Debug for Repo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Repo")
            .field("url", &self.url)
            .field("bare", &self.bare)
            .finish()
    }
}

/// Git's stderr, with the secret parts of `url` taken out: the whole URL is
/// replaced by the scrubbed remote, and then any userinfo or query/fragment
/// left is removed on its own, because git echoes the URL it was given
/// ("unable to access '…'"), sometimes with its own userinfo already gone.
/// A token in the URL must not reach an error message (spec 25 TEL-041).
fn scrub_stderr(url: &str, stderr: &[u8]) -> String {
    let mut stderr = String::from_utf8_lossy(stderr).into_owned();
    let scrubbed = crate::scrubbed_remote(url);
    if scrubbed == url {
        return stderr;
    }
    stderr = stderr.replace(url, &scrubbed);
    let (base, tail) = url
        .find(['?', '#'])
        .map_or((url, ""), |at| url.split_at(at));
    if !tail.is_empty() {
        stderr = stderr.replace(tail, "");
    }
    let authority = base.split_once("://").map_or(base, |(_, rest)| rest);
    let authority = authority.split('/').next().unwrap_or(authority);
    if let Some((userinfo, _)) = authority.rsplit_once('@') {
        stderr = stderr.replace(&format!("{userinfo}@"), "");
    }
    stderr
}
