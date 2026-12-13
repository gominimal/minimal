use crate::{Checkout, Error, GitRef};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tracing::trace;

/// Prepended to every git command this crate runs. The `ext` transport is off whatever the
/// host's git config says.
const GIT_SEC_ARGS: [&str; 5] = [
    "--no-optional-locks",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.ext.allow=never",
];

/// Refuses an empty `value` or one starting with `-`, which git would parse as an option.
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

/// Refuses a repository URL that git would read as an option. The error holds the URL as
/// [`crate::scrubbed_remote`] gives it, so a credential never reaches its Display or Debug.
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
    /// Opens the bare repository at `base`, cloning `url` there when it is not initialized.
    pub fn new<S: Into<String>, P: Into<PathBuf>>(url: S, base: P) -> Result<Self, Error> {
        let url = url.into();
        refuse_option_like_url(&url)?;
        // Absolute, because git resolves a relative `GIT_DIR` against the `current_dir(base)`
        // every call below sets.
        let base = std::path::absolute(base.into())?;

        if base.join("HEAD").exists() {
            // Read the clone's stored value, not `git remote get-url`, which applies
            // `url.<base>.insteadOf` rewrites so a rewritten clone would never match.
            // `--local` so a global `remote.origin.url` cannot stand in for the cache's own.
            let output = Command::new("git")
                .args(GIT_SEC_ARGS)
                .args(["config", "--local", "--get", "remote.origin.url"])
                .current_dir(&base)
                // With `safe.bareRepository = explicit`, git needs `GIT_DIR` to accept the bare
                // repo. Without it this fails and falls through to a clone into the populated
                // directory.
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

        if let Some(parent) = base.parent() {
            std::fs::create_dir_all(parent)?;
        }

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

        // A bare clone writes only `refs/heads/*`, but branch lookups use `refs/remotes/origin/*`.
        // A clone that cannot be fetched is not a usable cache entry, so it is removed.
        let mut repo = Self { url, bare: base };
        if let Err(err) = repo.fetch() {
            let _ = std::fs::remove_dir_all(&repo.bare);
            return Err(err);
        }
        Ok(repo)
    }

    pub fn bare_repo_path(&self) -> &Path {
        &self.bare
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Updates the remote-tracking branches without modifying any checkout.
    pub fn fetch(&mut self) -> Result<(), Error> {
        self.run_git_bare(vec![
            "fetch",
            "--quiet",
            "origin",
            "+refs/heads/*:refs/remotes/origin/*",
        ])?;
        Ok(())
    }

    /// The commit hash of the default branch.
    pub fn bare_revision(&self) -> Result<String, Error> {
        let output = self.run_git_bare(["rev-parse", "HEAD"].into())?;
        let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(commit)
    }

    /// Checks out `git_ref` in `worktree_path` and returns the commit hash.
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

    /// Creates a detached worktree at `path` checked out to `git_ref`.
    pub fn new_worktree(&mut self, path: PathBuf, git_ref: GitRef) -> Result<Checkout, Error> {
        refuse_option_like_ref(&git_ref)?;
        // A stale registration could claim the path this add is about to use.
        self.run_git_bare(vec!["worktree", "prune"])?;
        let target = match &git_ref {
            // Not the bare name: the clone's own `refs/heads/<b>` is never refreshed, so it is
            // the clone-time tip and misses branches created since. It is the fallback for a
            // cache that has no remote-tracking refs.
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
        // Detached even for a branch: git allows a branch in one worktree only, so a worktree on
        // `main` would make the next `new_worktree` for `main` fail. Managers sharing a cache
        // dir routinely ask for the same branch.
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

    fn ref_exists(&self, full_ref: &str) -> bool {
        self.run_git_bare(["show-ref", "--verify", "--quiet", full_ref].into())
            .is_ok()
    }

    pub fn list_tags(&self) -> Result<Vec<String>, Error> {
        let output = self.run_git_bare(["tag", "--list"].into())?;
        let tags = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|s| s.to_string())
            .collect();
        Ok(tags)
    }

    pub fn list_remote_branches(&self) -> Result<Vec<String>, Error> {
        let output = self.run_git_bare(["branch", "--remote", "--list"].into())?;
        let branches = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|s| {
                let trimmed = s.trim();
                if trimmed.starts_with("origin/HEAD") {
                    None
                } else {
                    trimmed.strip_prefix("origin/").map(|b| b.to_string())
                }
            })
            .collect();
        Ok(branches)
    }

    fn run_git_bare(&self, args: Vec<&str>) -> Result<Output, Error> {
        // The subcommand and a count, not the arguments, because a remote URL can carry a
        // credential.
        trace!(
            "Running bare git command: git {} ({} arguments)",
            args.first().copied().unwrap_or_default(),
            args.len()
        );

        let output = Command::new("git")
            .args(GIT_SEC_ARGS)
            .current_dir(self.bare_repo_path())
            // Needed under `safe.bareRepository = explicit`.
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

/// Git's stderr with the secret parts of `url` removed. Git echoes the URL, sometimes with its
/// userinfo already stripped, so userinfo and query or fragment are removed on their own too.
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
