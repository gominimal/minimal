//! A git directory of the daemon's own, for the git commands it runs on a box's repository.
//!
//! The box writes everything under its `.git`: the configuration, the hooks and the attributes, any
//! of which can name a program for git to start. The daemon runs git outside the box, so it gives git
//! a directory the box cannot write. That directory has a configuration, hooks and attributes of its
//! own, and links to the box's objects, refs, reflogs and index. Git opens the box's configuration at
//! no point, so a change the box makes to it while a command runs has no effect either. Nor does git
//! open a nested repository, or one the box borrows objects from, which have configurations of their
//! own.
//!
//! This is about programs, not about files. The links are by path, so a box that puts a link in place
//! of `.git` or of a directory in it while a command runs still chooses the files git uses. Git runs
//! in a sandbox that has no files of the host's to choose, see `git_sandbox`.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tempfile::TempDir;

use super::git_sandbox;
use super::process::git_repo_location_env;
use crate::workspace_delta::read_untrusted_file;

/// What git reads and writes in the box's repository. Git writes `index`, `packed-refs` and
/// `shallow` by renaming a lock file beside the link's target, so the links stay links.
const LINKED: [&str; 7] = [
    "objects",
    "refs",
    "logs",
    "packed-refs",
    "index",
    "shallow",
    // Git does not delete or move a branch that a linked worktree has checked out.
    "worktrees",
];

/// The start of the name of a file that a split `index` reads the rest of its entries from.
const SHARED_INDEX: &str = "sharedindex.";

/// The box's settings that change which bytes git reads or writes. None names a program or a path.
const CARRIED: [&str; 8] = [
    "core.autocrlf",
    "core.eol",
    "core.filemode",
    "core.ignorecase",
    "core.sparsecheckout",
    "core.sparsecheckoutcone",
    "core.symlinks",
    "extensions.objectformat",
];

/// The extensions that leave the box's objects, refs and index in the layout this code gives git.
/// `refstorage` has a check of its own.
const KNOWN_EXTENSIONS: [&str; 8] = [
    "extensions.noop",
    "extensions.noop-v1",
    "extensions.objectformat",
    "extensions.partialclone",
    "extensions.preciousobjects",
    "extensions.refstorage",
    "extensions.relativeworktrees",
    "extensions.worktreeconfig",
];

/// Why the daemon does not run git on a box's repository. The text is for the person who pushes or
/// fetches.
#[derive(Debug, thiserror::Error)]
pub(super) enum Refusal {
    #[error(
        "the box's repository was not used: its .git is a file or a link, not a directory. \
         Push to or fetch from a box whose workspace holds the whole repository."
    )]
    NotADirectory,
    #[error(
        "the box's repository was not used: its refs are not stored as files. \
         Run git refs migrate --ref-format=files in the box, then try again."
    )]
    RefStorage,
    #[error(
        "the box's repository was not used: its .git/config has {0}, \
         a repository format that min does not support."
    )]
    Format(String),
    #[error("the box's repository was not used: it has no .git/HEAD.")]
    NoHead,
    #[error(
        "the box's repository was not used: .git/{0} is not a regular file, \
         is too large, or could not be opened."
    )]
    Unreadable(&'static str),
    #[error(
        "the box's repository was not used: git could not read its .git/{0}. \
         Run git config --list in the box to see what is wrong with the file."
    )]
    Config(&'static str),
    #[error("the box's repository was not used: the host could not prepare for git: {0}")]
    Host(#[from] io::Error),
}

/// A git directory of the daemon's own over the repository of one box. It is removed on drop.
#[derive(Debug)]
pub(super) struct OwnGitDir {
    dir: TempDir,
    /// The box's `.git`, as it was when this was made.
    box_git: BoxGitDir,
    /// Where git finds the directories.
    seen: Seen,
}

/// The paths of the two directories, for the commands that use them.
#[derive(Debug, Clone)]
struct Seen {
    own: PathBuf,
    work_tree: PathBuf,
}

/// The box's `.git`, held open: the box can put a link in its place at any moment.
#[derive(Debug)]
struct BoxGitDir {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    _held: std::fs::File,
}

impl BoxGitDir {
    fn open(path: &Path) -> Result<Self, Refusal> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let held = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| match e.raw_os_error() {
                Some(libc::ELOOP | libc::ENOTDIR) => Refusal::NotADirectory,
                _ => Refusal::Host(e),
            })?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            Ok(Self {
                path: format!("/proc/self/fd/{}", held.as_raw_fd()).into(),
                _held: held,
            })
        }
        // The daemon runs only on Linux. Its tests run elsewhere too, where no path names a handle.
        #[cfg(not(target_os = "linux"))]
        {
            drop(held);
            Ok(Self { path: path.into() })
        }
    }
}

impl OwnGitDir {
    /// Makes the directory for the repository at `work_tree`, whose `.git` exists, for a command in
    /// a [`git_sandbox`]. It blocks.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] for a repository git cannot use this way, or a failure of the host.
    pub(super) fn create_for_sandbox(work_tree: &Path) -> Result<Self, Refusal> {
        let seen = Seen {
            own: git_sandbox::OWN_GIT_DIR.into(),
            work_tree: git_sandbox::WORK_TREE.into(),
        };
        Self::create_seen(work_tree, TempDir::new()?, seen)
    }

    /// As [`Self::create_for_sandbox`], for a command outside of one.
    #[cfg(test)]
    fn create(work_tree: &Path) -> Result<Self, Refusal> {
        let dir = TempDir::new()?;
        let seen = Seen {
            own: dir.path().to_owned(),
            work_tree: work_tree.to_owned(),
        };
        Self::create_seen(work_tree, dir, seen)
    }

    fn create_seen(work_tree: &Path, dir: TempDir, seen: Seen) -> Result<Self, Refusal> {
        let held = BoxGitDir::open(&work_tree.join(".git"))?;
        let box_git = &held.path;
        let head = read_box_file(box_git, "HEAD")?.ok_or(Refusal::NoHead)?;

        let own = dir.path();
        let link_to = seen.work_tree.join(".git");
        std::fs::write(own.join("HEAD"), head)?;
        std::fs::create_dir(own.join("hooks"))?;
        std::fs::create_dir(own.join("info"))?;
        for name in LINKED {
            std::os::unix::fs::symlink(link_to.join(name), own.join(name))?;
        }
        for entry in std::fs::read_dir(box_git)? {
            let name = entry?.file_name();
            if name.as_encoded_bytes().starts_with(SHARED_INDEX.as_bytes()) {
                std::os::unix::fs::symlink(link_to.join(&name), own.join(&name))?;
            }
        }

        let settings = carried_settings(box_git, own)?;
        std::fs::write(own.join("config"), own_config(&settings))?;
        if settings.contains_key("core.sparsecheckout")
            && let Some(patterns) = read_box_file(box_git, "info/sparse-checkout")?
        {
            std::fs::write(own.join("info/sparse-checkout"), patterns)?;
        }
        Ok(Self {
            dir,
            box_git: held,
            seen,
        })
    }

    pub(super) fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Lets a push write reflogs. A repository with no commit has no `logs`, and git does not make
    /// one through a link. A fetch writes nothing in the box's repository, so it does not call this.
    pub(super) fn allow_reflogs(&self) -> io::Result<()> {
        match std::fs::create_dir(self.box_git.path.join("logs")) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
            _ => Ok(()),
        }
    }

    /// The directory of the hooks git runs with this git directory. It starts empty.
    pub(super) fn hooks(&self) -> PathBuf {
        self.dir.path().join("hooks")
    }

    /// The variables that name the directories to a command line and to the hooks it runs.
    pub(super) fn env(&self) -> BTreeMap<String, String> {
        [
            ("OWN_GIT_DIR", self.seen.own.clone()),
            ("BOX_GIT_DIR", self.seen.work_tree.join(".git")),
            ("BOX_WORK_TREE", self.seen.work_tree.clone()),
        ]
        .into_iter()
        .map(|(name, path)| (name.to_owned(), path.to_string_lossy().into_owned()))
        .collect()
    }
}

/// The bytes of `name` in the box's directory `dir`, or `None` when there is none.
fn read_box_file(dir: &Path, name: &'static str) -> Result<Option<Vec<u8>>, Refusal> {
    read_untrusted_file(&dir.join(name)).map_err(|()| Refusal::Unreadable(name))
}

/// The [`CARRIED`] settings of the box's configuration. `own` holds the copy git parses.
fn carried_settings(box_git: &Path, own: &Path) -> Result<BTreeMap<String, String>, Refusal> {
    let mut all = parse_config(box_git, own, "config")?;
    check_format(&all)?;
    if all
        .get("extensions.worktreeconfig")
        .is_some_and(|value| is_true(value))
    {
        all.extend(parse_config(box_git, own, "config.worktree")?);
    }
    if all
        .get("extensions.refstorage")
        .is_some_and(|format| format != "files")
    {
        return Err(Refusal::RefStorage);
    }
    all.retain(|key, value| {
        // Every value these settings take is one word, so nothing here needs quoting.
        CARRIED.contains(&key.as_str())
            && !value.is_empty()
            && value.bytes().all(|b| b.is_ascii_alphanumeric())
    });
    if all
        .get("core.sparsecheckout")
        .is_some_and(|value| !is_true(value))
    {
        all.remove("core.sparsecheckout");
    }
    Ok(all)
}

/// Refuses a repository whose layout is not one this code knows. Git makes this check itself, and
/// here it sees only the daemon's configuration. As git does, it reads the extensions of a version 0
/// repository as if they were not there.
fn check_format(settings: &BTreeMap<String, String>) -> Result<(), Refusal> {
    let version = settings
        .get("core.repositoryformatversion")
        .map_or("0", String::as_str);
    match version {
        "0" => Ok(()),
        "1" => match settings.iter().find(|(key, _)| {
            key.starts_with("extensions.") && !KNOWN_EXTENSIONS.contains(&key.as_str())
        }) {
            Some((key, value)) => Err(Refusal::Format(format!("{key} = {value}"))),
            None => Ok(()),
        },
        _ => Err(Refusal::Format(format!(
            "core.repositoryformatversion = {version}"
        ))),
    }
}

/// Every setting of the box's file `name`, with the key as git prints it. An include is not followed.
fn parse_config(
    box_git: &Path,
    own: &Path,
    name: &'static str,
) -> Result<BTreeMap<String, String>, Refusal> {
    let Some(bytes) = read_box_file(box_git, name)? else {
        return Ok(BTreeMap::new());
    };
    let copy = own.join("box-config");
    std::fs::write(&copy, bytes)?;
    let mut cmd = Command::new("git");
    for var in git_repo_location_env() {
        cmd.env_remove(var);
    }
    let out = cmd
        .args(["config", "--no-includes", "--null", "--list", "--file"])
        .arg(&copy)
        .current_dir(own)
        // Without it git looks for a repository, and `safe.bareRepository` can refuse this one.
        .env("GIT_DIR", own)
        .stdin(Stdio::null())
        .output()?;
    std::fs::remove_file(&copy)?;
    if !out.status.success() {
        return Err(Refusal::Config(name));
    }
    Ok(out
        .stdout
        .split(|b| *b == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let entry = String::from_utf8_lossy(entry);
            // A key written without `=` is a true boolean, and git prints no value for it.
            let (key, value) = entry.split_once('\n').unwrap_or((&entry, "true"));
            (key.to_owned(), value.to_owned())
        })
        .collect())
}

fn is_true(value: &str) -> bool {
    ["true", "yes", "on", "1"]
        .iter()
        .any(|word| value.eq_ignore_ascii_case(word))
}

fn own_config(settings: &BTreeMap<String, String>) -> String {
    // `splitIndex`: git writes a shared index file beside its own `index`, which the box would not
    // have, so git writes a whole index.
    // `alternateRefsCommand`: without it git runs `git for-each-ref` in each repository that
    // `objects/info/alternates` names, the box's own included, with the configuration it has there.
    // Collection stays off: it is the box's to start.
    let mut text = "[core]\n\trepositoryformatversion = 1\n\tbare = false\n\
                    \tlogallrefupdates = true\n\tsplitIndex = false\n\
                    \talternateRefsCommand = true\n\
                    [gc]\n\tauto = 0\n\
                    [maintenance]\n\tauto = false\n\
                    [receive]\n\tautogc = false\n"
        .to_owned();
    for (key, value) in settings {
        if let Some((section, name)) = key.split_once('.') {
            text.push_str(&format!("[{section}]\n\t{name} = {value}\n"));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::git::{RECEIVE_PACK, UPLOAD_PACK, write_hooks};
    use std::os::unix::fs::PermissionsExt as _;

    fn git(dir: &Path, args: &[&str]) -> std::process::Output {
        let mut cmd = Command::new("git");
        for var in git_repo_location_env() {
            cmd.env_remove(var);
        }
        cmd.args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap()
    }

    fn ok(dir: &Path, args: &[&str]) -> String {
        let out = git(dir, args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "git {args:?}: {stderr}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// A box's repository with one commit, and a clone of it one commit ahead.
    struct Fixture {
        tmp: TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let this = Self {
                tmp: TempDir::new().unwrap(),
            };
            std::fs::create_dir(this.work_tree()).unwrap();
            ok(&this.work_tree(), &["init", "-q", "-b", "main"]);
            std::fs::write(this.work_tree().join("file"), "one\n").unwrap();
            ok(&this.work_tree(), &["add", "."]);
            ok(&this.work_tree(), &["commit", "-qm", "one"]);
            ok(this.tmp.path(), &["clone", "-q", "box", "clone"]);
            this.commit("two\n");
            this
        }

        fn work_tree(&self) -> PathBuf {
            self.tmp.path().join("box")
        }

        fn clone(&self) -> PathBuf {
            self.tmp.path().join("clone")
        }

        fn commit(&self, text: &str) {
            std::fs::write(self.clone().join("file"), text).unwrap();
            ok(&self.clone(), &["add", "."]);
            ok(&self.clone(), &["commit", "-qm", text.trim()]);
        }

        fn script(&self, name: &str, text: &str) -> String {
            let path = self.tmp.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path.to_str().unwrap().to_owned()
        }

        /// A stand-in for the daemon's side of the connection: `command` with the variables of `own`.
        fn served(&self, own: &OwnGitDir, command: &str) -> String {
            let exports: String = own
                .env()
                .iter()
                .map(|(name, value)| format!("export {name}='{value}'\n"))
                .collect();
            self.script("served", &format!("{exports}{command}"))
        }

        fn own(&self) -> OwnGitDir {
            let own = OwnGitDir::create(&self.work_tree()).unwrap();
            own.allow_reflogs().unwrap();
            write_hooks(&own.hooks()).unwrap();
            own
        }

        fn push(&self, own: &OwnGitDir, refspec: &str) -> std::process::Output {
            let served = self.served(own, RECEIVE_PACK);
            let receive = format!("--receive-pack={served}");
            git(&self.clone(), &["push", &receive, "../box", refspec])
        }

        /// Names a program at each place in `.git` where git looks for one, and returns the file
        /// the program writes to.
        fn name_programs(&self) -> PathBuf {
            let ran = self.tmp.path().join("ran");
            let program = self.script("program", &format!("echo ran >> '{}'\ncat", ran.display()));
            let events = [
                "pre-receive",
                "update",
                "post-receive",
                "reference-transaction",
                "post-checkout",
                "post-index-change",
            ];
            let work_tree = self.work_tree();
            for key in [
                "filter.x.smudge",
                "filter.x.clean",
                "core.fsmonitor",
                "diff.external",
                "hook.x.command",
            ] {
                ok(&work_tree, &["config", key, &program]);
            }
            let git_dir = work_tree.join(".git");
            std::fs::create_dir_all(git_dir.join("hooks")).unwrap();
            for event in events {
                ok(&work_tree, &["config", "--add", "hook.x.event", event]);
                std::fs::copy(&program, git_dir.join("hooks").join(event)).unwrap();
            }
            std::fs::create_dir_all(git_dir.join("info")).unwrap();
            std::fs::write(git_dir.join("info/attributes"), "* filter=x\n").unwrap();
            ran
        }
    }

    /// The control: the same repository, used as it is, does run the program.
    #[test]
    fn a_push_into_the_box_s_own_git_dir_runs_what_it_names() {
        let fixture = Fixture::new();
        let ran = fixture.name_programs();
        let hooks = TempDir::new().unwrap();
        write_hooks(hooks.path()).unwrap();
        let served = fixture.script(
            "served",
            &format!(
                "export OWN_GIT_DIR='{0}/.git' BOX_GIT_DIR='{0}/.git' BOX_WORK_TREE='{0}'\n\
                 git -c core.hooksPath='{1}' -c receive.denyCurrentBranch=ignore receive-pack '{0}'",
                fixture.work_tree().display(),
                hooks.path().display(),
            ),
        );
        let receive = format!("--receive-pack={served}");
        git(&fixture.clone(), &["push", &receive, "../box", "main"]);
        assert!(ran.exists());
    }

    #[test]
    fn a_push_runs_no_program_the_box_names() {
        for named_before in [true, false] {
            let fixture = Fixture::new();
            let (ran, own);
            if named_before {
                ran = fixture.name_programs();
                own = fixture.own();
            } else {
                own = fixture.own();
                ran = fixture.name_programs();
            }
            let _ = std::fs::remove_file(&ran);

            let out = fixture.push(&own, "main");

            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{stderr}");
            assert!(!ran.exists(), "named before: {named_before}: {stderr}");
            let file = std::fs::read_to_string(fixture.work_tree().join("file")).unwrap();
            assert_eq!(file, "two\n");
        }
    }

    /// The box's .gitmodules asks for the comparison that would run `git status` in there.
    #[test]
    fn a_push_runs_no_program_a_nested_repository_names() {
        let fixture = Fixture::new();
        let (work_tree, clone) = (fixture.work_tree(), fixture.clone());
        let nested = work_tree.join("nested");
        ok(&work_tree, &["init", "-q", "nested"]);
        std::fs::write(nested.join("n"), "n\n").unwrap();
        ok(&nested, &["add", "."]);
        ok(&nested, &["commit", "-qm", "n"]);
        std::fs::write(
            work_tree.join(".gitmodules"),
            "[submodule \"nested\"]\n\tpath = nested\n\turl = ./nested\n\tignore = none\n",
        )
        .unwrap();
        ok(&work_tree, &["add", "."]);
        ok(&work_tree, &["commit", "-qm", "nested"]);
        ok(&clone, &["fetch", "-q", "origin"]);
        ok(&clone, &["reset", "-q", "--hard", "origin/main"]);
        fixture.commit("three\n");
        let ran = fixture.tmp.path().join("ran");
        let program = fixture.script("program", &format!("echo ran >> '{}'", ran.display()));
        ok(&nested, &["config", "core.fsmonitor", &program]);
        std::fs::write(nested.join("n"), "edited\n").unwrap();
        // The control: the comparison without the option runs the program.
        git(&work_tree, &["diff", "--quiet"]);
        assert!(ran.exists());
        std::fs::remove_file(&ran).unwrap();

        let out = fixture.push(&fixture.own(), "main");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(!ran.exists(), "{stderr}");
        let file = std::fs::read_to_string(work_tree.join("file")).unwrap();
        assert_eq!(file, "three\n");
    }

    #[test]
    fn a_push_that_removes_a_nested_repository_leaves_the_worktree() {
        let fixture = Fixture::new();
        let (work_tree, clone) = (fixture.work_tree(), fixture.clone());
        let nested = work_tree.join("nested");
        ok(&work_tree, &["init", "-q", "nested"]);
        std::fs::write(nested.join("n"), "n\n").unwrap();
        ok(&nested, &["add", "."]);
        ok(&nested, &["commit", "-qm", "n"]);
        ok(&work_tree, &["add", "."]);
        ok(&work_tree, &["commit", "-qm", "nested"]);
        ok(&clone, &["fetch", "-q", "origin"]);
        ok(&clone, &["reset", "-q", "--hard", "origin/main"]);
        std::fs::remove_dir(clone.join("nested")).unwrap();
        std::fs::write(clone.join("nested"), "a file now\n").unwrap();
        fixture.commit("three\n");
        std::fs::write(nested.join("n"), "edited\n").unwrap();

        let out = fixture.push(&fixture.own(), "main");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("nested in the remote worktree"), "{stderr}");
        let kept = std::fs::read_to_string(nested.join("n")).unwrap();
        assert_eq!(kept, "edited\n");
        assert!(nested.join(".git").is_dir());
    }

    /// Git quotes such a name by default, and the hook cannot look for a quoted one.
    #[test]
    fn a_push_removes_a_nested_repository_that_is_gone_whatever_its_name() {
        let fixture = Fixture::new();
        let (work_tree, clone) = (fixture.work_tree(), fixture.clone());
        let nested = work_tree.join("n\u{e9}");
        ok(&work_tree, &["init", "-q", "n\u{e9}"]);
        ok(&nested, &["commit", "-q", "--allow-empty", "-m", "n"]);
        ok(&work_tree, &["add", "."]);
        ok(&work_tree, &["commit", "-qm", "nested"]);
        std::fs::remove_dir_all(&nested).unwrap();
        ok(&clone, &["fetch", "-q", "origin"]);
        ok(&clone, &["reset", "-q", "--hard", "origin/main"]);
        ok(&clone, &["rm", "-q", "--cached", "n\u{e9}"]);
        fixture.commit("three\n");

        let out = fixture.push(&fixture.own(), "main");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("skipping checkout"), "{stderr}");
        let file = std::fs::read_to_string(work_tree.join("file")).unwrap();
        assert_eq!(file, "three\n");
    }

    #[test]
    fn a_push_does_not_delete_a_branch_the_box_has_just_switched_to() {
        let fixture = Fixture::new();
        let work_tree = fixture.work_tree();
        ok(&work_tree, &["branch", "topic"]);
        let own = fixture.own();
        ok(&work_tree, &["checkout", "-q", "topic"]);
        let out = fixture.push(&own, ":topic");
        assert!(!out.status.success());
        ok(&work_tree, &["rev-parse", "--verify", "topic"]);
    }

    #[test]
    fn a_push_reads_an_index_the_box_has_just_split() {
        let fixture = Fixture::new();
        let work_tree = fixture.work_tree();
        let own = fixture.own();
        ok(&work_tree, &["update-index", "--split-index"]);
        let out = fixture.push(&own, "main");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("skipping checkout"), "{stderr}");
        let file = std::fs::read_to_string(work_tree.join("file")).unwrap();
        assert_eq!(file, "two\n");
    }

    #[test]
    fn a_head_that_cannot_be_moved_leaves_no_lock() {
        let fixture = Fixture::new();
        let work_tree = fixture.work_tree();
        std::fs::remove_dir_all(&work_tree).unwrap();
        std::fs::create_dir(&work_tree).unwrap();
        ok(&work_tree, &["init", "-q", "-b", "main"]);
        let own = fixture.own();
        // A directory is not replaced by a file.
        let head = work_tree.join(".git/HEAD");
        std::fs::remove_file(&head).unwrap();
        std::fs::create_dir(&head).unwrap();

        let out = fixture.push(&own, "main:topic");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("could not switch"), "{stderr}");
        assert!(!work_tree.join(".git/HEAD.lock").exists());
    }

    #[test]
    fn a_moved_head_replaces_a_link_and_is_not_put_where_it_leads() {
        let fixture = Fixture::new();
        let work_tree = fixture.work_tree();
        std::fs::remove_dir_all(&work_tree).unwrap();
        std::fs::create_dir(&work_tree).unwrap();
        ok(&work_tree, &["init", "-q", "-b", "main"]);
        let own = fixture.own();
        let elsewhere = TempDir::new().unwrap();
        let head = work_tree.join(".git/HEAD");
        std::fs::remove_file(&head).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), &head).unwrap();

        let out = fixture.push(&own, "main:topic");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
        let head = std::fs::read_to_string(&head).unwrap();
        assert_eq!(head, "ref: refs/heads/topic\n");
    }

    #[test]
    fn a_push_does_not_run_git_in_a_repository_the_box_borrows_from() {
        let fixture = Fixture::new();
        let work_tree = fixture.work_tree();
        ok(fixture.tmp.path(), &["clone", "-q", "box", "lender"]);
        let lender = fixture.tmp.path().join("lender/.git/objects");
        let alternates = work_tree.join(".git/objects/info/alternates");
        std::fs::write(alternates, format!("{}\n", lender.display())).unwrap();
        let own = fixture.own();
        let trace = fixture.tmp.path().join("trace");
        let served = fixture.served(
            &own,
            &format!("export GIT_TRACE='{}'\n{RECEIVE_PACK}", trace.display()),
        );

        let receive = format!("--receive-pack={served}");
        ok(
            &fixture.clone(),
            &["push", "-q", &receive, "../box", "main"],
        );

        let trace = std::fs::read_to_string(trace).unwrap();
        assert!(trace.contains("receive-pack"), "{trace}");
        assert!(!trace.contains("for-each-ref"), "{trace}");
    }

    #[test]
    fn a_push_does_not_delete_the_branch_of_a_linked_worktree() {
        let fixture = Fixture::new();
        let work_tree = fixture.work_tree();
        ok(&work_tree, &["branch", "feature"]);
        ok(&work_tree, &["worktree", "add", "-q", "../wt", "feature"]);
        let out = fixture.push(&fixture.own(), ":feature");
        assert!(!out.status.success());
        ok(&work_tree, &["rev-parse", "--verify", "feature"]);
    }

    #[test]
    fn a_push_reads_a_split_index_and_leaves_a_whole_one() {
        let fixture = Fixture::new();
        let work_tree = fixture.work_tree();
        ok(&work_tree, &["update-index", "--split-index"]);
        let shared = || {
            std::fs::read_dir(work_tree.join(".git"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.to_string_lossy().contains(SHARED_INDEX))
                .collect::<Vec<_>>()
        };
        assert_eq!(shared().len(), 1);

        let out = fixture.push(&fixture.own(), "main");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("skipping checkout"), "{stderr}");
        for path in shared() {
            std::fs::remove_file(path).unwrap();
        }
        assert_eq!(ok(&work_tree, &["status", "--porcelain"]), "");
        let file = std::fs::read_to_string(work_tree.join("file")).unwrap();
        assert_eq!(file, "two\n");
    }

    /// A link to an endless file, then a FIFO nobody writes to: neither is read, and the push ends.
    #[test]
    fn a_head_that_is_no_longer_a_file_is_not_read() {
        for fifo in [false, true] {
            let fixture = Fixture::new();
            let own = fixture.own();
            let head = fixture.work_tree().join(".git/HEAD");
            let before = std::fs::read(&head).unwrap();
            std::fs::remove_file(&head).unwrap();
            if fifo {
                assert!(
                    Command::new("mkfifo")
                        .arg(&head)
                        .status()
                        .unwrap()
                        .success()
                );
            } else {
                std::os::unix::fs::symlink("/dev/zero", &head).unwrap();
            }

            let out = fixture.push(&own, "main");

            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{stderr}");
            assert_eq!(std::fs::read(own.dir.path().join("HEAD")).unwrap(), before);
        }
    }

    #[test]
    fn a_head_lock_the_box_made_is_not_written_to() {
        let fixture = Fixture::new();
        let work_tree = fixture.work_tree();
        std::fs::remove_dir_all(&work_tree).unwrap();
        std::fs::create_dir(&work_tree).unwrap();
        ok(&work_tree, &["init", "-q", "-b", "main"]);
        let own = fixture.own();
        let lock = work_tree.join(".git/HEAD.lock");
        assert!(
            Command::new("mkfifo")
                .arg(&lock)
                .status()
                .unwrap()
                .success()
        );

        let out = fixture.push(&own, "main:topic");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("could not switch"), "{stderr}");
        assert_eq!(ok(&work_tree, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    }

    #[test]
    fn a_pushed_branch_is_checked_out_and_leaves_the_box_clean() {
        let fixture = Fixture::new();
        let out = fixture.push(&fixture.own(), "main");
        assert!(out.status.success());
        let work_tree = fixture.work_tree();
        assert_eq!(ok(&work_tree, &["status", "--porcelain"]), "");
        assert_eq!(ok(&work_tree, &["log", "-1", "--format=%s"]), "two");
        let index = std::fs::symlink_metadata(work_tree.join(".git/index")).unwrap();
        assert!(index.is_file());
    }

    #[test]
    fn a_push_keeps_a_file_the_box_changed() {
        let fixture = Fixture::new();
        std::fs::write(fixture.work_tree().join("file"), "edited\n").unwrap();
        let out = fixture.push(&fixture.own(), "main");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("skipping checkout of main"), "{stderr}");
        let file = std::fs::read_to_string(fixture.work_tree().join("file")).unwrap();
        assert_eq!(file, "edited\n");
    }

    #[test]
    fn a_first_push_moves_the_box_to_the_pushed_branch() {
        let fixture = Fixture::new();
        std::fs::remove_dir_all(fixture.work_tree()).unwrap();
        std::fs::create_dir(fixture.work_tree()).unwrap();
        ok(&fixture.work_tree(), &["init", "-q", "-b", "main"]);

        let out = fixture.push(&fixture.own(), "main:topic");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        let work_tree = fixture.work_tree();
        assert_eq!(
            ok(&work_tree, &["symbolic-ref", "HEAD"]),
            "refs/heads/topic"
        );
        assert!(work_tree.join(".git/logs/refs/heads/topic").is_file());
        assert_eq!(ok(&work_tree, &["status", "--porcelain"]), "");
        assert!(!work_tree.join(".git/HEAD.lock").exists());
    }

    #[test]
    fn a_fetch_serves_the_box_s_commits_and_writes_nothing_there() {
        let fixture = Fixture::new();
        let ran = fixture.name_programs();
        let _ = std::fs::remove_file(&ran);
        let logs = fixture.work_tree().join(".git/logs");
        std::fs::remove_dir_all(&logs).unwrap();
        let own = OwnGitDir::create(&fixture.work_tree()).unwrap();
        let served = fixture.served(&own, UPLOAD_PACK);
        ok(
            fixture.tmp.path(),
            &["clone", "-q", "-u", &served, "box", "fetched"],
        );
        let file = std::fs::read_to_string(fixture.tmp.path().join("fetched/file")).unwrap();
        assert_eq!(file, "one\n");
        assert!(!logs.exists());
        assert!(!ran.exists());
    }

    #[test]
    fn the_box_s_settings_are_carried_only_from_the_list() {
        let fixture = Fixture::new();
        fixture.name_programs();
        let work_tree = fixture.work_tree();
        ok(&work_tree, &["config", "core.autocrlf", "input"]);
        ok(
            &work_tree,
            &["config", "core.eol", "lf\n[core]\nfsmonitor=x"],
        );
        let own = fixture.own();
        let config = std::fs::read_to_string(own.dir.path().join("config")).unwrap();
        assert!(config.contains("autocrlf = input"), "{config}");
        for absent in ["fsmonitor", "filter", "hook", "external", "eol"] {
            assert!(!config.contains(absent), "{absent}: {config}");
        }
    }

    #[test]
    fn a_git_dir_that_is_not_a_directory_is_refused() {
        let fixture = Fixture::new();
        let git_dir = fixture.work_tree().join(".git");
        let moved = fixture.tmp.path().join("moved");
        std::fs::rename(&git_dir, &moved).unwrap();

        std::os::unix::fs::symlink(&moved, &git_dir).unwrap();
        let refused = OwnGitDir::create(&fixture.work_tree());
        assert!(matches!(refused, Err(Refusal::NotADirectory)));

        std::fs::remove_file(&git_dir).unwrap();
        std::fs::write(&git_dir, "gitdir: ../moved\n").unwrap();
        let refused = OwnGitDir::create(&fixture.work_tree());
        assert!(matches!(refused, Err(Refusal::NotADirectory)));
    }

    #[test]
    fn a_repository_format_this_code_does_not_know_is_refused() {
        let fixture = Fixture::new();
        let config = fixture.work_tree().join(".git/config");
        let own_dir = |version: &str, extensions: &str| {
            std::fs::write(
                &config,
                format!(
                    "[core]\n\trepositoryformatversion = {version}\n[extensions]\n{extensions}"
                ),
            )
            .unwrap();
            OwnGitDir::create(&fixture.work_tree())
        };
        let known = "\tnoop\n\tpreciousObjects = true\n\tobjectFormat = sha1\n";
        let unknown = "\tcompatObjectFormat = sha256\n";

        assert!(own_dir("1", known).is_ok());
        // Git too ignores the extensions of a version 0 repository.
        assert!(own_dir("0", unknown).is_ok());
        for (version, extensions, named) in [
            ("1", unknown, "extensions.compatobjectformat = sha256"),
            ("2", known, "core.repositoryformatversion = 2"),
        ] {
            match own_dir(version, extensions) {
                Err(Refusal::Format(what)) => assert_eq!(what, named),
                other => panic!("{version}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_first_push_of_a_sha256_repository_is_checked_out() {
        let fixture = Fixture::new();
        let (work_tree, clone) = (fixture.work_tree(), fixture.clone());
        for dir in [&work_tree, &clone] {
            std::fs::remove_dir_all(dir).unwrap();
            std::fs::create_dir(dir).unwrap();
            ok(dir, &["init", "-q", "-b", "main", "--object-format=sha256"]);
        }
        fixture.commit("two\n");

        let out = fixture.push(&fixture.own(), "main");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(!stderr.contains("skipping checkout"), "{stderr}");
        let file = std::fs::read_to_string(work_tree.join("file")).unwrap();
        assert_eq!(file, "two\n");
    }

    #[test]
    fn refs_not_stored_as_files_are_refused() {
        let fixture = Fixture::new();
        let config = fixture.work_tree().join(".git/config");
        let mut text = std::fs::read_to_string(&config).unwrap();
        text.push_str("[extensions]\n\trefStorage = reftable\n");
        std::fs::write(&config, text).unwrap();
        let refused = OwnGitDir::create(&fixture.work_tree());
        assert!(matches!(refused, Err(Refusal::RefStorage)));
    }
}
