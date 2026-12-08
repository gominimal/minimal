//! Git commands the daemon runs in a repository a box can write.
//!
//! A box owns its workspace, and with it the workspace's `.git`: the
//! repository's configuration, its hooks and its attribute files. The daemon
//! still runs git there, as itself and outside the box's sandbox: the at-risk
//! assessment before a destroy ([`crate::workspace_delta`]) and a `min` push
//! or fetch (`exec::git`). Those commands cannot run inside the box instead,
//! since a box need not have git installed. [`BoxRepo`] is how the daemon
//! runs them. Its commands
//!
//! * read no system or user configuration and no system attribute file;
//! * set, at command-line precedence, every setting that names a program for
//!   the operations the daemon runs ([`FIXED_SETTINGS`] and the hooks path),
//!   and empty out the program of every filter, diff and merge driver the
//!   repository's configuration defines ([`DRIVER_SETTINGS`]), so that
//!   neither a setting nor an attribute that selects a driver runs anything;
//! * start no transport, so no remote program runs: `GIT_ALLOW_PROTOCOL` is
//!   set and empty, which git checks before any `protocol.*.allow` setting,
//!   every protocol git documents and every one the repository's
//!   configuration names is set to `never` besides, and lazy fetching of a
//!   partial clone's missing objects is off where git supports turning it
//!   off (`GIT_NO_LAZY_FETCH`; with no transport it fails in any case);
//! * are refused for a repository whose `.git`, configuration, `info`
//!   directory or attribute file is a symlink or not of its expected kind,
//!   whose `.git` is a file (naming a directory elsewhere), which names
//!   another common directory, or whose configuration includes other files:
//!   each would have git read configuration from outside the workspace. The
//!   same holds for the repository's data: a repository is refused when
//!   anything under `.git` other than `hooks` (which the daemon's hooks
//!   path leaves unread) is a symlink, a FIFO or a device, or when it borrows
//!   objects from other repositories (`objects/info/alternates`), since git
//!   would follow either to read and write objects, refs and logs outside the
//!   workspace, as the daemon. A
//!   configuration with a `hook` section is refused too: git 2.54 and later
//!   run the command it names for an event, whatever the hooks path, and no
//!   one setting turns every such hook off. A
//!   configuration file over [`MAX_CONFIG_BYTES`] is refused before git
//!   reads it, and the daemon reads it itself, once, so the box cannot swap
//!   or grow it in between. Git's listing of it is read up to
//!   [`MAX_NAME_OUTPUT`], and the overrides it calls for must fit in a
//!   child's environment ([`MAX_DRIVER_NAME`], [`MAX_OVERRIDE_BYTES`]);
//! * are checked again against what the overrides were derived from,
//!   where a command could run a driver. The at-risk assessment brackets
//!   each of its commands with [`BoxRepo::recheck`], which rereads the
//!   layout and the configuration files and refuses the command (or
//!   discards its answer) on any difference. A push relies instead on its
//!   post-receive hook, which compares the files with the bytes the daemon
//!   checked, and checks the layout and the entries under `.git` again,
//!   before each git command it runs (its diff and checkout).
//!   Receive-pack, upload-pack and `git init` are not rechecked: they run no
//!   driver, and `git init` has no repository yet. The box can still change
//!   the files between the last check and git's own read: git opens them by
//!   path, and the box owns them while it runs, so this narrows the window
//!   and cannot close it;
//! * are refused on a host whose git is older than [`MIN_GIT`], which
//!   ignores `GIT_CONFIG_COUNT` and `GIT_CONFIG_GLOBAL` without an error and
//!   so would apply the repository's settings again. The version is asked
//!   on every use, so a newer git takes effect without a restart.
//!
//! The settings travel as `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_<n>`/
//! `GIT_CONFIG_VALUE_<n>`, so a driver name needs no quoting and the git
//! processes a command starts (a hook, a checkout run from a hook) inherit
//! them.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The settings that name a program for the git operations the daemon runs
/// in a box's repository (rev-parse, status, rev-list, diff, checkout,
/// symbolic-ref, receive-pack, upload-pack, init), with the value each is
/// given. The hooks path is set apart, by [`BoxRepo::env`]'s caller.
pub(crate) const FIXED_SETTINGS: &[(&str, &str)] = &[
    // Status, diff and checkout ask a file-system monitor for changed paths.
    ("core.fsmonitor", "false"),
    ("core.untrackedCache", "false"),
    // An attribute file of the user's (also unread with no user
    // configuration).
    ("core.attributesFile", "/dev/null"),
    // Receive-pack lists each alternate repository's refs with this command.
    // `true` is the daemon's choice, not the repository's, and lists none.
    ("core.alternateRefsCommand", "true"),
    // A diff's external program.
    ("diff.external", ""),
    // Checkout and status into submodules, whose repositories are not
    // checked here.
    ("submodule.recurse", "false"),
    // No transport at all, so no fetch for a submodule or a missing object.
    // A repository's `protocol.<name>.allow` is checked before this, so
    // [`PROTOCOLS`] and the names the configuration uses are set too, and
    // `GIT_ALLOW_PROTOCOL` (checked before either) is empty.
    ("protocol.allow", "never"),
    // The ssh program of an ssh transport (none starts).
    ("core.sshCommand", "false"),
    // An empty helper clears the list of credential helpers.
    ("credential.helper", ""),
    // Receive-pack starts housekeeping after a push.
    ("receive.autogc", "false"),
    ("gc.auto", "0"),
    ("maintenance.auto", "false"),
    // The signature check of a signed push.
    ("gpg.program", ""),
    ("gpg.openpgp.program", ""),
    ("gpg.x509.program", ""),
    ("gpg.ssh.program", ""),
];

/// The protocols git's documentation names for `protocol.<name>.allow`
/// (and the remote helpers git ships), each set to `never` after
/// [`FIXED_SETTINGS`]. Any other name the repository's configuration gives
/// a `protocol.<name>.allow` is set to `never` as well.
pub(crate) const PROTOCOLS: &[&str] = &[
    "ext", "fd", "file", "ftp", "ftps", "git", "http", "https", "ssh",
];

/// The setting that names the hooks directory.
pub(crate) const HOOKS_PATH: &str = "core.hooksPath";

/// Per kind of driver section (`<kind>.<name>.<key>`), the keys that name a
/// program and the value each gets for every driver the repository's
/// configuration defines. An empty command is no command; a filter left with
/// none must not be required, or a status would fail on it.
pub(crate) const DRIVER_SETTINGS: &[(&str, &[(&str, &str)])] = &[
    (
        "filter",
        &[
            ("clean", ""),
            ("smudge", ""),
            ("process", ""),
            ("required", "false"),
        ],
    ),
    (
        "diff",
        &[
            ("textconv", ""),
            ("command", ""),
            ("cachetextconv", "false"),
        ],
    ),
    ("merge", &[("driver", "")]),
];

/// The environment every such command gets, besides the settings.
const ENV: &[(&str, &str)] = &[
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_ATTR_NOSYSTEM", "1"),
    ("GIT_OPTIONAL_LOCKS", "0"),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_PAGER", "cat"),
    // An allow list with no protocol on it: git consults it instead of any
    // `protocol.*.allow` setting, so no transport starts, whatever the
    // repository's configuration says (an `ext::` or promisor remote, a
    // URL rewrite, an upload-pack, receive-pack or ssh program).
    ("GIT_ALLOW_PROTOCOL", ""),
    ("GIT_PROTOCOL_FROM_USER", "0"),
    // No lazy fetch of a partial clone's missing objects (git 2.45 and
    // later, and backports); older git fails the fetch at the allow list.
    ("GIT_NO_LAZY_FETCH", "1"),
];

/// Variables the daemon's own environment may hold that would move the
/// repository or add settings and programs of their own; removed from every
/// such command.
pub(crate) const REMOVED_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_QUARANTINE_PATH",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG",
    "GIT_EXTERNAL_DIFF",
    "GIT_ATTR_SOURCE",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "GIT_ASKPASS",
];

/// Most driver sections a repository may define before it is refused.
const MAX_DRIVERS: usize = 256;

/// Longest driver or protocol name (the subsection of `filter.<name>.*`,
/// `protocol.<name>.allow`) the daemon overrides; a longer one refuses the
/// repository. Far below the longest single environment string Linux
/// passes to a program (128 KiB).
const MAX_DRIVER_NAME: usize = 1024;

/// Most bytes the overrides of a repository's drivers and protocols may
/// take in a child's environment (`KEY=value` strings, [`ENV`] included);
/// more refuses the repository. Well inside the smallest argument and
/// environment space of the systems the daemon runs on (1 MiB on macOS).
const MAX_OVERRIDE_BYTES: usize = 256 << 10;

/// Most bytes of setting names `git config` may print for one
/// configuration file; git is stopped past it and the repository refused.
/// Git prints the whole section and subsection name for each key, so a
/// file under [`MAX_CONFIG_BYTES`] can print far more than itself.
const MAX_NAME_OUTPUT: u64 = 4 << 20;

/// Most bytes of `git config`'s error output kept for the log; the rest is
/// read and dropped.
const MAX_CONFIG_STDERR: u64 = 64 << 10;

/// Largest configuration file (`config`, `config.worktree`) the daemon
/// reads; a larger one refuses the repository. A repository's own
/// configuration is a few kilobytes even with many remotes and branches.
pub(crate) const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// Most entries under a repository's `.git` the daemon looks at
/// ([`plain_entries`]); more refuses the repository. Far above what git
/// leaves (it packs loose objects past a few thousand), and a bound on the
/// walk a box can make the daemon do.
pub(crate) const MAX_GIT_ENTRIES: usize = 1 << 20;

/// The oldest git whose commands read `GIT_CONFIG_COUNT` (2.31) and
/// `GIT_CONFIG_GLOBAL` (2.32). An older one ignores both without an error.
pub(crate) const MIN_GIT: (u32, u32) = (2, 32);

/// Why a box's repository is not used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Refusal {
    #[error("the workspace has no repository")]
    NoRepository,
    /// A part of the repository (`.git`, `config`, `config.worktree`,
    /// `info`, `info/attributes`) that is a symlink or not of its kind.
    #[error("the repository's {0} is not a {kind}", kind = expected_kind(.0))]
    NotOwn(&'static str),
    #[error("the repository names another common directory")]
    CommonDir,
    /// The configuration file (`config`, `config.worktree`) that holds an
    /// `include` or `includeIf` section.
    #[error("the repository's {0} includes another file")]
    Include(&'static str),
    /// The configuration file (`config`, `config.worktree`) that holds a
    /// `hook` section: git 2.54 and later run the command such a section
    /// names for an event, whatever `core.hooksPath` says.
    #[error("the repository's {0} defines hooks")]
    ConfigHooks(&'static str),
    #[error(
        "the repository's configuration defines more than {max} drivers and protocols",
        max = MAX_DRIVERS
    )]
    TooManyDrivers,
    #[error(
        "the repository's driver and protocol names do not fit in git's environment \
         ({each} bytes each, {total} in all)",
        each = MAX_DRIVER_NAME,
        total = MAX_OVERRIDE_BYTES
    )]
    LongNames,
    #[error("the repository's {0} is larger than {max} bytes", max = MAX_CONFIG_BYTES)]
    TooLarge(&'static str),
    /// The configuration file whose setting names, as git lists them, run
    /// past [`MAX_NAME_OUTPUT`].
    #[error(
        "the repository's {0} lists more than {max} bytes of setting names",
        max = MAX_NAME_OUTPUT
    )]
    ManyNames(&'static str),
    #[error("the host's {0} is older than git {min}", min = min_git())]
    OldGit(String),
    /// The host's git could not be run, or did not say its version: what
    /// went wrong is for the daemon's log ([`Self::detail`]).
    #[error("the host's git could not be run")]
    HostGit(String),
    /// The part of the repository (`.git`, `config`, `config.worktree`,
    /// `info`, `info/attributes`) that could not be read. What went wrong
    /// is for the daemon's log ([`Self::detail`]): git's message names the
    /// daemon's paths and may run to several lines.
    #[error("the repository's {0} could not be read")]
    Config(&'static str, String),
    /// The configuration files or the layout changed after the daemon
    /// derived its overrides from them ([`BoxRepo::recheck`]).
    #[error("the repository's configuration changed while the daemon used it")]
    Changed,
    /// An entry under `.git` (outside `hooks`) that is a symlink, a FIFO
    /// or a device. Its path, for the daemon's log only
    /// ([`Self::detail`]): the box chose the name.
    #[error("the repository's .git holds a symlink or a special file")]
    NotPlain(String),
    /// An `objects/info/alternates` file: git would read objects from the
    /// repositories it names.
    #[error("the repository borrows objects from another repository")]
    Alternates,
    #[error("the repository's .git holds more than {max} entries", max = MAX_GIT_ENTRIES)]
    ManyEntries,
}

/// [`MIN_GIT`] as git writes a version.
fn min_git() -> String {
    format!("{}.{}", MIN_GIT.0, MIN_GIT.1)
}

/// What a part of the repository [`Refusal::NotOwn`] names must be.
fn expected_kind(part: &str) -> &'static str {
    match part {
        ".git" | "info" => "directory",
        _ => "regular file",
    }
}

impl Refusal {
    /// What the person who owns the session can do about the refusal: one
    /// clause, naming the paths in the session's workspace.
    pub(crate) fn remedy(&self) -> String {
        match self {
            Self::NoRepository => "run git init in the session".to_owned(),
            Self::NotOwn(".git") => {
                "make .git in the session a directory of the workspace's own".to_owned()
            }
            Self::NotOwn(part) => format!(
                "make .git/{part} in the session a {} of its own, not a symlink",
                expected_kind(part)
            ),
            Self::CommonDir => "remove .git/commondir in the session".to_owned(),
            Self::Include(part) => {
                format!("remove the include and includeIf sections from .git/{part} in the session")
            }
            Self::ConfigHooks(part) => {
                format!("remove the hook sections from .git/{part} in the session")
            }
            Self::TooManyDrivers => "remove unused filter, diff, merge and protocol sections \
                                     from .git/config and .git/config.worktree in the session"
                .to_owned(),
            Self::LongNames => "shorten the filter, diff, merge and protocol section names \
                                in .git/config and .git/config.worktree in the session"
                .to_owned(),
            Self::TooLarge(part) => format!("shrink .git/{part} in the session"),
            Self::ManyNames(part) => {
                format!("shorten the long section names in .git/{part} in the session")
            }
            Self::OldGit(_) | Self::HostGit(_) => format!(
                "ask the host's administrator to install git {} or later",
                min_git()
            ),
            Self::Config(".git", _) => "check that .git in the session can be read".to_owned(),
            Self::Config(part, _) if part.starts_with("config") => {
                format!("check that git config --list --file .git/{part} works in the session")
            }
            Self::Config(part, _) => format!("check that .git/{part} in the session can be read"),
            Self::Changed => "try again, with nothing in the session rewriting .git/config \
                              or .git/config.worktree"
                .to_owned(),
            Self::NotPlain(_) => "replace each symlink and special file under .git in the \
                                  session (find .git -path .git/hooks -prune -o ! -type d \
                                  ! -type f ! -type s -print lists them)"
                .to_owned(),
            Self::Alternates => {
                "run git repack -a -d, then remove .git/objects/info/alternates in the session"
                    .to_owned()
            }
            Self::ManyEntries => "run git gc in the session".to_owned(),
        }
    }

    /// The daemon-side detail of a [`Refusal::Config`],
    /// [`Refusal::HostGit`] or [`Refusal::NotPlain`], for the log only.
    pub(crate) fn detail(&self) -> Option<&str> {
        match self {
            Self::Config(_, detail) | Self::HostGit(detail) | Self::NotPlain(detail) => {
                Some(detail.as_str())
            }
            _ => None,
        }
    }
}

/// A box's repository, checked for the daemon's use: the workspace root,
/// the driver and protocol settings its configuration needs overridden, and
/// the configuration files those were derived from.
#[derive(Debug, Clone)]
pub(crate) struct BoxRepo {
    root: PathBuf,
    git_dir: PathBuf,
    drivers: Vec<(String, String)>,
    configs: Checked,
}

/// The configuration files of a repository whose layout passed the checks,
/// each with the bytes the daemon read (`config`, then `config.worktree`;
/// one that does not exist is left out).
type Checked = Vec<(&'static str, Vec<u8>)>;

impl BoxRepo {
    /// Checks the repository at `root/.git` and lists its configuration's
    /// drivers. Blocking: it runs `git config` on the configuration files.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: no repository, or one the daemon does not use.
    pub(crate) fn open(root: &Path) -> Result<Self, Refusal> {
        Self::open_with(root, git_supported)
    }

    /// [`Self::open`], with `supported` in place of the host's git version
    /// check, so a test can stand in an old or missing git.
    pub(crate) fn open_with(
        root: &Path,
        supported: impl FnOnce() -> Result<(), Refusal>,
    ) -> Result<Self, Refusal> {
        supported()?;
        let git_dir = root.join(".git");
        let configs = read_layout(&git_dir)?;
        let mut names = Vec::new();
        for (rel, bytes) in &configs {
            let listed = config_names(bytes, rel)?;
            if listed.iter().any(|name| is_include(name)) {
                return Err(Refusal::Include(rel));
            }
            if listed.iter().any(|name| is_config_hook(name)) {
                return Err(Refusal::ConfigHooks(rel));
            }
            names.extend(listed);
        }
        Ok(Self {
            root: root.to_path_buf(),
            git_dir,
            drivers: driver_settings(&names)?,
            configs,
        })
    }

    /// Checks that the repository is still as [`Self::open`] found it: the
    /// same layout, and configuration files of the same bytes, so the
    /// overrides still cover every driver and protocol they define. Run
    /// right before and right after each command. Blocking; reads files only.
    ///
    /// This narrows, and cannot close, the window in which the box may
    /// change the configuration: git opens it by path after the last check.
    ///
    /// # Errors
    ///
    /// [`Refusal::Changed`], or the refusal the layout now calls for.
    pub(crate) fn recheck(&self) -> Result<(), Refusal> {
        if read_layout(&self.git_dir)? == self.configs {
            Ok(())
        } else {
            Err(Refusal::Changed)
        }
    }

    /// The workspace root the repository was opened at, as given to
    /// [`Self::open`]: what a test seam is keyed by.
    #[cfg(test)]
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// The configuration files the overrides were derived from, with the
    /// bytes the daemon read: what a push's hook compares the repository's
    /// against before each git command it runs.
    pub(crate) fn checked_configs(&self) -> &[(&'static str, Vec<u8>)] {
        &self.configs
    }

    /// Every setting a command in this repository gets, in order: the hooks
    /// path, [`FIXED_SETTINGS`], [`PROTOCOLS`], then the settings for the
    /// drivers and protocols the configuration names.
    pub(crate) fn settings(&self, hooks_path: &str) -> Vec<(String, String)> {
        let mut settings = fixed_settings(hooks_path);
        settings.extend(self.drivers.iter().cloned());
        settings
    }

    /// The environment a command in this repository gets: [`ENV`] and the
    /// [`Self::settings`] as `GIT_CONFIG_*` variables. Remove
    /// [`REMOVED_ENV`] from the command as well.
    pub(crate) fn env(&self, hooks_path: &str) -> Vec<(String, String)> {
        settings_env(&self.settings(hooks_path))
    }

    /// A `git` command for this repository's work tree, with no hooks: the
    /// git directory and work tree named on the command line, so no setting
    /// in the repository moves either.
    pub(crate) fn command(&self) -> Command {
        let mut cmd = Command::new("git");
        for name in REMOVED_ENV {
            cmd.env_remove(name);
        }
        cmd.envs(self.env("/dev/null"))
            .arg("--git-dir")
            .arg(&self.git_dir)
            .arg("--work-tree")
            .arg(&self.root)
            .current_dir(&self.root);
        cmd
    }
}

/// The layout checks of the repository at `git_dir` (a directory of its own
/// with no `commondir`; `config`, `config.worktree`, `info` and
/// `info/attributes` each of its kind and no symlink; no other symlink or
/// special file under it ([`plain_entries`]); no `objects/info/alternates`),
/// then the bytes of its configuration files ([`read_config`]).
fn read_layout(git_dir: &Path) -> Result<Checked, Refusal> {
    match std::fs::symlink_metadata(git_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Refusal::NoRepository);
        }
        Err(e) => return Err(Refusal::Config(".git", e.to_string())),
        Ok(meta) if !meta.file_type().is_dir() => return Err(Refusal::NotOwn(".git")),
        Ok(_) => {}
    }
    if std::fs::symlink_metadata(git_dir.join("commondir")).is_ok() {
        return Err(Refusal::CommonDir);
    }
    let mut files = Vec::new();
    for (rel, dir) in [
        ("config", false),
        ("config.worktree", false),
        ("info", true),
        ("info/attributes", false),
    ] {
        let path = git_dir.join(rel);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Refusal::Config(rel, e.to_string())),
            Ok(meta) => {
                let kind = meta.file_type();
                if (dir && !kind.is_dir()) || (!dir && !kind.is_file()) {
                    return Err(Refusal::NotOwn(rel));
                }
                if rel.starts_with("config") {
                    files.push((rel, path));
                }
            }
        }
    }
    plain_entries(git_dir)?;
    match std::fs::symlink_metadata(git_dir.join("objects/info/alternates")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(Refusal::Alternates),
    }
    files
        .into_iter()
        .map(|(rel, path)| read_config(&path, rel).map(|bytes| (rel, bytes)))
        .collect()
}

/// Checks that every entry under `git_dir` is a directory, a regular file or
/// a socket (git's file-system monitor leaves one, which no open reaches and
/// the daemon's settings leave unused), without following a symlink, leaving
/// out `hooks` at its top: the daemon names its own hooks path, so git does
/// not read that one. A symlink at
/// `objects`, `refs`, `logs`, `packed-refs`, `index` or anywhere below
/// them would have git read and write a repository outside the workspace as
/// the daemon, and a FIFO would block git's open of it. At most
/// [`MAX_GIT_ENTRIES`] entries are looked at.
///
/// A directory swapped for a symlink between its listing and its own read
/// is listed through the symlink; the bound keeps that walk finite, and the
/// entry is refused on the next check.
fn plain_entries(git_dir: &Path) -> Result<(), Refusal> {
    use std::os::unix::fs::FileTypeExt as _;
    let unreadable = |path: &Path, e: std::io::Error| {
        Refusal::Config(".git", format!("{}: {e}", path.display()))
    };
    let mut dirs = vec![git_dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).map_err(|e| unreadable(&dir, e))? {
            let entry = entry.map_err(|e| unreadable(&dir, e))?;
            seen += 1;
            if seen > MAX_GIT_ENTRIES {
                return Err(Refusal::ManyEntries);
            }
            if dir == git_dir && entry.file_name() == "hooks" {
                continue;
            }
            let path = entry.path();
            let kind = entry.file_type().map_err(|e| unreadable(&path, e))?;
            if kind.is_dir() {
                dirs.push(path);
            } else if !kind.is_file() && !kind.is_socket() {
                let rel = path.strip_prefix(git_dir).unwrap_or(&path);
                return Err(Refusal::NotPlain(format!("{rel:?}")));
            }
        }
    }
    Ok(())
}

/// The environment for `git init` in a workspace with no repository yet:
/// [`ENV`] and the fixed settings and protocols, with no hooks.
pub(crate) fn init_env() -> Vec<(String, String)> {
    settings_env(&fixed_settings("/dev/null"))
}

fn fixed_settings(hooks_path: &str) -> Vec<(String, String)> {
    let mut settings = vec![(HOOKS_PATH.to_owned(), hooks_path.to_owned())];
    settings.extend(
        FIXED_SETTINGS
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    );
    settings.extend(
        PROTOCOLS
            .iter()
            .map(|name| (format!("protocol.{name}.allow"), "never".to_owned())),
    );
    settings
}

fn settings_env(settings: &[(String, String)]) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = ENV
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    env.push(("GIT_CONFIG_COUNT".to_owned(), settings.len().to_string()));
    for (n, (key, value)) in settings.iter().enumerate() {
        env.push((format!("GIT_CONFIG_KEY_{n}"), key.clone()));
        env.push((format!("GIT_CONFIG_VALUE_{n}"), value.clone()));
    }
    env
}

/// Whether the host's git is [`MIN_GIT`] or later. Asked on every use, not
/// kept: once the git a refusal asks for is installed, or a failed probe
/// would succeed, the next push or fetch works without a daemon restart, and
/// the answer is always about the `git` the caller's commands then run.
pub(crate) fn git_supported() -> Result<(), Refusal> {
    git_version_check(Command::new("git"))
}

/// [`git_supported`] for the program `git` starts (`--version` is added).
fn git_version_check(mut git: Command) -> Result<(), Refusal> {
    for name in REMOVED_ENV {
        git.env_remove(name);
    }
    let out = git
        .arg("--version")
        .current_dir("/")
        .output()
        .map_err(|e| Refusal::HostGit(format!("git --version: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout);
    match parse_git_version(&text) {
        Some(version) if version >= MIN_GIT => Ok(()),
        Some(_) => Err(Refusal::OldGit(text.trim().to_owned())),
        None => Err(Refusal::HostGit(format!(
            "git --version said {:?}",
            text.trim()
        ))),
    }
}

/// The major and minor version in `git --version`'s line (`git version
/// 2.43.0`, `git version 2.39.5 (Apple Git-154)`).
fn parse_git_version(line: &str) -> Option<(u32, u32)> {
    let version = line
        .strip_prefix("git version ")?
        .split_whitespace()
        .next()?;
    let mut parts = version.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// One configuration file's bytes, read by the daemon: opened without
/// following a symlink or blocking on a FIFO, a regular file, and at most
/// [`MAX_CONFIG_BYTES`] long, read once so what git parses is what was
/// checked.
fn read_config(path: &Path, rel: &'static str) -> Result<Vec<u8>, Refusal> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                Refusal::NotOwn(rel)
            } else {
                Refusal::Config(rel, format!("{}: {e}", path.display()))
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|e| Refusal::Config(rel, format!("{}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(Refusal::NotOwn(rel));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(Refusal::TooLarge(rel));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Refusal::Config(rel, format!("{}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(Refusal::TooLarge(rel));
    }
    Ok(bytes)
}

/// The names of the settings in one configuration file's bytes (`rel`), as
/// git reads them without following includes. Git reads the bytes on its
/// stdin. Its output is read up to [`MAX_NAME_OUTPUT`] and its error
/// output up to [`MAX_CONFIG_STDERR`]; past the first, git is stopped and
/// the file refused.
fn config_names(config: &[u8], rel: &'static str) -> Result<Vec<String>, Refusal> {
    use std::io::{Read as _, Write as _};
    use std::process::Stdio;
    let mut cmd = Command::new("git");
    for name in REMOVED_ENV {
        cmd.env_remove(name);
    }
    let mut child = cmd
        .envs(ENV.iter().copied())
        .env("GIT_CONFIG_COUNT", "0")
        .args([
            "config",
            "--no-includes",
            "--null",
            "--name-only",
            "--list",
            "--file",
            "-",
        ])
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Refusal::HostGit(format!("git config: {e}")))?;
    // Git may write before it has read all of its input: feed it from a
    // thread of its own while its output is read here.
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut stderr = child.stderr.take().expect("stderr is piped");
    let input = config.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&input));
    // The start is kept for the log; the rest is read and dropped, so git
    // never waits on a full pipe.
    let errors = std::thread::spawn(move || {
        let mut kept = Vec::new();
        let _ = stderr
            .by_ref()
            .take(MAX_CONFIG_STDERR)
            .read_to_end(&mut kept);
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        kept
    });
    let mut names = Vec::new();
    let read = stdout
        .by_ref()
        .take(MAX_NAME_OUTPUT + 1)
        .read_to_end(&mut names);
    let over = names.len() as u64 > MAX_NAME_OUTPUT;
    if over {
        // Its stdin and stderr close with it, so both threads end.
        let _ = child.kill();
    }
    drop(stdout);
    let status = child.wait();
    let fed = feeder.join();
    let errors = errors.join().unwrap_or_default();
    if over {
        return Err(Refusal::ManyNames(rel));
    }
    read.map_err(|e| Refusal::Config(rel, format!("reading git config: {e}")))?;
    let status = status.map_err(|e| Refusal::Config(rel, e.to_string()))?;
    if !status.success() {
        return Err(Refusal::Config(
            rel,
            String::from_utf8_lossy(&errors).trim().to_owned(),
        ));
    }
    match fed {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(Refusal::Config(rel, format!("writing to git config: {e}"))),
        Err(_) => {
            return Err(Refusal::Config(
                rel,
                "writing to git config panicked".to_owned(),
            ));
        }
    }
    names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| {
            String::from_utf8(name.to_vec())
                .map_err(|_| Refusal::Config(rel, "a setting's name is not UTF-8".to_owned()))
        })
        .collect()
}

/// Whether a setting's name (its section lowercased by git) is in an
/// `include` or `includeIf` section.
fn is_include(name: &str) -> bool {
    matches!(name.split_once('.'), Some(("include" | "includeif", _)))
}

/// Whether a setting's name (its section lowercased by git) is in a `hook`
/// section. Git 2.54 and later run `hook.<name>.command` for the events
/// `hook.<name>.event` lists, beside the hooks directory, so
/// [`HOOKS_PATH`] does not cover them. Any setting of the section refuses
/// the repository: an override per name would have to match the names git
/// reads, and a later git may read more keys.
fn is_config_hook(name: &str) -> bool {
    matches!(name.split_once('.'), Some(("hook", _)))
}

/// The [`DRIVER_SETTINGS`] for every driver section among `names`
/// (`<kind>.<name>.<key>`, the kind lowercased by git, the name as
/// written), then `protocol.<name>.allow=never` for every protocol the
/// names allow that [`PROTOCOLS`] does not cover. More than
/// [`MAX_DRIVERS`] of them, a name over [`MAX_DRIVER_NAME`], or overrides
/// over [`MAX_OVERRIDE_BYTES`] refuse the repository: git could not be
/// started with them.
fn driver_settings(names: &[String]) -> Result<Vec<(String, String)>, Refusal> {
    let mut drivers = BTreeSet::new();
    let mut protocols = BTreeSet::new();
    for name in names {
        let Some((section, rest)) = name.split_once('.') else {
            continue;
        };
        let Some((driver, key)) = rest.rsplit_once('.') else {
            continue;
        };
        if section == "protocol" && key == "allow" && !PROTOCOLS.contains(&driver) {
            protocols.insert(driver.to_owned());
        }
        if let Some((kind, keys)) = DRIVER_SETTINGS.iter().find(|(kind, _)| *kind == section) {
            drivers.insert((*kind, *keys, driver.to_owned()));
        }
    }
    if drivers.len() + protocols.len() > MAX_DRIVERS {
        return Err(Refusal::TooManyDrivers);
    }
    if drivers
        .iter()
        .map(|(_, _, driver)| driver)
        .chain(&protocols)
        .any(|name| name.len() > MAX_DRIVER_NAME)
    {
        return Err(Refusal::LongNames);
    }
    let settings: Vec<(String, String)> = drivers
        .into_iter()
        .flat_map(|(kind, keys, driver)| {
            keys.iter()
                .map(move |(key, value)| (format!("{kind}.{driver}.{key}"), (*value).to_owned()))
        })
        .chain(
            protocols
                .into_iter()
                .map(|name| (format!("protocol.{name}.allow"), "never".to_owned())),
        )
        .collect();
    if env_bytes(&settings_env(&settings)) > MAX_OVERRIDE_BYTES {
        return Err(Refusal::LongNames);
    }
    Ok(settings)
}

/// The bytes an environment takes in a child: `KEY=value` and a NUL each.
fn env_bytes(env: &[(String, String)]) -> usize {
    env.iter()
        .map(|(key, value)| key.len() + value.len() + 2)
        .sum()
}

/// A repository whose configuration, hooks and attributes name a marker
/// program for each covered setting, for the tests here and in the modules
/// that use [`BoxRepo`].
#[cfg(test)]
pub(crate) mod test_fixture {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// The hooks the fixture installs, each running the marker program.
    pub(crate) const HOOKS: &[&str] = &[
        "pre-receive",
        "update",
        "post-receive",
        "post-update",
        "reference-transaction",
        "push-to-checkout",
        "proc-receive",
        "post-checkout",
        "post-index-change",
        "pre-auto-gc",
    ];

    /// The markers of the programs the fixture's configuration names (the
    /// hooks leave `hook-<name>`).
    pub(crate) const PROGRAMS: &[&str] = &[
        "alternate-refs",
        "credential",
        "diff-command",
        "diff-external",
        "filter-clean",
        "filter-process",
        "filter-smudge",
        "fsmonitor",
        "gpg",
        "merge-driver",
        "textconv",
    ];

    /// The markers only receive-pack reaches: a push's control
    /// (`exec::git`) shows each running in plain git. The control in
    /// [`super::tests`] shows every other one of [`markers`].
    pub(crate) const RECEIVE_MARKERS: &[&str] = &[
        "alternate-refs",
        "hook-post-receive",
        "hook-post-update",
        "hook-pre-auto-gc",
        "hook-pre-receive",
        "hook-proc-receive",
        "hook-push-to-checkout",
        "hook-reference-transaction",
        "hook-update",
    ];

    /// Every marker the fixture can leave: [`PROGRAMS`] and one per hook.
    pub(crate) fn markers() -> Vec<String> {
        let mut all: Vec<String> = PROGRAMS.iter().map(|p| (*p).to_owned()).collect();
        all.extend(HOOKS.iter().map(|hook| format!("hook-{hook}")));
        all.sort();
        all
    }

    pub(crate) fn git_available() -> bool {
        Command::new("git").arg("--version").output().is_ok()
    }

    /// Plain git, as a test's own tool: no system or user configuration,
    /// a fixed identity, and none of [`super::BoxRepo`]'s settings.
    pub(crate) fn plain_git(cwd: &Path) -> Command {
        let mut cmd = Command::new("git");
        for name in super::REMOVED_ENV {
            cmd.env_remove(name);
        }
        for name in [
            "GIT_ALLOW_PROTOCOL",
            "GIT_PROTOCOL_FROM_USER",
            "GIT_NO_LAZY_FETCH",
        ] {
            cmd.env_remove(name);
        }
        cmd.current_dir(cwd)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_COUNT", "0")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ]);
        cmd
    }

    pub(crate) fn run(mut cmd: Command) -> String {
        let out = cmd.output().expect("git runs");
        assert!(
            out.status.success(),
            "{cmd:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn write_exec(path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The fixture: `root` is a workspace whose repository has `main`
    /// (checked out, clean) and `side` (a different `a.txt`); `client`
    /// is a clone made before the settings were added; the marker program
    /// leaves one file per program in `markers`.
    pub(crate) struct Hostile {
        pub(crate) dir: tempfile::TempDir,
        pub(crate) root: PathBuf,
        pub(crate) client: PathBuf,
        pub(crate) markers: PathBuf,
    }

    impl Hostile {
        pub(crate) fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("workspace");
            let client = dir.path().join("client");
            let markers = dir.path().join("markers");
            let other = dir.path().join("other");
            let hooks = dir.path().join("hooks");
            for d in [&root, &markers, &other, &hooks] {
                std::fs::create_dir(d).unwrap();
            }
            let mark = dir.path().join("mark");
            write_exec(
                &mark,
                &format!(
                    "#!/bin/sh\n: > '{}'/\"$1\"\ncase \"$1\" in\n  filter-*) exec cat ;;\n  \
                     hook-pre-receive|hook-post-receive|hook-reference-transaction|\
                     hook-push-to-checkout) cat > /dev/null ;;\nesac\nexit 0\n",
                    markers.display()
                ),
            );
            let mark = mark.display().to_string();
            // `gpg.program` is run as a program, not through the shell, so
            // it names a script of its own.
            let gpg = dir.path().join("gpg");
            write_exec(&gpg, &format!("#!/bin/sh\nexec {mark} gpg \"$@\"\n"));

            let git = |args: &[&str]| {
                let mut cmd = plain_git(&root);
                cmd.args(args);
                run(cmd)
            };
            git(&["init", "-q", "-b", "main"]);
            // Without git's templates these do not exist yet.
            std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
            std::fs::create_dir_all(root.join(".git/info")).unwrap();
            std::fs::create_dir_all(root.join(".git/objects/info")).unwrap();
            std::fs::write(root.join("a.txt"), "v1\n").unwrap();
            std::fs::write(root.join("p.bin"), "p\n").unwrap();
            std::fs::write(
                root.join(".gitattributes"),
                "a.txt filter=x diff=y merge=z\np.bin filter=p\n",
            )
            .unwrap();
            git(&["add", "-A"]);
            git(&["commit", "-q", "-m", "one"]);
            git(&["checkout", "-q", "-b", "side"]);
            std::fs::write(root.join("a.txt"), "v2\n").unwrap();
            git(&["commit", "-q", "-am", "two"]);
            git(&["checkout", "-q", "main"]);
            let mut clone = plain_git(dir.path());
            clone.arg("clone").arg("-q").arg(&root).arg(&client);
            run(clone);
            let mut other_init = plain_git(&other);
            other_init.args(["init", "-q"]);
            run(other_init);
            // One pack now, so the pack a push keeps (`receive.unpackLimit`
            // below) makes two, over `gc.autoPackLimit`: housekeeping is due
            // after the push. Before the settings, so nothing runs here.
            let mut repack = plain_git(&root);
            repack.args(["repack", "-q", "-d"]);
            run(repack);

            for hook in HOOKS {
                let text = format!("#!/bin/sh\nexec {mark} hook-{hook}\n");
                write_exec(&hooks.join(hook), &text);
                write_exec(&root.join(".git/hooks").join(hook), &text);
            }
            std::fs::write(
                root.join(".git/info/attributes"),
                "a.txt filter=x diff=y merge=z\n",
            )
            .unwrap();
            let config = root.join(".git/config");
            let set = |key: &str, value: &str| {
                let mut cmd = plain_git(&root);
                cmd.args(["config", "--file"])
                    .arg(&config)
                    .args([key, value]);
                run(cmd);
            };
            set("core.fsmonitor", &format!("{mark} fsmonitor"));
            set("core.hooksPath", &hooks.display().to_string());
            set(
                "core.alternateRefsCommand",
                &format!("{mark} alternate-refs"),
            );
            set("filter.x.clean", &format!("{mark} filter-clean"));
            set("filter.x.smudge", &format!("{mark} filter-smudge"));
            set("filter.p.process", &format!("{mark} filter-process"));
            set("diff.y.textconv", &format!("{mark} textconv"));
            set("diff.y.command", &format!("{mark} diff-command"));
            set("diff.external", &format!("{mark} diff-external"));
            set("merge.z.driver", &format!("{mark} merge-driver %O %A %B"));
            set("gc.auto", "1");
            set("gc.autoDetach", "false");
            set("receive.autogc", "true");
            set("gpg.program", &gpg.display().to_string());
            set("credential.helper", &format!("{mark} credential"));
            // Housekeeping after a push: receive-pack runs `git maintenance
            // run --auto` (`gc --auto` on older git), whose gc runs the
            // pre-auto-gc hook once there are more packs than the limit.
            set("receive.unpackLimit", "1");
            set("gc.autoPackLimit", "1");
            set("maintenance.gc.enabled", "true");
            set("maintenance.autoDetach", "false");
            // A push to the checked-out branch runs push-to-checkout, and a
            // push to refs/for/ runs proc-receive.
            set("receive.denyCurrentBranch", "updateInstead");
            set("receive.procReceiveRefs", "refs/for");
            Self {
                dir,
                root,
                client,
                markers,
            }
        }

        /// Has the repository borrow objects from `other`
        /// (`objects/info/alternates`), so plain receive-pack runs the
        /// alternate refs command. Only for a control: [`super::BoxRepo`]
        /// refuses such a repository.
        pub(crate) fn add_alternates(&self) {
            std::fs::write(
                self.root.join(".git/objects/info/alternates"),
                format!("{}\n", self.dir.path().join("other/.git/objects").display()),
            )
            .unwrap();
        }

        /// The markers left so far, sorted.
        pub(crate) fn ran(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.markers)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        /// Rewrites `a.txt` and `p.bin` with their own content: same size,
        /// new mtime, so a status has to read them (and, with a clean or
        /// process filter, run it).
        pub(crate) fn touch(&self) {
            std::fs::write(self.root.join("a.txt"), "v1\n").unwrap();
            std::fs::write(self.root.join("p.bin"), "p\n").unwrap();
        }
    }

    /// A partial clone whose configuration names a program for a transport
    /// by each route git has, with one object (`side`'s `a.txt`) missing,
    /// so that a checkout or diff of `side` fetches it lazily from the
    /// promisor remotes in turn. Each route's program leaves a marker named
    /// for it in `markers`: `ext` (an `ext::` remote the configuration
    /// allows), `insteadof` (a URL rewritten to one), `uploadpack` (a
    /// local remote's upload-pack), `ssh` (`core.sshCommand`), `gitproxy`
    /// (`core.gitProxy`), `vcs` (a remote helper named by `remote.*.vcs`,
    /// found on [`Self::path`]) and `receivepack` (a push's receive-pack).
    pub(crate) struct Promisor {
        /// Holds the fixture's directory until the fixture is dropped.
        _dir: tempfile::TempDir,
        pub(crate) root: PathBuf,
        pub(crate) markers: PathBuf,
        /// `PATH` with the fixture's remote helper first.
        pub(crate) path: std::ffi::OsString,
    }

    /// The markers [`Promisor`]'s routes leave.
    pub(crate) const ROUTES: &[&str] = &[
        "ext",
        "gitproxy",
        "insteadof",
        "receivepack",
        "ssh",
        "uploadpack",
        "vcs",
    ];

    impl Promisor {
        pub(crate) fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("workspace");
            let markers = dir.path().join("markers");
            let bin = dir.path().join("bin");
            let other = dir.path().join("other");
            for d in [&root, &markers, &bin, &other] {
                std::fs::create_dir(d).unwrap();
            }
            for route in ROUTES {
                let file = if *route == "vcs" {
                    "git-remote-markvcs".to_owned()
                } else {
                    (*route).to_owned()
                };
                write_exec(
                    &bin.join(file),
                    &format!("#!/bin/sh\n: > '{}'/{route}\nexit 0\n", markers.display()),
                );
            }
            let prog = |route: &str| bin.join(route).display().to_string();

            let git = |args: &[&str]| {
                let mut cmd = plain_git(&root);
                cmd.args(args);
                run(cmd)
            };
            git(&["init", "-q", "-b", "main"]);
            std::fs::write(root.join("a.txt"), "v1\n").unwrap();
            git(&["add", "-A"]);
            git(&["commit", "-q", "-m", "one"]);
            git(&["checkout", "-q", "-b", "side"]);
            std::fs::write(root.join("a.txt"), "v2\n").unwrap();
            git(&["commit", "-q", "-am", "two"]);
            git(&["checkout", "-q", "main"]);
            let blob = git(&["rev-parse", "side:a.txt"]);
            let blob = blob.trim();
            std::fs::remove_file(root.join(".git/objects").join(&blob[..2]).join(&blob[2..]))
                .unwrap();
            let mut other_init = plain_git(&other);
            other_init.args(["init", "-q", "--bare"]);
            run(other_init);

            let config = root.join(".git/config");
            let set = |key: &str, value: &str| {
                let mut cmd = plain_git(&root);
                cmd.args(["config", "--file"])
                    .arg(&config)
                    .args([key, value]);
                run(cmd);
            };
            for protocol in ["ext", "file", "git", "ssh", "markvcs"] {
                set(&format!("protocol.{protocol}.allow"), "always");
            }
            set("remote.e.url", &format!("ext::{}", prog("ext")));
            set(
                &format!("url.ext::{}.insteadOf", prog("insteadof")),
                "rewrite-me:",
            );
            set("remote.i.url", "rewrite-me:");
            set("remote.u.url", &other.display().to_string());
            set("remote.u.uploadpack", &prog("uploadpack"));
            set("remote.u.receivepack", &prog("receivepack"));
            set("remote.s.url", "ssh://example.invalid/r.git");
            set("core.sshCommand", &prog("ssh"));
            set("remote.g.url", "git://example.invalid/r.git");
            set("core.gitProxy", &prog("gitproxy"));
            set("remote.v.url", "x");
            set("remote.v.vcs", "markvcs");
            for remote in ["e", "i", "u", "s", "g", "v"] {
                set(&format!("remote.{remote}.promisor"), "true");
            }
            let mut path = bin.clone().into_os_string();
            if let Some(rest) = std::env::var_os("PATH") {
                path.push(":");
                path.push(rest);
            }
            Self {
                _dir: dir,
                root,
                markers,
                path,
            }
        }

        /// The markers left so far, sorted.
        pub(crate) fn ran(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(&self.markers)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixture::{Hostile, RECEIVE_MARKERS, git_available, markers, plain_git, run};
    use super::*;

    /// The settings from the environment, as git reads them back.
    fn pairs(env: &[(String, String)]) -> Vec<(String, String)> {
        let get = |key: &str| {
            env.iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| panic!("{key} missing from {env:?}"))
        };
        let count: usize = get("GIT_CONFIG_COUNT").parse().unwrap();
        (0..count)
            .map(|n| {
                (
                    get(&format!("GIT_CONFIG_KEY_{n}")),
                    get(&format!("GIT_CONFIG_VALUE_{n}")),
                )
            })
            .collect()
    }

    /// The control on the list itself: every setting that names a program
    /// for the operations used is in it with its neutral value, the drivers
    /// the configuration defines get theirs, and no system or user
    /// configuration is read. Dropping any of them fails here.
    #[test]
    fn the_environment_sets_every_setting_that_names_a_program() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let fixture = Hostile::new();
        let repo = BoxRepo::open(&fixture.root).unwrap();
        let env = repo.env("/hooks");
        for (key, value) in ENV {
            assert!(
                env.contains(&((*key).to_owned(), (*value).to_owned())),
                "{key} missing: {env:?}"
            );
        }
        let expected: Vec<(String, String)> = [
            ("core.hooksPath", "/hooks"),
            ("core.fsmonitor", "false"),
            ("core.untrackedCache", "false"),
            ("core.attributesFile", "/dev/null"),
            ("core.alternateRefsCommand", "true"),
            ("diff.external", ""),
            ("submodule.recurse", "false"),
            ("protocol.allow", "never"),
            ("core.sshCommand", "false"),
            ("credential.helper", ""),
            ("receive.autogc", "false"),
            ("gc.auto", "0"),
            ("maintenance.auto", "false"),
            ("gpg.program", ""),
            ("gpg.openpgp.program", ""),
            ("gpg.x509.program", ""),
            ("gpg.ssh.program", ""),
            ("protocol.ext.allow", "never"),
            ("protocol.fd.allow", "never"),
            ("protocol.file.allow", "never"),
            ("protocol.ftp.allow", "never"),
            ("protocol.ftps.allow", "never"),
            ("protocol.git.allow", "never"),
            ("protocol.http.allow", "never"),
            ("protocol.https.allow", "never"),
            ("protocol.ssh.allow", "never"),
            ("diff.y.textconv", ""),
            ("diff.y.command", ""),
            ("diff.y.cachetextconv", "false"),
            ("filter.p.clean", ""),
            ("filter.p.smudge", ""),
            ("filter.p.process", ""),
            ("filter.p.required", "false"),
            ("filter.x.clean", ""),
            ("filter.x.smudge", ""),
            ("filter.x.process", ""),
            ("filter.x.required", "false"),
            ("merge.z.driver", ""),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        assert_eq!(pairs(&env), expected);
        for name in [
            "GIT_CONFIG_PARAMETERS",
            "GIT_DIR",
            "GIT_EXTERNAL_DIFF",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "GIT_PROXY_COMMAND",
            "GIT_ASKPASS",
        ] {
            assert!(REMOVED_ENV.contains(&name), "{name}");
        }

        // With no repository, `git init` still gets the fixed settings and
        // protocols.
        let fixed = FIXED_SETTINGS.len() + PROTOCOLS.len();
        let init = pairs(&init_env());
        assert_eq!(init.len(), fixed + 1);
        assert_eq!(
            init[0],
            ("core.hooksPath".to_owned(), "/dev/null".to_owned())
        );
        assert_eq!(init[1..], expected[1..=fixed]);
        assert!(init_env().contains(&("GIT_ALLOW_PROTOCOL".to_owned(), String::new())));
    }

    /// Status, diff, checkout, rev-parse and rev-list through [`BoxRepo`]
    /// in a repository whose configuration, hooks and attributes name a
    /// program for each setting: each command succeeds and nothing runs.
    /// The same commands in plain git run the programs (the control).
    #[test]
    fn no_program_the_repository_names_runs() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let fixture = Hostile::new();
        let repo = BoxRepo::open(&fixture.root).unwrap();
        let git = |args: &[&str]| {
            let mut cmd = repo.command();
            cmd.args(args);
            run(cmd)
        };
        fixture.touch();
        assert_eq!(
            git(&[
                "status",
                "--porcelain=v1",
                "-unormal",
                "--ignore-submodules=all"
            ]),
            ""
        );
        git(&[
            "diff",
            "--quiet",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=all",
            "HEAD",
        ]);
        git(&["diff", "--no-ext-diff", "--no-textconv", "HEAD", "side"]);
        git(&["rev-parse", "--show-toplevel"]);
        assert_eq!(
            git(&["rev-list", "--branches", "--not", "--remotes", "--count"]).trim(),
            "2"
        );
        git(&["checkout", "-qf", "side"]);
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("a.txt")).unwrap(),
            "v2\n"
        );
        git(&["checkout", "-qf", "main"]);
        // Without `--no-ext-diff` and `--no-textconv` the settings alone
        // keep the external diff, the driver's diff command and textconv
        // from running (git may stop at the empty command instead).
        std::fs::write(fixture.root.join("p.bin"), "q\n").unwrap();
        for args in [
            &["diff", "HEAD", "side"][..],
            &["diff", "--no-ext-diff", "HEAD", "side"][..],
            &["diff"][..],
        ] {
            let mut cmd = repo.command();
            cmd.args(args);
            let _ = cmd.output().expect("git runs");
        }
        std::fs::write(fixture.root.join("p.bin"), "p\n").unwrap();
        assert_eq!(fixture.ran(), Vec::<String>::new());

        // Control: plain git in the same repository runs every program the
        // fixture names that these commands can reach; the ones only
        // receive-pack reaches are the push's control, in `exec::git`.
        let plain = |args: &[&str]| {
            let mut cmd = plain_git(&fixture.root);
            cmd.args(args);
            cmd
        };
        fixture.touch();
        run(plain(&["status", "--porcelain"]));
        run(plain(&["checkout", "-qf", "side"]));
        run(plain(&["checkout", "-qf", "main"]));
        let _ = plain(&["diff", "--no-ext-diff", "main", "side"]).output();
        let _ = plain(&["diff", "main", "side"]).output();
        std::fs::write(fixture.root.join("p.bin"), "q\n").unwrap();
        let _ = plain(&["diff"]).output();
        std::fs::write(fixture.root.join("p.bin"), "p\n").unwrap();
        std::fs::write(fixture.root.join("a.txt"), "v3\n").unwrap();
        run(plain(&["commit", "-q", "-am", "three"]));
        run(plain(&["merge", "-q", "--no-ff", "-m", "merge", "side"]));
        // Signing and the credential helper fail (the marker prints
        // nothing), after they ran.
        let _ = plain(&["commit", "-q", "-S", "--allow-empty", "-m", "signed"]).output();
        let request = fixture.dir.path().join("credential-request");
        std::fs::write(&request, "protocol=https\nhost=example.invalid\n\n").unwrap();
        let mut fill = plain(&["credential", "fill"]);
        fill.env("GIT_TERMINAL_PROMPT", "0")
            .stdin(std::fs::File::open(&request).unwrap());
        let _ = fill.output();
        let ran = fixture.ran();
        for marker in markers()
            .into_iter()
            .filter(|m| !RECEIVE_MARKERS.contains(&m.as_str()))
        {
            assert!(ran.contains(&marker), "{marker} did not run: {ran:?}");
        }
    }

    /// A partial clone whose configuration names a transport program by
    /// every route (an allowed `ext::` remote, a URL rewrite, upload-pack,
    /// receive-pack, ssh, git proxy and remote-helper settings), missing an
    /// object a checkout and a diff need: through [`BoxRepo`] those fail
    /// and no program runs, and status still answers. Plain git in the same
    /// repository fetches the object lazily and runs them (the control).
    #[test]
    fn no_transport_program_the_repository_names_runs() {
        use super::test_fixture::{Promisor, ROUTES};
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        // Each command runs in a fixture of its own: a failed `checkout -f`
        // still moves HEAD to `side`, after which a diff of HEAD and `side`
        // compares one tree with itself and needs no object at all.
        let commands: [&[&str]; 3] = [
            &["status", "--porcelain=v1", "-unormal"],
            &["checkout", "-qf", "side"],
            &["diff", "--no-ext-diff", "--no-textconv", "HEAD", "side"],
        ];
        for args in commands {
            let fixture = Promisor::new();
            let repo = BoxRepo::open(&fixture.root).unwrap();
            assert!(
                repo.settings("/dev/null")
                    .contains(&("protocol.markvcs.allow".to_owned(), "never".to_owned())),
                "{:?}",
                repo.settings("/dev/null")
            );
            let head = |repo: &BoxRepo| {
                let mut cmd = repo.command();
                cmd.args(["rev-parse", "HEAD"]);
                run(cmd).trim().to_owned()
            };
            let before = head(&repo);
            let mut cmd = repo.command();
            cmd.env("PATH", &fixture.path).args(args);
            let out = cmd.output().expect("git runs");
            let report = format!(
                "{args:?}: {}, HEAD {before} then {}, ran {:?}\nstdout: {}\nstderr: {}",
                out.status,
                head(&repo),
                fixture.ran(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr),
            );
            // Status needs no missing object; checkout and diff need one.
            assert_eq!(out.status.success(), args[0] == "status", "{report}");
            assert_eq!(fixture.ran(), Vec::<String>::new(), "{report}");
        }

        // Control: plain git fetches the object through each promisor
        // remote in turn, and pushes through the configured receive-pack.
        let fixture = Promisor::new();
        let plain = |args: &[&str]| {
            let mut cmd = plain_git(&fixture.root);
            cmd.env("PATH", &fixture.path).args(args);
            cmd.output().expect("git runs")
        };
        plain(&["checkout", "-qf", "side"]);
        plain(&["push", "u", "main"]);
        assert_eq!(fixture.ran(), ROUTES);
    }

    /// A repository that would have git read configuration from outside the
    /// workspace is refused before any git command runs in it.
    #[test]
    fn a_repository_reaching_outside_the_workspace_is_refused() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let outside = tempfile::tempdir().unwrap();
        let mut init = plain_git(outside.path());
        init.args(["init", "-q"]);
        run(init);
        let outside_git = outside.path().join(".git");

        let fresh = || {
            let dir = tempfile::tempdir().unwrap();
            let mut init = plain_git(dir.path());
            init.args(["init", "-q"]);
            run(init);
            dir
        };

        let none = tempfile::tempdir().unwrap();
        assert_eq!(
            BoxRepo::open(none.path()).unwrap_err(),
            Refusal::NoRepository
        );

        let linked = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(&outside_git, linked.path().join(".git")).unwrap();
        assert_eq!(
            BoxRepo::open(linked.path()).unwrap_err(),
            Refusal::NotOwn(".git")
        );

        let gitfile = tempfile::tempdir().unwrap();
        std::fs::write(
            gitfile.path().join(".git"),
            format!("gitdir: {}\n", outside_git.display()),
        )
        .unwrap();
        assert_eq!(
            BoxRepo::open(gitfile.path()).unwrap_err(),
            Refusal::NotOwn(".git")
        );

        let config = fresh();
        let path = config.path().join(".git/config");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(outside_git.join("config"), &path).unwrap();
        assert_eq!(
            BoxRepo::open(config.path()).unwrap_err(),
            Refusal::NotOwn("config")
        );

        let info = fresh();
        let path = info.path().join(".git/info");
        let _ = std::fs::remove_dir_all(&path);
        std::os::unix::fs::symlink(outside.path(), &path).unwrap();
        assert_eq!(
            BoxRepo::open(info.path()).unwrap_err(),
            Refusal::NotOwn("info")
        );

        let common = fresh();
        std::fs::write(
            common.path().join(".git/commondir"),
            format!("{}\n", outside_git.display()),
        )
        .unwrap();
        assert_eq!(
            BoxRepo::open(common.path()).unwrap_err(),
            Refusal::CommonDir
        );

        for key in ["include.path", "includeIf.gitdir:/.path"] {
            let include = fresh();
            let mut set = plain_git(include.path());
            set.args(["config", key]).arg(outside_git.join("config"));
            run(set);
            assert_eq!(
                BoxRepo::open(include.path()).unwrap_err(),
                Refusal::Include("config"),
                "{key}"
            );
        }
        // The refusal names the file the include is in.
        let worktree = fresh();
        std::fs::write(
            worktree.path().join(".git/config.worktree"),
            format!(
                "[include]\n\tpath = {}\n",
                outside_git.join("config").display()
            ),
        )
        .unwrap();
        let refusal = BoxRepo::open(worktree.path()).unwrap_err();
        assert_eq!(refusal, Refusal::Include("config.worktree"));
        assert!(
            refusal.remedy().contains(".git/config.worktree"),
            "{}",
            refusal.remedy()
        );

        // A hook the configuration defines is refused: git 2.54 and later
        // run its command for the event, with the hooks directory elsewhere.
        for key in [
            "hook.x.command",
            "hook.x.event",
            "hook.x.enabled",
            "HOOK.jobs",
        ] {
            let hooked = fresh();
            let mut set = plain_git(hooked.path());
            set.args(["config", key, "1"]);
            run(set);
            let refusal = BoxRepo::open(hooked.path()).unwrap_err();
            assert_eq!(refusal, Refusal::ConfigHooks("config"), "{key}");
            assert!(
                refusal.remedy().contains("hook sections from .git/config"),
                "{}",
                refusal.remedy()
            );
        }
        let worktree = fresh();
        std::fs::write(
            worktree.path().join(".git/config.worktree"),
            "[hook \"x\"]\n\tevent = pre-receive\n\tcommand = true\n",
        )
        .unwrap();
        assert_eq!(
            BoxRepo::open(worktree.path()).unwrap_err(),
            Refusal::ConfigHooks("config.worktree")
        );
        // The control, where the host's git reads such sections (2.54 and
        // later): with the hooks directory pointed away, as the daemon's
        // overrides point it, the configured command still runs.
        let control = fresh();
        let marker = control.path().join("ran-config-hook");
        for (key, value) in [
            ("hook.x.event", "reference-transaction".to_owned()),
            ("hook.x.command", format!(": > '{}'", marker.display())),
        ] {
            let mut set = plain_git(control.path());
            set.args(["config", key, &value]);
            run(set);
        }
        let mut commit = plain_git(control.path());
        commit.args(["-c", "core.hooksPath=/dev/null", "commit", "-q"]);
        commit.args(["--allow-empty", "-m", "control"]);
        run(commit);
        let mut version = plain_git(control.path());
        version.arg("--version");
        let version = run(version);
        let mut parts = version
            .trim()
            .trim_start_matches("git version ")
            .split('.')
            .map(|part| part.parse::<u32>().unwrap_or(0));
        let reads_config_hooks = (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (2, 54);
        if reads_config_hooks {
            assert!(
                marker.exists(),
                "{version}: the configured hook did not run"
            );
        } else {
            eprintln!("control skipped: {} reads no hook sections", version.trim());
        }

        // A configuration over the limit is refused before git reads it.
        let large = fresh();
        let path = large.path().join(".git/config");
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str(&format!(
            "[x]\n\ty = {}\n",
            "z".repeat(usize::try_from(MAX_CONFIG_BYTES).unwrap())
        ));
        std::fs::write(&path, text).unwrap();
        assert_eq!(
            BoxRepo::open(large.path()).unwrap_err(),
            Refusal::TooLarge("config")
        );

        // The control: a plain repository is used.
        let plain = fresh();
        assert!(BoxRepo::open(plain.path()).is_ok());
    }

    /// A configuration whose names git would list past [`MAX_NAME_OUTPUT`]
    /// (one long subsection, many keys: a few kilobytes of file) is refused
    /// once git's output reaches the limit, not buffered whole. The same
    /// section with a few keys is used (the control).
    #[test]
    fn a_listing_past_its_limit_is_refused() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let section = format!("[x \"{}\"]\n", "s".repeat(10_000));
        let config = |keys: usize| {
            let dir = tempfile::tempdir().unwrap();
            let mut init = plain_git(dir.path());
            init.args(["init", "-q"]);
            run(init);
            let path = dir.path().join(".git/config");
            let mut text = std::fs::read_to_string(&path).unwrap();
            text.push_str(&section);
            text.push_str(&"\tk\n".repeat(keys));
            std::fs::write(&path, &text).unwrap();
            assert!((text.len() as u64) < MAX_CONFIG_BYTES);
            dir
        };
        // 1000 names of 10 kB each: about 10 MB listed from 13 kB of file.
        let wordy = config(1000);
        assert_eq!(
            BoxRepo::open(wordy.path()).unwrap_err(),
            Refusal::ManyNames("config")
        );
        let plain = config(3);
        assert!(BoxRepo::open(plain.path()).is_ok());
    }

    /// Overrides that would not fit in git's environment refuse the
    /// repository: a driver or protocol name over [`MAX_DRIVER_NAME`], or
    /// names that together take over [`MAX_OVERRIDE_BYTES`] while their
    /// count is within [`MAX_DRIVERS`]. Names at the limits are used.
    #[test]
    fn overrides_that_do_not_fit_the_environment_are_refused() {
        let names = |count: usize, len: usize, kind: &str| -> Vec<String> {
            (0..count)
                .map(|n| format!("{kind}.{n:0len$}.x", len = len))
                .collect()
        };
        assert!(driver_settings(&names(1, MAX_DRIVER_NAME, "filter")).is_ok());
        for kind in ["filter", "diff", "merge"] {
            assert_eq!(
                driver_settings(&names(1, MAX_DRIVER_NAME + 1, kind)),
                Err(Refusal::LongNames),
                "{kind}"
            );
        }
        let protocol = format!("protocol.{}.allow", "p".repeat(MAX_DRIVER_NAME + 1));
        assert_eq!(driver_settings(&[protocol]), Err(Refusal::LongNames));

        // MAX_DRIVERS filters of 600 bytes: four overrides each, over the
        // total; short names in the same count fit.
        let many = names(MAX_DRIVERS, 600, "filter");
        assert_eq!(driver_settings(&many), Err(Refusal::LongNames));
        let settings = driver_settings(&names(MAX_DRIVERS, 8, "filter")).unwrap();
        assert_eq!(settings.len(), MAX_DRIVERS * 4);
        assert!(env_bytes(&settings_env(&settings)) <= MAX_OVERRIDE_BYTES);
        assert_eq!(
            driver_settings(&names(MAX_DRIVERS + 1, 8, "filter")),
            Err(Refusal::TooManyDrivers)
        );

        // Through `BoxRepo::open`: a repository with one such filter.
        if !git_available() {
            eprintln!("skipping the repository case: no git binary in this environment");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut init = plain_git(dir.path());
        init.args(["init", "-q"]);
        run(init);
        let mut set = plain_git(dir.path());
        set.args(["config", &format!("filter.{}.clean", "f".repeat(2000)), "x"]);
        run(set);
        assert_eq!(BoxRepo::open(dir.path()).unwrap_err(), Refusal::LongNames);
    }

    /// A repository whose data leads out of the workspace (a symlink at
    /// `objects`, `refs`, `packed-refs`, a loose ref or a log), holds a
    /// special file (a FIFO among its refs) or borrows objects from another
    /// repository (`objects/info/alternates`) is refused. A symlinked
    /// `hooks`, which the daemon's hooks path leaves unread, is not. The
    /// control: plain git follows the symlinks, so a push into a workspace
    /// whose `objects` and `refs` lead to another repository lands there.
    #[test]
    fn a_repository_whose_data_reaches_outside_is_refused() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let git = |cwd: &Path, args: &[&str]| {
            let mut cmd = plain_git(cwd);
            cmd.args(args);
            run(cmd)
        };
        let outside = tempfile::tempdir().unwrap();
        git(outside.path(), &["init", "-q", "-b", "main"]);
        std::fs::write(outside.path().join("s.txt"), "outside\n").unwrap();
        git(outside.path(), &["add", "-A"]);
        git(outside.path(), &["commit", "-q", "-m", "outside"]);
        git(outside.path(), &["pack-refs", "--all"]);
        let outside_git = outside.path().join(".git");
        let fresh = || {
            let dir = tempfile::tempdir().unwrap();
            git(dir.path(), &["init", "-q", "-b", "main"]);
            git(dir.path(), &["commit", "-q", "--allow-empty", "-m", "one"]);
            std::fs::create_dir_all(dir.path().join(".git/objects/info")).unwrap();
            dir
        };
        let link = |dir: &Path, rel: &str, target: &Path| {
            let path = dir.join(".git").join(rel);
            if path.is_dir() {
                std::fs::remove_dir_all(&path).unwrap();
            } else if std::fs::symlink_metadata(&path).is_ok() {
                std::fs::remove_file(&path).unwrap();
            }
            std::os::unix::fs::symlink(target, &path).unwrap();
        };

        // The control: the push follows the symlinks into `outside`.
        let linked = fresh();
        link(linked.path(), "objects", &outside_git.join("objects"));
        link(linked.path(), "refs", &outside_git.join("refs"));
        let client = fresh();
        let mut push = plain_git(client.path());
        push.args(["push", "-q"])
            .arg(linked.path())
            .arg("HEAD:refs/heads/pushed");
        run(push);
        assert_eq!(
            git(outside.path(), &["rev-parse", "pushed"]),
            git(client.path(), &["rev-parse", "HEAD"]),
            "the push landed in the repository outside"
        );
        assert!(
            matches!(BoxRepo::open(linked.path()), Err(Refusal::NotPlain(_))),
            "objects and refs leading outside were not refused"
        );

        for (rel, target) in [
            ("objects", outside_git.join("objects")),
            ("refs", outside_git.join("refs")),
            ("packed-refs", outside_git.join("packed-refs")),
            ("refs/heads/main", outside_git.join("HEAD")),
            ("logs/HEAD", outside_git.join("logs/HEAD")),
            ("index", outside_git.join("index")),
        ] {
            let dir = fresh();
            link(dir.path(), rel, &target);
            let refused = BoxRepo::open(dir.path());
            assert!(
                matches!(&refused, Err(Refusal::NotPlain(at)) if at.contains(rel)),
                "a symlink at {rel}: {refused:?}"
            );
        }

        let fifo = fresh();
        nix::unistd::mkfifo(
            &fifo.path().join(".git/refs/heads/fifo"),
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        let refused = BoxRepo::open(fifo.path());
        assert!(
            matches!(&refused, Err(Refusal::NotPlain(_))),
            "a FIFO among the refs: {refused:?}"
        );

        let borrowing = fresh();
        std::fs::write(
            borrowing.path().join(".git/objects/info/alternates"),
            format!("{}\n", outside_git.join("objects").display()),
        )
        .unwrap();
        assert_eq!(
            BoxRepo::open(borrowing.path()).unwrap_err(),
            Refusal::Alternates
        );

        // A symlinked hooks directory, and a symlink in it, are not read.
        let hooks = fresh();
        let _ = std::fs::remove_dir_all(hooks.path().join(".git/hooks"));
        std::fs::create_dir(hooks.path().join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink(
            outside_git.join("HEAD"),
            hooks.path().join(".git/hooks/post-checkout"),
        )
        .unwrap();
        BoxRepo::open(hooks.path()).unwrap();
        link(hooks.path(), "hooks", outside.path());
        BoxRepo::open(hooks.path()).unwrap();
        // Nor is the socket git's file-system monitor leaves.
        let _monitor =
            std::os::unix::net::UnixListener::bind(hooks.path().join(".git/fsmonitor--daemon.ipc"))
                .unwrap();
        BoxRepo::open(hooks.path()).unwrap();
    }

    /// An entry under `.git` that becomes a symlink, or an alternates file
    /// that appears, after [`BoxRepo::open`] is refused by
    /// [`BoxRepo::recheck`]; the repository put back passes again.
    #[test]
    fn a_link_or_alternates_after_open_is_refused() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut init = plain_git(dir.path());
        init.args(["init", "-q"]);
        run(init);
        let git_dir = dir.path().join(".git");
        std::fs::create_dir_all(git_dir.join("objects/info")).unwrap();
        let repo = BoxRepo::open(dir.path()).unwrap();
        assert_eq!(repo.recheck(), Ok(()));

        let elsewhere = tempfile::tempdir().unwrap();
        let link = git_dir.join("refs/elsewhere");
        std::os::unix::fs::symlink(elsewhere.path(), &link).unwrap();
        let refused = repo.recheck();
        assert!(
            matches!(&refused, Err(Refusal::NotPlain(_))),
            "a symlink under refs: {refused:?}"
        );
        std::fs::remove_file(&link).unwrap();
        assert_eq!(repo.recheck(), Ok(()), "put back");

        let alternates = git_dir.join("objects/info/alternates");
        std::fs::write(&alternates, format!("{}\n", elsewhere.path().display())).unwrap();
        assert_eq!(repo.recheck(), Err(Refusal::Alternates));
        std::fs::remove_file(&alternates).unwrap();
        assert_eq!(repo.recheck(), Ok(()), "put back");
    }

    /// A repository that changes after [`BoxRepo::open`] derived its
    /// overrides is refused by [`BoxRepo::recheck`]: a filter added to its
    /// configuration (which the overrides do not name), the same in
    /// `config.worktree`, a configuration swapped for a symlink, and a
    /// `commondir` that appears. The control: the unchanged repository, and
    /// one put back byte for byte, pass.
    #[test]
    fn a_repository_changed_after_open_is_refused() {
        if !git_available() {
            eprintln!("skipping: no git binary in this environment");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut init = plain_git(dir.path());
        init.args(["init", "-q"]);
        run(init);
        let git_dir = dir.path().join(".git");
        let config = git_dir.join("config");
        let original = std::fs::read(&config).unwrap();
        let repo = BoxRepo::open(dir.path()).unwrap();
        assert_eq!(repo.recheck(), Ok(()));
        assert_eq!(
            repo.checked_configs().to_vec(),
            vec![("config", original.clone())]
        );

        let late = b"[filter \"late\"]\n\tsmudge = /bin/false\n";
        let mut added = original.clone();
        added.extend_from_slice(late);
        std::fs::write(&config, &added).unwrap();
        assert_eq!(repo.recheck(), Err(Refusal::Changed));
        std::fs::write(&config, &original).unwrap();
        assert_eq!(repo.recheck(), Ok(()), "put back byte for byte");

        let worktree = git_dir.join("config.worktree");
        std::fs::write(&worktree, late).unwrap();
        assert_eq!(repo.recheck(), Err(Refusal::Changed));
        std::fs::remove_file(&worktree).unwrap();
        assert_eq!(repo.recheck(), Ok(()));

        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, &original).unwrap();
        std::fs::remove_file(&config).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &config).unwrap();
        assert_eq!(repo.recheck(), Err(Refusal::NotOwn("config")));
        std::fs::remove_file(&config).unwrap();
        std::fs::write(&config, &original).unwrap();
        assert_eq!(repo.recheck(), Ok(()));

        std::fs::write(git_dir.join("commondir"), "../elsewhere\n").unwrap();
        assert_eq!(repo.recheck(), Err(Refusal::CommonDir));
    }

    /// The version check is asked again each time: an old git's refusal and
    /// a failed probe last only until git changes. (`git_supported` is this
    /// check of `git`, with nothing kept between calls.)
    #[test]
    fn a_version_refusal_is_not_kept() {
        let says = |line: &str| {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", &format!("echo '{line}'")]);
            cmd
        };
        assert_eq!(
            git_version_check(says("git version 2.31.0")),
            Err(Refusal::OldGit("git version 2.31.0".to_owned()))
        );
        assert_eq!(git_version_check(says("git version 2.43.0")), Ok(()));
        // A git that cannot be started is the host's to fix, not the
        // repository's.
        let missing = git_version_check(Command::new("/nonexistent/git")).unwrap_err();
        assert!(matches!(missing, Refusal::HostGit(_)), "{missing:?}");
        assert!(!missing.remedy().contains(".git/"), "{}", missing.remedy());
        assert_eq!(git_version_check(says("git version 2.32.0")), Ok(()));
    }

    /// The version check reads the major and minor version from each form
    /// of `git --version`'s line, and the minimum is the first git that
    /// reads both `GIT_CONFIG_COUNT` and `GIT_CONFIG_GLOBAL`.
    #[test]
    fn the_git_version_is_read_from_its_line() {
        assert_eq!(parse_git_version("git version 2.43.0\n"), Some((2, 43)));
        assert_eq!(
            parse_git_version("git version 2.39.5 (Apple Git-154)"),
            Some((2, 39))
        );
        assert_eq!(
            parse_git_version("git version 2.31.1.windows.1"),
            Some((2, 31))
        );
        assert_eq!(parse_git_version("not git"), None);
        assert_eq!(MIN_GIT, (2, 32));
        assert!(parse_git_version("git version 2.31.8").unwrap() < MIN_GIT);
    }

    /// Each refusal reads as one line with a next step, and a configuration
    /// git could not read says so without git's message, which names the
    /// daemon's paths; the message stays for the log.
    #[test]
    fn a_refusal_names_a_next_step_and_no_daemon_path() {
        let detail = "fatal: bad config line 1 in file /var/lib/x/.git/config\nmore";
        let refusals = [
            Refusal::NoRepository,
            Refusal::NotOwn(".git"),
            Refusal::NotOwn("config"),
            Refusal::NotOwn("info"),
            Refusal::CommonDir,
            Refusal::Include("config"),
            Refusal::TooManyDrivers,
            Refusal::LongNames,
            Refusal::TooLarge("config"),
            Refusal::ManyNames("config.worktree"),
            Refusal::OldGit("git version 2.30.1".to_owned()),
            Refusal::Config("config.worktree", detail.to_owned()),
            Refusal::Config(".git", detail.to_owned()),
            Refusal::Config("info", detail.to_owned()),
            Refusal::HostGit("git --version: No such file or directory".to_owned()),
            Refusal::Changed,
            Refusal::ConfigHooks("config.worktree"),
            Refusal::NotPlain("\"objects\"".to_owned()),
            Refusal::Alternates,
            Refusal::ManyEntries,
        ];
        for refusal in &refusals {
            let text = format!("{refusal}; {}", refusal.remedy());
            assert!(!text.contains('\n'), "{text:?}");
            assert!(!text.contains("/var/lib"), "{text:?}");
            assert!(!refusal.remedy().is_empty(), "{refusal:?}");
        }
        assert_eq!(refusals[11].detail(), Some(detail));
        // A configuration file git could not read is named, in the refusal
        // and in its remedy.
        assert_eq!(
            refusals[11].to_string(),
            "the repository's config.worktree could not be read"
        );
        assert!(
            refusals[11]
                .remedy()
                .contains("--file .git/config.worktree"),
            "{}",
            refusals[11].remedy()
        );
        assert_eq!(refusals[14].to_string(), "the host's git could not be run");
        assert!(refusals[14].detail().is_some());
        // The limits count both configuration files, so their remedies
        // name both.
        for refusal in [Refusal::TooManyDrivers, Refusal::LongNames] {
            let remedy = refusal.remedy();
            assert!(
                remedy.contains(".git/config ") && remedy.contains(".git/config.worktree"),
                "{remedy}"
            );
        }
        assert_eq!(
            Refusal::NotOwn("info").to_string(),
            "the repository's info is not a directory"
        );
        assert_eq!(
            Refusal::NotOwn("config").to_string(),
            "the repository's config is not a regular file"
        );
    }
}
