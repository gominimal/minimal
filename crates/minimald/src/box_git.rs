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
//!   directory or attribute file is a symlink, whose `.git` is a file
//!   naming a directory elsewhere, which names another common directory, or
//!   whose configuration includes other files: each would have git read
//!   configuration from outside the workspace.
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

/// Why a box's repository is not used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Refusal {
    #[error("the workspace has no repository")]
    NoRepository,
    #[error("the repository's {0} is a symlink or a file naming another place")]
    NotOwn(&'static str),
    #[error("the repository names another common directory")]
    CommonDir,
    #[error("the repository's configuration includes another file")]
    Include,
    #[error("the repository's configuration defines too many drivers or protocols")]
    TooManyDrivers,
    #[error("the repository's configuration could not be read: {0}")]
    Config(String),
}

/// A box's repository, checked for the daemon's use: the workspace root and
/// the driver and protocol settings its configuration needs overridden.
#[derive(Debug, Clone)]
pub(crate) struct BoxRepo {
    root: PathBuf,
    git_dir: PathBuf,
    drivers: Vec<(String, String)>,
}

impl BoxRepo {
    /// Checks the repository at `root/.git` and lists its configuration's
    /// drivers. Blocking: it runs `git config` on the configuration files.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: no repository, or one the daemon does not use.
    pub(crate) fn open(root: &Path) -> Result<Self, Refusal> {
        let git_dir = root.join(".git");
        match std::fs::symlink_metadata(&git_dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Refusal::NoRepository);
            }
            Err(e) => return Err(Refusal::Config(e.to_string())),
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
                Err(e) => return Err(Refusal::Config(e.to_string())),
                Ok(meta) => {
                    let kind = meta.file_type();
                    if (dir && !kind.is_dir()) || (!dir && !kind.is_file()) {
                        return Err(Refusal::NotOwn(rel));
                    }
                    if rel.starts_with("config") {
                        files.push(path);
                    }
                }
            }
        }
        let mut names = Vec::new();
        for file in &files {
            names.extend(config_names(file)?);
        }
        Ok(Self {
            root: root.to_path_buf(),
            git_dir,
            drivers: driver_settings(&names)?,
        })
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

/// The names of the settings in one configuration file, as git reads it
/// without following its includes.
fn config_names(file: &Path) -> Result<Vec<String>, Refusal> {
    let mut cmd = Command::new("git");
    for name in REMOVED_ENV {
        cmd.env_remove(name);
    }
    let out = cmd
        .envs(ENV.iter().copied())
        .env("GIT_CONFIG_COUNT", "0")
        .args([
            "config",
            "--no-includes",
            "--null",
            "--name-only",
            "--list",
            "--file",
        ])
        .arg(file)
        .current_dir("/")
        .output()
        .map_err(|e| Refusal::Config(e.to_string()))?;
    if !out.status.success() {
        return Err(Refusal::Config(
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ));
    }
    out.stdout
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| {
            String::from_utf8(name.to_vec())
                .map_err(|_| Refusal::Config("a setting's name is not UTF-8".to_owned()))
        })
        .collect()
}

/// The [`DRIVER_SETTINGS`] for every driver section among `names`
/// (`<kind>.<name>.<key>`, the kind lowercased by git, the name as
/// written), then `protocol.<name>.allow=never` for every protocol the
/// names allow that [`PROTOCOLS`] does not cover; an include refuses the
/// repository.
fn driver_settings(names: &[String]) -> Result<Vec<(String, String)>, Refusal> {
    let mut drivers = BTreeSet::new();
    let mut protocols = BTreeSet::new();
    for name in names {
        let Some((section, rest)) = name.split_once('.') else {
            continue;
        };
        if section == "include" || section == "includeif" {
            return Err(Refusal::Include);
        }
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
    Ok(drivers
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
        .collect())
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
                     hook-proc-receive|hook-push-to-checkout) cat > /dev/null ;;\nesac\nexit 0\n",
                    markers.display()
                ),
            );
            let mark = mark.display().to_string();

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
            std::fs::write(
                root.join(".git/objects/info/alternates"),
                format!("{}\n", other.join(".git/objects").display()),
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
            set("gpg.program", &format!("{mark} gpg"));
            set("credential.helper", &format!("{mark} credential"));
            Self {
                dir,
                root,
                client,
                markers,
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

        /// Rewrites `a.txt` with its own content: same size, new mtime, so a
        /// status has to read it (and, with a clean filter, run the filter).
        pub(crate) fn touch(&self) {
            std::fs::write(self.root.join("a.txt"), "v1\n").unwrap();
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
    use super::test_fixture::{Hostile, git_available, plain_git, run};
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
        assert_eq!(fixture.ran(), Vec::<String>::new());

        // Control: plain git in the same repository runs them.
        fixture.touch();
        let mut status = plain_git(&fixture.root);
        status.args(["status", "--porcelain"]);
        run(status);
        let mut checkout = plain_git(&fixture.root);
        checkout.args(["checkout", "-qf", "side"]);
        run(checkout);
        let ran = fixture.ran();
        for marker in ["fsmonitor", "filter-smudge", "hook-post-checkout"] {
            assert!(
                ran.iter().any(|m| m == marker),
                "{marker} did not run: {ran:?}"
            );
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
                Refusal::Include,
                "{key}"
            );
        }

        // The control: a plain repository is used.
        let plain = fresh();
        assert!(BoxRepo::open(plain.path()).is_ok());
    }
}
