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
    ("protocol.allow", "never"),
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
    #[error("the repository's configuration defines too many drivers")]
    TooManyDrivers,
    #[error("the repository's configuration could not be read: {0}")]
    Config(String),
}

/// A box's repository, checked for the daemon's use: the workspace root and
/// the driver settings its configuration needs emptied.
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
    /// path, [`FIXED_SETTINGS`], then the drivers' settings.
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
/// [`ENV`] and the fixed settings, with no hooks.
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
/// written); an include refuses the repository.
fn driver_settings(names: &[String]) -> Result<Vec<(String, String)>, Refusal> {
    let mut drivers = BTreeSet::new();
    for name in names {
        let Some((section, rest)) = name.split_once('.') else {
            continue;
        };
        if section == "include" || section == "includeif" {
            return Err(Refusal::Include);
        }
        let Some((driver, _key)) = rest.rsplit_once('.') else {
            continue;
        };
        if let Some((kind, keys)) = DRIVER_SETTINGS.iter().find(|(kind, _)| *kind == section) {
            drivers.insert((*kind, *keys, driver.to_owned()));
        }
    }
    if drivers.len() > MAX_DRIVERS {
        return Err(Refusal::TooManyDrivers);
    }
    Ok(drivers
        .into_iter()
        .flat_map(|(kind, keys, driver)| {
            keys.iter()
                .map(move |(key, value)| (format!("{kind}.{driver}.{key}"), (*value).to_owned()))
        })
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
            ("credential.helper", ""),
            ("receive.autogc", "false"),
            ("gc.auto", "0"),
            ("maintenance.auto", "false"),
            ("gpg.program", ""),
            ("gpg.openpgp.program", ""),
            ("gpg.x509.program", ""),
            ("gpg.ssh.program", ""),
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
        for name in ["GIT_CONFIG_PARAMETERS", "GIT_DIR", "GIT_EXTERNAL_DIFF"] {
            assert!(REMOVED_ENV.contains(&name), "{name}");
        }

        // With no repository, `git init` still gets the fixed settings.
        let init = pairs(&init_env());
        assert_eq!(init.len(), FIXED_SETTINGS.len() + 1);
        assert_eq!(
            init[0],
            ("core.hooksPath".to_owned(), "/dev/null".to_owned())
        );
        assert_eq!(init[1..], expected[1..=FIXED_SETTINGS.len()]);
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
