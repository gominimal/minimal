//! Which shell a session's interactive attach starts, and with what argv.
//!
//! The composition's `SHELL` picks it when it names a shell in the table below and the session
//! has it installed. Anything else falls back to bash, which every session has. Nothing here
//! reads the environment of the client's terminal.
//!
//! The table is fixed because each shell reaches the per-attach `TERM` refresh differently (see
//! [`install_attach_env_hooks`](crate::env)). A shell outside the table has no hook, so its
//! `TERM` would go stale on re-attach.

use std::path::Path;

/// A shell this daemon can start, as named by `SHELL`'s file name.
struct KnownShell {
    /// The file name of the `SHELL` value, and the name it is installed under in `/usr/bin`.
    binary: &'static str,
    /// The package that installs it, which is not always the binary's name: nushell installs
    /// `nu`, and `sh` is a symlink the `bash` package ships.
    package: &'static str,
    args: &'static [&'static str],
    /// A `PS1` in this shell's syntax, for shells that cannot read the bash-syntax default
    /// `sandbox` sets. `None` means that default is right (bash and `sh`) or the shell ignores
    /// `PS1` (fish and nushell). Only applied when nothing composed a `PS1`.
    prompt: Option<&'static str>,
}

/// Every shell the daemon will start. It must match the shell packages the registry ships and
/// the hooks `crate::env::install_attach_env_hooks` installs, or a shell either cannot be
/// installed or cannot refresh its terminal.
const KNOWN_SHELLS: &[KnownShell] = &[
    KnownShell {
        binary: "bash",
        package: "bash",
        // This build of bash has no `/etc/bash.bashrc`, so the hook has no shell-owned
        // integration point and the rc must be named on the argv. bash consults `--rcfile` only
        // for an interactive non-login shell, so `-l` is not used. `--noprofile` suppresses
        // every file `-l` would have read, so the daemon's rc is the single entry point: it
        // installs the hook and then sources the user's own startup file (see
        // `crate::env::ATTACH_ENV_BASH_USER_RC`).
        args: &[
            "--noprofile",
            "--rcfile",
            crate::env::ATTACH_ENV_BASH_RC,
            "-i",
        ],
        prompt: None,
    },
    KnownShell {
        binary: "zsh",
        package: "zsh",
        // The hook lives in `/etc/zsh/zshrc`, which zsh reads for an interactive shell itself.
        // There is no `--no-rcs`, so the user's `~/.zshrc` runs too.
        args: &["-i"],
        // zsh prints bash's `\[…\]`/`\u@\h` prompt escapes literally. A `~/.zshrc` that sets
        // its own `PROMPT` still wins because it runs after this.
        prompt: Some("minimal:%~%# "),
    },
    KnownShell {
        binary: "fish",
        package: "fish",
        // Hook: `usr/share/fish/vendor_conf.d/`, which fish reads itself.
        args: &["-i"],
        prompt: None,
    },
    KnownShell {
        binary: "nu",
        package: "nushell",
        // Hook: `usr/share/nushell/vendor/autoload/`. No `-i`: nushell has no such flag and is
        // interactive when given no script.
        args: &[],
        prompt: None,
    },
    KnownShell {
        binary: "sh",
        // The `bash` package ships `/usr/bin/sh` as a symlink to bash, so it is in every session.
        package: "bash",
        // Hook: `$ENV`, which the launcher baseline points at a daemon-owned file.
        args: &["-i"],
        prompt: None,
    },
];

/// Always present, because `crate::env` force-adds the `bash` package to every session.
const DEFAULT_SHELL: &str = "bash";

/// Packages build `--prefix=/usr` and the generic rootfs has no `/bin`, so this is the only
/// directory to probe, as in [`sandbox::Sandbox::command`].
const BIN_DIR: &str = "usr/bin";

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ShellChoice {
    /// Absolute in-sandbox path of the shell binary.
    pub(crate) program: String,
    pub(crate) args: &'static [&'static str],
    /// Set when `SHELL` asked for something else and bash stands in: a ready-to-print sentence
    /// saying which shell was asked for, why it wasn't started, and how to get it.
    pub(crate) fallback: Option<String>,
    /// See [`KnownShell::prompt`].
    pub(crate) prompt: Option<&'static str>,
}

impl ShellChoice {
    fn bash(fallback: Option<String>) -> Self {
        let bash = KNOWN_SHELLS
            .iter()
            .find(|s| s.binary == DEFAULT_SHELL)
            .expect("the default shell is in the table");
        Self {
            program: format!("/{BIN_DIR}/{}", bash.binary),
            args: bash.args,
            fallback,
            prompt: bash.prompt,
        }
    }
}

/// Resolve the shell to start from the session's composed `SHELL`.
///
/// `requested` is typically an absolute path on the host the loadout was authored on, such as
/// `/opt/homebrew/bin/fish`. Only its file name is meaningful, because the path describes a
/// filesystem the sandbox has never seen.
pub(crate) fn resolve(requested: Option<&str>, rootfs: &Path) -> ShellChoice {
    let Some(requested) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return ShellChoice::bash(None);
    };

    // A `SHELL` naming a directory (`/bin/`), a bare `..`, or a NUL is not a shell. It is
    // treated as an unknown shell rather than joined onto a path.
    let name = Path::new(requested)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.contains('\0'))
        .unwrap_or_default();

    let Some(shell) = KNOWN_SHELLS.iter().find(|s| s.binary == name) else {
        return ShellChoice::bash(Some(format!(
            "SHELL names `{requested}`, which is not a shell minimal can start \
             (bash, zsh, fish, nu, sh) — starting bash instead.",
        )));
    };

    // `exists` follows symlinks, and `/usr/bin/sh` is one, into the same directory's `bash`.
    if !rootfs.join(BIN_DIR).join(shell.binary).exists() {
        return ShellChoice::bash(Some(format!(
            "SHELL names `{requested}`, which is not installed in this box. \
             Starting bash instead. Add it with: min add --box {}",
            shell.package,
        )));
    }

    ShellChoice {
        program: format!("/{BIN_DIR}/{}", shell.binary),
        args: shell.args,
        fallback: None,
        prompt: shell.prompt,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rootfs_with(shells: &[&str]) -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join(BIN_DIR);
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("bash"), "").unwrap();
        std::os::unix::fs::symlink("bash", bin.join("sh")).unwrap();
        for shell in shells {
            std::fs::write(bin.join(shell), "").unwrap();
        }
        tmp
    }

    #[test]
    fn no_shell_var_starts_bash() {
        let rootfs = rootfs_with(&[]);
        let choice = resolve(None, rootfs.path());
        assert_eq!(choice.program, "/usr/bin/bash");
        assert_eq!(
            choice.args,
            [
                "--noprofile",
                "--rcfile",
                crate::env::ATTACH_ENV_BASH_RC,
                "-i"
            ],
        );
        assert_eq!(choice.fallback, None);
    }

    #[test]
    fn an_installed_shell_is_started() {
        let rootfs = rootfs_with(&["fish"]);
        let choice = resolve(Some("/usr/bin/fish"), rootfs.path());
        assert_eq!(choice.program, "/usr/bin/fish");
        assert_eq!(choice.args, ["-i"]);
        assert_eq!(choice.fallback, None);
    }

    #[test]
    fn a_host_path_resolves_by_its_file_name() {
        let rootfs = rootfs_with(&["fish"]);
        for requested in [
            "/opt/homebrew/bin/fish",
            "/run/current-system/sw/bin/fish",
            "fish",
        ] {
            let choice = resolve(Some(requested), rootfs.path());
            assert_eq!(choice.program, "/usr/bin/fish", "requested: {requested}");
            assert_eq!(choice.fallback, None, "requested: {requested}");
        }
    }

    #[test]
    fn sh_resolves_through_the_symlink() {
        let rootfs = rootfs_with(&[]);
        let choice = resolve(Some("/bin/sh"), rootfs.path());
        assert_eq!(choice.program, "/usr/bin/sh");
        assert_eq!(choice.args, ["-i"]);
        assert_eq!(choice.fallback, None);
    }

    #[test]
    fn a_known_shell_that_is_absent_falls_back_naming_its_package() {
        let rootfs = rootfs_with(&[]);
        let choice = resolve(Some("/usr/bin/zsh"), rootfs.path());
        assert_eq!(choice.program, "/usr/bin/bash");
        let notice = choice.fallback.expect("an absent shell must be reported");
        assert!(notice.contains("/usr/bin/zsh"), "got: {notice}");
        assert!(notice.contains("min add --box zsh"), "got: {notice}");
    }

    #[test]
    fn the_notice_names_the_package_not_the_binary() {
        let rootfs = rootfs_with(&[]);
        let notice = resolve(Some("nu"), rootfs.path())
            .fallback
            .expect("an absent shell must be reported");
        assert!(notice.contains("min add --box nushell"), "got: {notice}");
    }

    #[test]
    fn nushell_is_started_with_no_args() {
        let rootfs = rootfs_with(&["nu"]);
        let choice = resolve(Some("/usr/bin/nu"), rootfs.path());
        assert_eq!(choice.program, "/usr/bin/nu");
        assert!(choice.args.is_empty());
    }

    #[test]
    fn an_unknown_shell_falls_back_even_when_present() {
        let rootfs = rootfs_with(&["elvish"]);
        let choice = resolve(Some("/usr/bin/elvish"), rootfs.path());
        assert_eq!(choice.program, "/usr/bin/bash");
        let notice = choice.fallback.expect("an unknown shell must be reported");
        assert!(notice.contains("elvish"), "got: {notice}");
        assert!(notice.contains("bash, zsh, fish, nu, sh"), "got: {notice}");
    }

    #[test]
    fn malformed_values_fall_back() {
        let rootfs = rootfs_with(&[]);
        for requested in ["", "   ", "/", "/bin/", ".."] {
            let choice = resolve(Some(requested), rootfs.path());
            assert_eq!(
                choice.program, "/usr/bin/bash",
                "`{requested}` should not start anything but bash",
            );
        }
    }

    #[test]
    fn zsh_gets_a_prompt_in_its_own_syntax() {
        let rootfs = rootfs_with(&["zsh"]);
        let prompt = resolve(Some("/usr/bin/zsh"), rootfs.path())
            .prompt
            .expect("zsh cannot use the bash-syntax default");
        assert!(
            !prompt.contains(r"\u") && !prompt.contains(r"\["),
            "a zsh prompt must not carry bash escapes: {prompt}",
        );
        assert!(prompt.starts_with("minimal:%~"), "got: {prompt}");
    }

    #[test]
    fn bash_and_sh_keep_the_session_default_prompt() {
        let rootfs = rootfs_with(&[]);
        for requested in [None, Some("/usr/bin/bash"), Some("/bin/sh")] {
            assert_eq!(
                resolve(requested, rootfs.path()).prompt,
                None,
                "requested: {requested:?}",
            );
        }
    }

    #[test]
    fn shells_that_ignore_ps1_get_no_prompt() {
        let rootfs = rootfs_with(&["fish", "nu"]);
        for requested in ["fish", "nu"] {
            assert_eq!(
                resolve(Some(requested), rootfs.path()).prompt,
                None,
                "requested: {requested}",
            );
        }
    }

    #[test]
    fn the_table_is_self_consistent() {
        let names: Vec<&str> = KNOWN_SHELLS.iter().map(|s| s.binary).collect();
        assert!(
            names.contains(&DEFAULT_SHELL),
            "the fallback must be listed"
        );
        for shell in KNOWN_SHELLS {
            assert!(!shell.binary.is_empty());
            assert!(!shell.package.is_empty());
            assert!(
                !shell.binary.contains('/'),
                "`{}` is joined onto a path and must be one component",
                shell.binary,
            );
        }
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "duplicate binary in the table");
    }
}
