//! `min completions`: prints or installs the registration shim. [`cmd_print`] writes it to stdout,
//! [`cmd_install`] writes it to the file each shell autoloads and prints each path written.
//! `completion.rs` is the runtime engine the shim calls back into.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use clap_complete::Shell;

/// The shells [`cmd_install`] knows a destination for.
///
/// Narrower than what [`cmd_print`] accepts: installing needs a file the shell
/// autoloads on its own, and these are the three with a standard, user-level
/// one — the same three `scripts/install.sh` has always written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum InstallShell {
    Bash,
    Zsh,
    Fish,
}

impl InstallShell {
    const ALL: [Self; 3] = [Self::Bash, Self::Zsh, Self::Fish];

    fn name(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
        }
    }

    /// Resolved from `${XDG_DATA_HOME:-$HOME/.local/share}` and `${XDG_CONFIG_HOME:-$HOME/.config}`,
    /// not `dirs::data_dir`, which on macOS is `~/Library/Application Support`, where no shell
    /// looks.
    fn target(self) -> Result<PathBuf, anyhow::Error> {
        Ok(match self {
            Self::Bash => {
                xdg_home("XDG_DATA_HOME", ".local/share")?.join("bash-completion/completions/min")
            }
            // `_min`, not `min`: zsh autoloads a function file named for the
            // command it completes, underscore-prefixed.
            Self::Zsh => xdg_home("XDG_DATA_HOME", ".local/share")?.join("zsh/completions/_min"),
            Self::Fish => xdg_home("XDG_CONFIG_HOME", ".config")?.join("fish/completions/min.fish"),
        })
    }
}

/// The shim teaches the shell to ask `min` what to complete, because session names and IDs exist
/// only at runtime. It calls `min` by bare name so it resolves through `PATH` and survives an
/// upgrade that moves the binary.
pub fn cmd_print(shell: Shell) -> Result<(), anyhow::Error> {
    let shim = render(&shell.to_string())?;
    std::io::stdout()
        .write_all(&shim)
        .context("write shell integration to stdout")
}

/// Installs for `shells` (all of [`InstallShell::ALL`] when empty) and prints each path written on
/// stdout, one per line, and nothing else, because `scripts/install.sh` records them so
/// `--uninstall` can undo it.
///
/// Best-effort per shell: one that cannot be installed for is a warning on stderr, so an
/// unwritable shared directory does not make an otherwise good install look failed.
pub fn cmd_install(shells: &[InstallShell]) -> Result<(), anyhow::Error> {
    let targets = install_targets(shells);

    let mut stdout = std::io::stdout().lock();
    for shell in &targets {
        match install_one(*shell) {
            Ok(path) => writeln!(stdout, "{}", path.display())
                .context("write installed completion path to stdout")?,
            Err(err) => eprintln!("warning: {err:#}"),
        }
    }
    Ok(())
}

/// An empty request means every installable shell. A shell named more than once keeps its first
/// position, because a repeat would write the file and print its path once per copy.
fn install_targets(shells: &[InstallShell]) -> Vec<InstallShell> {
    if shells.is_empty() {
        return InstallShell::ALL.to_vec();
    }
    let mut targets = Vec::with_capacity(shells.len());
    for &shell in shells {
        if !targets.contains(&shell) {
            targets.push(shell);
        }
    }
    targets
}

fn install_one(shell: InstallShell) -> Result<PathBuf, anyhow::Error> {
    let target = shell
        .target()
        .with_context(|| format!("failed to install {} completions", shell.name()))?;
    let dir = target
        .parent()
        .with_context(|| format!("{} has no parent directory", target.display()))?;

    // bash has no completion search path of its own: the file is read only by the separate
    // bash-completion project's loader. Writing it where nothing will source it is a silent no-op.
    if shell == InstallShell::Bash && !bash_completion_present() {
        anyhow::bail!(
            "skipping bash completions: no bash-completion loader found on this system, \
             so nothing would source {} (install bash-completion >= 2.0, then re-run)",
            dir.display()
        );
    }

    let tmp = tmp_sibling(&target);

    // Probe writability before rendering: these shared locations can pre-exist unwritable (a
    // root-owned `~/.config/fish/completions`, say). The probe file is the temp sibling the atomic
    // write needs anyway.
    std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::File::create(&tmp))
        // The io error is dropped: "Permission denied" on a path the user never named is noise next
        // to the directory that needs fixing.
        .map_err(|_| {
            anyhow::anyhow!(
                "failed to install {} completions ({} is not writable)",
                shell.name(),
                dir.display()
            )
        })?;

    let shim = render(shell.name())?;
    // Renamed over the destination, so a completing shell never sources a half-written file.
    if let Err(err) = std::fs::write(&tmp, &shim).and_then(|()| std::fs::rename(&tmp, &target)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(anyhow::anyhow!(
            "failed to install {} completions ({}: {err})",
            shell.name(),
            target.display()
        ));
    }

    if shell == InstallShell::Zsh {
        // The file is autoloaded only if its directory is on `$fpath` before `compinit`, which the
        // user's startup decides. The hint prints whenever the directory is not confirmed there.
        if !zsh_dir_on_fpath(dir) {
            eprintln!(
                "note: zsh loads {} only when its directory is on $fpath before compinit; \
                 add `fpath+=({})` to your ~/.zshrc if `min` completions do not appear",
                target.display(),
                dir.display()
            );
        }
        drop_zcompdump();
    }
    Ok(target)
}

fn render(shell: &str) -> Result<Vec<u8>, anyhow::Error> {
    let shells = clap_complete::env::Shells::builtins();
    let completer = shells
        .completer(shell)
        .with_context(|| format!("no shell integration for `{shell}`"))?;

    let mut out = Vec::new();
    completer
        .write_registration(crate::COMPLETE_VAR, "min", "min", "min", &mut out)
        .context("render shell integration")?;
    Ok(out)
}

/// `<target>.tmp.<pid>`, the temp-file name `scripts/install.sh` also uses, so a leftover from
/// either writer looks the same on disk.
fn tmp_sibling(target: &Path) -> PathBuf {
    let mut tmp = target.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    PathBuf::from(tmp)
}

/// compinit's staleness check is only (zsh version, completion-file count), which cannot see `_min`
/// change when the count stays equal, so a dump keeps trusting stale contents and restarting the
/// shell does not fix it. The dump is a regenerable cache. A dump that cannot be removed is not a
/// failed install.
fn drop_zcompdump() {
    let Some(dump) = zcompdump_path() else { return };
    if dump.exists() && std::fs::remove_file(&dump).is_ok() {
        eprintln!("cleared compinit dump cache {}", dump.display());
    }
}

fn zcompdump_path() -> Option<PathBuf> {
    let base = env_non_empty("ZDOTDIR").or_else(|| env_non_empty("HOME"))?;
    Some(PathBuf::from(base).join(".zcompdump"))
}

fn xdg_home(var: &str, fallback: &str) -> Result<PathBuf, anyhow::Error> {
    if let Some(value) = env_non_empty(var) {
        return Ok(PathBuf::from(value));
    }
    let home = env_non_empty("HOME").with_context(|| format!("neither ${var} nor $HOME is set"))?;
    Ok(PathBuf::from(home).join(fallback))
}

/// An empty variable counts as unset, matching the shell's `${VAR:-default}`.
fn env_non_empty(var: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(var).filter(|value| !value.is_empty())
}

/// `$BASH_COMPLETION_USER_DIR` is set only once the loader is sourced. Otherwise the standard
/// locations across Linux and Homebrew are probed.
fn bash_completion_present() -> bool {
    if env_non_empty("BASH_COMPLETION_USER_DIR").is_some() {
        return true;
    }
    const LOADERS: [&str; 7] = [
        "/usr/share/bash-completion/bash_completion",
        "/etc/bash_completion",
        "/etc/profile.d/bash_completion.sh",
        "/usr/local/share/bash-completion/bash_completion",
        "/usr/local/etc/profile.d/bash_completion.sh",
        "/opt/homebrew/share/bash-completion/bash_completion",
        "/opt/homebrew/etc/profile.d/bash_completion.sh",
    ];
    LOADERS.iter().any(|loader| Path::new(loader).exists())
}

/// zsh ties the `fpath` array to the `FPATH` scalar, which is visible here only when a setup
/// exports it. Otherwise this reports `false` and the caller emits its hint.
fn zsh_dir_on_fpath(dir: &Path) -> bool {
    env_non_empty("FPATH").is_some_and(|fpath| fpath_contains(&fpath, dir))
}

fn fpath_contains(fpath: &std::ffi::OsStr, dir: &Path) -> bool {
    std::env::split_paths(fpath).any(|entry| entry == dir)
}

#[cfg(test)]
mod tests {
    use super::{InstallShell, fpath_contains, install_targets};
    use std::ffi::OsString;
    use std::path::Path;

    #[test]
    fn install_targets_dedupes_preserving_order() {
        assert_eq!(
            install_targets(&[InstallShell::Zsh, InstallShell::Zsh]),
            vec![InstallShell::Zsh]
        );
        assert_eq!(
            install_targets(&[InstallShell::Fish, InstallShell::Bash, InstallShell::Fish]),
            vec![InstallShell::Fish, InstallShell::Bash]
        );
        assert_eq!(install_targets(&[]), InstallShell::ALL.to_vec());
    }

    #[test]
    fn fpath_membership_is_exact() {
        let fpath = OsString::from("/a:/home/u/.local/share/zsh/completions:/b");
        let dir = Path::new("/home/u/.local/share/zsh/completions");
        assert!(fpath_contains(&fpath, dir));
        assert!(!fpath_contains(
            &fpath,
            Path::new("/home/u/.local/share/zsh")
        ));
        assert!(!fpath_contains(&OsString::from("/a:/b"), dir));
    }
}
