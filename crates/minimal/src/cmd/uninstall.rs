//! `min uninstall`: remove minimal from this machine the way it was
//! installed (gominimal/inbox#1179).
//!
//! The macOS package (receipt `dev.minimal.min`) installs for every user of
//! the Mac, and macOS has no uninstall for a flat package, so the package
//! ships its own: `uninstall.sh` under `/Library/Application Support`,
//! where only root writes. This command asks, then runs that script with
//! sudo by its absolute path. Nothing from `PATH` or `/usr/local` runs as
//! root: a user can put files on `PATH`, and the package's own payload
//! under `/usr/local` is what the script removes.
//!
//! An install the install script made (curl, and every Linux install) is
//! that script's to remove: the command prints its `--uninstall` line and
//! removes nothing. It makes no network call and runs no piped script.

use std::io::Write;
use std::path::Path;

use anyhow::Context as _;

use crate::{GlobalArgs, UninstallArgs};

use super::Handoff;

/// The package's identifier, as `pkgutil` knows its receipt.
pub(crate) const PACKAGE_ID: &str = "dev.minimal.min";

/// The package's uninstaller, which its postinstall puts where only root
/// writes.
pub(crate) const PACKAGE_UNINSTALLER: &str = "/Library/Application Support/minimal/uninstall.sh";

/// `pkgutil` and `sudo` by absolute path: the base system's, never one a
/// user put first on `PATH`.
const PKGUTIL: &str = "/usr/sbin/pkgutil";
const SUDO: &str = "/usr/bin/sudo";

/// The command that removes an install the install script made, as the
/// install guide gives it (docs/guide/install.md, "Uninstall").
pub(crate) const CURL_UNINSTALL: &str =
    "curl --proto \"=https\" --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh -s -- --uninstall";

/// The refusal of `min uninstall` with nothing to answer its question:
/// off a terminal, or under `--no-input`, without `--yes`. It ends the
/// command with exit 2, as a refused `min box prune` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallNeedsYes;

impl UninstallNeedsYes {
    /// The exit code `min uninstall` ends with on this refusal.
    pub const EXIT_CODE: u8 = 2;
}

impl std::fmt::Display for UninstallNeedsYes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "Uninstall removes minimal for every user of this Mac. Pass --yes to confirm, \
             or --dry-run to see what it would do.",
        )
    }
}

impl std::error::Error for UninstallNeedsYes {}

/// What `min uninstall` reads from and does to this machine, so a test can
/// stand in for `pkgutil`, the file system, the terminal and `sudo`.
pub(crate) trait UninstallHost {
    /// Whether `pkgutil --pkg-info dev.minimal.min` succeeds.
    fn has_package_receipt(&self) -> bool;
    /// Why [`PACKAGE_UNINSTALLER`] is not safe to run as root, or `None`
    /// when it is root's alone (see [`root_only_problem`]).
    fn uninstaller_problem(&self) -> Option<String>;
    /// Whether a terminal can answer a question.
    fn can_prompt(&self) -> bool;
    /// Ask `question` on the terminal, default no.
    fn confirm(&mut self, question: &str) -> anyhow::Result<bool>;
    /// Run `argv` and wait for it: its exit code, or `None` when a signal
    /// ended it.
    fn run(&mut self, argv: &[&str]) -> anyhow::Result<Option<i32>>;
}

/// What the package's removal takes away, for the question and the dry run.
pub(crate) const PACKAGE_REMOVES: &str = "\
min uninstall removes the minimal package (dev.minimal.min) for every user of this Mac:
  - the programs and files the package placed under /usr/local, as its receipt lists them
  - the box-name service: its launchd jobs, its log, the resolver file
    /etc/resolver/min.internal, its app in /Library/PrivilegedHelperTools and
    the loopback addresses 127.0.64.x
  - the service account _minimal and its group
  - the package's receipt
Each user's own state under their home (~/.local/state/minimal, ~/.cache/minimal) stays.
";

/// What `min uninstall` prints where there is no package: the install
/// script made this install, and its `--uninstall` removes it.
pub(crate) fn curl_pointer() -> String {
    format!(
        "This install is not the macOS package (no {PACKAGE_ID} receipt), so min uninstall \
         removes nothing.\nTo remove an install the install script made, run:\n\n  \
         {CURL_UNINSTALL}\n\nIt takes --dry-run, --force and --purge after --uninstall.\n"
    )
}

/// The removal's exit code when everything but the service account is gone
/// (`uninstall.sh` says which codes it ends with).
pub(crate) const ACCOUNT_KEPT: i32 = 3;

/// What [`ACCOUNT_KEPT`] from the removal means: macOS kept the service
/// account.
pub(crate) fn account_kept_note() -> String {
    format!(
        "min uninstall: the removal exited {ACCOUNT_KEPT}: everything else is gone, and the \
         service account _minimal stays, because macOS deletes an account only for a session \
         with Full Disk Access. Run the command the line above names from a Terminal that has \
         it, or push {PACKAGE_UNINSTALLER} as a root script through your MDM agent, which has \
         it.\n"
    )
}

/// What any other failed exit from the removal means. `sudo -v` granted
/// root, but a sudoers with `timestamp_timeout=0` asks again before the
/// removal, and a password refused there ends it with sudo's 1 before
/// anything is removed. Otherwise the removal stopped, and said why.
pub(crate) fn not_finished_note(code: i32) -> String {
    format!(
        "min uninstall: the removal exited {code} and did not finish. The lines above say what \
         stays. If sudo asked for a password again and did not take it, nothing was removed. \
         Run min uninstall again once the cause is fixed.\n"
    )
}

/// What a failed `sudo -v` means: sudo granted no root, so nothing ran.
pub(crate) fn sudo_refused_note(code: i32) -> String {
    format!(
        "min uninstall: sudo did not grant root (exit {code}): a wrong password, an account \
         that is not an administrator, or, with no terminal, a password sudo could not ask \
         for. Nothing was removed.\n"
    )
}

/// The question asked on a terminal before the removal.
pub(crate) const QUESTION: &str = "Remove minimal for every user of this Mac?";

/// `min uninstall [--yes] [--dry-run]` over `host`: prints to `out` and
/// `err`, and returns the exit status the command ends with.
/// [`UninstallNeedsYes`] is the error when nothing can answer the question.
pub(crate) fn uninstall_on(
    host: &mut dyn UninstallHost,
    args: &UninstallArgs,
    no_input: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> anyhow::Result<i32> {
    if !host.has_package_receipt() {
        out.write_all(curl_pointer().as_bytes())?;
        return Ok(0);
    }
    out.write_all(PACKAGE_REMOVES.as_bytes())?;
    if let Some(problem) = host.uninstaller_problem() {
        writeln!(
            err,
            "min uninstall: {problem}, so it is not run as root. Reinstall the package to \
             put it back, or install the uninstaller package, minimal-uninstall-<version>.pkg, \
             which brings its own copy of the script (an MDM can push it)."
        )?;
        return Ok(1);
    }
    let interactive = !no_input && host.can_prompt();
    // Off a terminal, sudo must not ask either: `-n` fails rather than
    // waits on a prompt nothing answers. `sudo -v` comes first, so a
    // password sudo refuses is told apart from the script's own exit 1.
    let (validate, argv): (Vec<&str>, Vec<&str>) = if interactive {
        (vec![SUDO, "-v"], vec![SUDO, PACKAGE_UNINSTALLER])
    } else {
        (
            vec![SUDO, "-n", "-v"],
            vec![SUDO, "-n", PACKAGE_UNINSTALLER],
        )
    };
    if args.dry_run {
        let sudo = if interactive {
            SUDO.to_owned()
        } else {
            format!("{SUDO} -n")
        };
        writeln!(
            out,
            "Dry run: would run {sudo} \"{PACKAGE_UNINSTALLER}\"; nothing was removed."
        )?;
        if !interactive && !args.yes {
            writeln!(out, "With no terminal to ask on, the removal needs --yes.")?;
        }
        return Ok(0);
    }
    if !args.yes {
        if !interactive {
            return Err(UninstallNeedsYes.into());
        }
        if !host.confirm(QUESTION)? {
            writeln!(out, "Nothing was removed.")?;
            return Ok(0);
        }
    }
    out.flush()?;
    let granted = host.run(&validate)?.unwrap_or(1);
    if granted != 0 {
        err.write_all(sudo_refused_note(granted).as_bytes())?;
        return Ok(granted);
    }
    // A sudoers with `timestamp_timeout=0` asks once more here; the
    // credential is otherwise cached from the -v above.
    let code = host.run(&argv)?.unwrap_or(1);
    match code {
        0 => {}
        ACCOUNT_KEPT => err.write_all(account_kept_note().as_bytes())?,
        _ => err.write_all(not_finished_note(code).as_bytes())?,
    }
    Ok(code)
}

/// The facts about one path that [`root_only_problem`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NodeFacts {
    pub is_symlink: bool,
    pub is_file: bool,
    pub is_dir: bool,
    pub uid: u32,
    pub mode: u32,
}

/// Why `path` is not root's alone, or `None` when it is: a regular file,
/// not a link, owned by root and writable by neither group nor other, in
/// directories that are each the same. A directory another user can write
/// would let them put another file in its place. `stat` reads a path
/// without following a link.
pub(crate) fn root_only_problem(
    path: &Path,
    stat: impl Fn(&Path) -> std::io::Result<NodeFacts>,
) -> Option<String> {
    let shown = path.display();
    let facts = match stat(path) {
        Ok(facts) => facts,
        Err(error) => return Some(format!("{shown} cannot be read ({error})")),
    };
    if facts.is_symlink || !facts.is_file {
        return Some(format!("{shown} is not a regular file"));
    }
    if facts.uid != 0 || facts.mode & 0o022 != 0 {
        return Some(format!(
            "{shown} is not root's alone (owner uid {}, mode {:o})",
            facts.uid,
            facts.mode & 0o7777
        ));
    }
    for dir in path
        .ancestors()
        .skip(1)
        .filter(|d| !d.as_os_str().is_empty())
    {
        let shown_dir = dir.display();
        let facts = match stat(dir) {
            Ok(facts) => facts,
            Err(error) => return Some(format!("{shown_dir} cannot be read ({error})")),
        };
        if facts.is_symlink || !facts.is_dir {
            return Some(format!(
                "{shown_dir}, which holds {shown}, is not a directory"
            ));
        }
        if facts.uid != 0 || facts.mode & 0o022 != 0 {
            return Some(format!(
                "{shown_dir}, which holds {shown}, is not root's alone (owner uid {}, mode {:o})",
                facts.uid,
                facts.mode & 0o7777
            ));
        }
    }
    None
}

/// [`NodeFacts`] for `path` on this machine, not following a link.
fn stat_node(path: &Path) -> std::io::Result<NodeFacts> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(path)?;
    let kind = meta.file_type();
    Ok(NodeFacts {
        is_symlink: kind.is_symlink(),
        is_file: kind.is_file(),
        is_dir: kind.is_dir(),
        uid: meta.uid(),
        mode: meta.mode(),
    })
}

/// [`UninstallHost`] on this machine.
struct ThisHost;

impl UninstallHost for ThisHost {
    fn has_package_receipt(&self) -> bool {
        // Only macOS has the package; elsewhere there is no pkgutil to ask.
        cfg!(target_os = "macos")
            && std::process::Command::new(PKGUTIL)
                .args(["--pkg-info", PACKAGE_ID])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
    }

    fn uninstaller_problem(&self) -> Option<String> {
        root_only_problem(Path::new(PACKAGE_UNINSTALLER), stat_node)
    }

    fn can_prompt(&self) -> bool {
        super::can_prompt_interactively()
    }

    fn confirm(&mut self, question: &str) -> anyhow::Result<bool> {
        super::confirm(question, false)
    }

    fn run(&mut self, argv: &[&str]) -> anyhow::Result<Option<i32>> {
        let status = std::process::Command::new(argv[0])
            .args(&argv[1..])
            .status()
            .with_context(|| format!("min uninstall: could not start {}", argv[0]))?;
        Ok(status.code())
    }
}

/// `min uninstall`: see the module docs.
pub fn cmd_uninstall(global: &GlobalArgs, args: UninstallArgs) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    let code = uninstall_on(&mut ThisHost, &args, global.no_input, &mut out, &mut err)?;
    tracing::info!(verb = "uninstall", exit = code, dry_run = args.dry_run);
    if code == 0 {
        return Ok(());
    }
    out.flush()?;
    err.flush()?;
    Err(Handoff::Exit(code).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stand-in machine: what it answers, and what it was asked to run.
    #[derive(Default)]
    struct Fake {
        receipt: bool,
        problem: Option<String>,
        terminal: bool,
        answer: bool,
        exit: Option<i32>,
        /// What `sudo -v` exits with.
        validate: Option<i32>,
        asked: Vec<String>,
        ran: Vec<Vec<String>>,
    }

    impl UninstallHost for Fake {
        fn has_package_receipt(&self) -> bool {
            self.receipt
        }
        fn uninstaller_problem(&self) -> Option<String> {
            self.problem.clone()
        }
        fn can_prompt(&self) -> bool {
            self.terminal
        }
        fn confirm(&mut self, question: &str) -> anyhow::Result<bool> {
            self.asked.push(question.to_owned());
            Ok(self.answer)
        }
        fn run(&mut self, argv: &[&str]) -> anyhow::Result<Option<i32>> {
            self.ran
                .push(argv.iter().map(|a| (*a).to_owned()).collect());
            if argv.last() == Some(&"-v") {
                return Ok(self.validate);
            }
            Ok(self.exit)
        }
    }

    fn package(terminal: bool) -> Fake {
        Fake {
            receipt: true,
            terminal,
            exit: Some(0),
            validate: Some(0),
            ..Fake::default()
        }
    }

    fn args(yes: bool, dry_run: bool) -> UninstallArgs {
        UninstallArgs { yes, dry_run }
    }

    /// Runs the command over `host`: its exit status (or error) and what it
    /// printed on stdout and stderr.
    fn run(
        host: &mut Fake,
        args: &UninstallArgs,
        no_input: bool,
    ) -> (anyhow::Result<i32>, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let result = uninstall_on(host, args, no_input, &mut out, &mut err);
        (
            result,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn without_the_package_prints_the_curl_uninstall_and_runs_nothing() {
        for (yes, dry_run) in [(false, false), (true, false), (false, true)] {
            let mut host = Fake {
                terminal: true,
                ..Fake::default()
            };
            let (code, out, err) = run(&mut host, &args(yes, dry_run), false);
            assert_eq!(code.unwrap(), 0);
            assert!(out.contains(CURL_UNINSTALL), "{out}");
            assert!(out.contains("removes nothing"), "{out}");
            assert_eq!(err, "");
            assert!(host.asked.is_empty() && host.ran.is_empty());
        }
    }

    #[test]
    fn the_curl_line_is_the_install_guides() {
        let guide = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/guide/install.md"),
        )
        .expect("docs/guide/install.md must be readable");
        assert!(
            guide.contains(CURL_UNINSTALL),
            "the guide's uninstall line changed"
        );
    }

    #[test]
    fn on_a_terminal_it_says_what_goes_asks_and_runs_the_package_uninstaller() {
        let mut host = Fake {
            answer: true,
            ..package(true)
        };
        let (code, out, err) = run(&mut host, &args(false, false), false);
        assert_eq!(code.unwrap(), 0);
        assert!(out.starts_with(PACKAGE_REMOVES), "{out}");
        assert!(out.contains("for every user of this Mac"), "{out}");
        assert_eq!(host.asked, vec![QUESTION.to_owned()]);
        assert_eq!(
            host.ran,
            vec![
                vec![SUDO.to_owned(), "-v".to_owned()],
                vec![SUDO.to_owned(), PACKAGE_UNINSTALLER.to_owned()]
            ]
        );
        assert_eq!(err, "");
    }

    #[test]
    fn the_uninstaller_runs_by_absolute_path_never_from_path() {
        let mut host = Fake {
            answer: true,
            ..package(true)
        };
        run(&mut host, &args(false, false), false).0.unwrap();
        for arg in host.ran.iter().flatten() {
            if !arg.starts_with('-') {
                assert!(arg.starts_with('/'), "{arg} is not an absolute path");
                assert!(!arg.starts_with("/usr/local"), "{arg} is under /usr/local");
            }
        }
    }

    #[test]
    fn declining_removes_nothing() {
        let mut host = package(true);
        let (code, out, _) = run(&mut host, &args(false, false), false);
        assert_eq!(code.unwrap(), 0);
        assert!(out.ends_with("Nothing was removed.\n"), "{out}");
        assert!(host.ran.is_empty());
    }

    #[test]
    fn without_a_terminal_it_refuses_unless_yes() {
        for (terminal, no_input) in [(false, false), (true, true)] {
            let mut host = package(terminal);
            let (code, _, _) = run(&mut host, &args(false, false), no_input);
            let error = code.unwrap_err();
            assert!(
                error.downcast_ref::<UninstallNeedsYes>().is_some(),
                "{error}"
            );
            assert!(error.to_string().contains("--yes"));
            assert!(host.asked.is_empty() && host.ran.is_empty());
        }
        assert_eq!(UninstallNeedsYes::EXIT_CODE, 2);
    }

    #[test]
    fn yes_off_a_terminal_runs_sudo_without_a_prompt() {
        let mut host = package(false);
        let (code, _, _) = run(&mut host, &args(true, false), false);
        assert_eq!(code.unwrap(), 0);
        assert!(host.asked.is_empty());
        assert_eq!(
            host.ran,
            vec![
                vec![SUDO.to_owned(), "-n".to_owned(), "-v".to_owned()],
                vec![
                    SUDO.to_owned(),
                    "-n".to_owned(),
                    PACKAGE_UNINSTALLER.to_owned()
                ]
            ]
        );
    }

    #[test]
    fn yes_on_a_terminal_does_not_ask() {
        let mut host = package(true);
        run(&mut host, &args(true, false), false).0.unwrap();
        assert!(host.asked.is_empty());
        assert_eq!(host.ran.len(), 2);
    }

    #[test]
    fn a_password_sudo_refuses_runs_nothing_and_says_so() {
        for (terminal, validate, want) in [(true, Some(1), 1), (false, Some(1), 1), (true, None, 1)]
        {
            let mut host = Fake {
                validate,
                answer: true,
                ..package(terminal)
            };
            let (code, _, err) = run(&mut host, &args(!terminal, false), false);
            assert_eq!(code.unwrap(), want);
            // Only `sudo -v` ran; the uninstaller never did.
            assert_eq!(host.ran.len(), 1, "{:?}", host.ran);
            assert_eq!(host.ran[0].last().map(String::as_str), Some("-v"));
            assert!(err.contains("sudo did not grant root"), "{err}");
            assert!(err.contains("Nothing was removed"), "{err}");
            assert!(!err.contains("Full Disk Access"), "{err}");
        }
    }

    #[test]
    fn dry_run_says_what_it_would_do_and_runs_nothing() {
        for terminal in [true, false] {
            let mut host = package(terminal);
            let (code, out, _) = run(&mut host, &args(false, true), false);
            assert_eq!(code.unwrap(), 0);
            assert!(out.starts_with(PACKAGE_REMOVES), "{out}");
            assert!(out.contains("Dry run: would run /usr/bin/sudo"), "{out}");
            assert!(out.contains(PACKAGE_UNINSTALLER), "{out}");
            assert_eq!(out.contains("sudo -n"), !terminal, "{out}");
            assert_eq!(out.contains("needs --yes"), !terminal, "{out}");
            assert!(host.asked.is_empty() && host.ran.is_empty());
        }
    }

    #[test]
    fn an_uninstaller_that_is_not_roots_alone_is_refused() {
        for dry_run in [false, true] {
            let mut host = Fake {
                problem: Some("it is writable".to_owned()),
                answer: true,
                ..package(true)
            };
            let (code, _, err) = run(&mut host, &args(true, dry_run), false);
            assert_eq!(code.unwrap(), 1);
            assert!(
                err.contains("it is writable, so it is not run as root"),
                "{err}"
            );
            assert!(err.contains("minimal-uninstall-<version>.pkg"), "{err}");
            assert!(host.asked.is_empty() && host.ran.is_empty());
        }
    }

    #[test]
    fn the_removals_exit_status_passes_through() {
        for (exit, want) in [
            (Some(0), 0),
            (Some(1), 1),
            (Some(3), 3),
            (Some(2), 2),
            (None, 1),
        ] {
            let mut host = Fake {
                exit,
                ..package(false)
            };
            let (code, _, err) = run(&mut host, &args(true, false), false);
            assert_eq!(code.unwrap(), want, "{exit:?}");
            match want {
                0 => assert_eq!(err, ""),
                // Exit 3 alone means the account stays: no Full Disk Access.
                3 => {
                    assert!(
                        err.contains("removal exited 3: everything else is gone"),
                        "{err}"
                    );
                    assert!(err.contains("Full Disk Access"), "{err}");
                    assert!(err.contains("MDM agent"), "{err}");
                }
                // Any other code says nothing about the account: sudo's own
                // 1 (a password refused at a second prompt) removed nothing.
                _ => {
                    assert!(
                        err.contains(&format!("removal exited {want} and did not finish")),
                        "{err}"
                    );
                    assert!(!err.contains("everything else is gone"), "{err}");
                    assert!(!err.contains("Full Disk Access"), "{err}");
                }
            }
        }
    }

    /// The package's uninstaller ends with [`ACCOUNT_KEPT`] when only the
    /// account is left: the code this command explains.
    #[test]
    fn the_account_code_is_the_uninstallers() {
        let script = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../packaging/macos/pkg/scripts/uninstall.sh"),
        )
        .expect("packaging/macos/pkg/scripts/uninstall.sh must be readable");
        let tail = script
            .split("if [ \"$account_left\" -eq 1 ]; then\n    echo \"$account_note\" >&2\n")
            .nth(1)
            .expect("the uninstaller reports a kept account last");
        assert!(
            tail.trim_start()
                .starts_with(&format!("exit {ACCOUNT_KEPT}\n")),
            "{tail}"
        );
    }

    fn node(uid: u32, mode: u32, kind: char) -> NodeFacts {
        NodeFacts {
            is_symlink: kind == 'l',
            is_file: kind == 'f',
            is_dir: kind == 'd',
            uid,
            mode,
        }
    }

    /// A machine whose `PACKAGE_UNINSTALLER` and its directories are root's
    /// alone, but for the one path `bad` with the facts `facts`.
    fn stat_with(
        bad: &'static str,
        facts: std::io::Result<NodeFacts>,
    ) -> impl Fn(&Path) -> std::io::Result<NodeFacts> {
        let facts = std::sync::Mutex::new(Some(facts));
        move |path: &Path| {
            if path == Path::new(bad) {
                return facts.lock().unwrap().take().unwrap();
            }
            if path == Path::new(PACKAGE_UNINSTALLER) {
                Ok(node(0, 0o100755, 'f'))
            } else {
                Ok(node(0, 0o40755, 'd'))
            }
        }
    }

    #[test]
    fn root_only_accepts_a_root_file_in_root_directories() {
        let stat = stat_with("/nowhere", Ok(node(0, 0, 'f')));
        assert_eq!(
            root_only_problem(Path::new(PACKAGE_UNINSTALLER), stat),
            None
        );
    }

    #[test]
    fn root_only_refuses_what_another_user_can_change() {
        let support = "/Library/Application Support/minimal";
        for (bad, facts, want) in [
            (
                PACKAGE_UNINSTALLER,
                node(501, 0o100755, 'f'),
                "owner uid 501",
            ),
            (PACKAGE_UNINSTALLER, node(0, 0o100775, 'f'), "mode 775"),
            (PACKAGE_UNINSTALLER, node(0, 0o100757, 'f'), "mode 757"),
            (
                PACKAGE_UNINSTALLER,
                node(0, 0o120755, 'l'),
                "not a regular file",
            ),
            (support, node(501, 0o40755, 'd'), "not root's alone"),
            (support, node(0, 0o40777, 'd'), "mode 777"),
            (support, node(0, 0o120755, 'l'), "is not a directory"),
            ("/Library", node(0, 0o40775, 'd'), "/Library, which holds"),
        ] {
            let problem =
                root_only_problem(Path::new(PACKAGE_UNINSTALLER), stat_with(bad, Ok(facts)))
                    .unwrap_or_else(|| panic!("{bad} {facts:?} must be refused"));
            assert!(problem.contains(want), "{problem} (want {want})");
        }
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        let problem = root_only_problem(
            Path::new(PACKAGE_UNINSTALLER),
            stat_with(PACKAGE_UNINSTALLER, Err(missing)),
        )
        .expect("a missing uninstaller is refused");
        assert!(problem.contains("cannot be read"), "{problem}");
    }

    #[test]
    fn root_only_refuses_a_file_in_a_directory_anyone_can_write() {
        // The file is this user's, and a temp directory is this user's or
        // under a world-writable `/tmp`, so it is refused whoever runs the
        // test, root included.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("uninstall.sh");
        std::fs::write(&file, "").unwrap();
        assert!(root_only_problem(&file, stat_node).is_some());
    }
}
