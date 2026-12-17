use super::*;

/// Whether the project already has a `minimal.toml`, in either the root
/// (`<project>/minimal.toml`) or `.minimal/`
/// (`<project>/.minimal/minimal.toml`) layout.
///
/// Uses [`mfile::File::from_dir`], so a config under `.minimal/` is found too. Any outcome other
/// than [`mfile::Error::NotFound`], including a malformed file, counts as present.
pub(crate) fn project_has_mfile(project_path: &camino::Utf8Path) -> bool {
    !matches!(
        mfile::File::from_dir(project_path.as_std_path()),
        Err(mfile::Error::NotFound)
    )
}

/// Offers to create a `minimal.toml` at the project path when it has none.
///
/// Declining or skipping returns `Ok` and leaves the project untouched. `decline_notice`, when
/// `Some`, is printed in that case.
pub(crate) fn offer_mfile_scaffold(
    project_path: &camino::Utf8Path,
    global: &GlobalArgs,
    decline_notice: Option<&str>,
) -> Result<(), anyhow::Error> {
    if project_has_mfile(project_path) {
        return Ok(());
    }

    // Off a terminal with no notice to give, the caller's own error says
    // there is no file, so this line would only say it twice.
    let can_ask = !global.no_input && std::io::stdin().is_terminal();
    if can_ask || decline_notice.is_some() {
        eprintln!("\nNo {} found at {}.", mfile::MFILE_NAME, project_path);
    }

    // `confirm` treats empty/EOF input as "yes", so on non-interactive stdin it would default this
    // scaffold to "yes" and could overwrite a config discovered under `.minimal/`.
    if global.no_input
        || !std::io::stdin().is_terminal()
        || !confirm("Would you like to create one?", true)?
    {
        if let Some(notice) = decline_notice {
            eprintln!("{notice}");
        }
        return Ok(());
    }

    let config = if global.repo_dir.is_some() {
        build_config(global).map_err(|e| anyhow::anyhow!("{e}"))?
    } else {
        let mut builder = mctx::ConfigBuilder::new();
        if let Some(dir) = &global.minimal_dir {
            builder = builder.with_state_dir(dir).with_cache_dir(dir);
        }
        builder
            .with_repo_dir(project_path.as_std_path())
            .build()
            .map_err(|e| anyhow::anyhow!("{e}"))?
    };
    // stderr, unlike `cmd_init`: stdout of `min activate` carries only the bare session id that
    // scripted callers capture (`id=$(min activate)`).
    if let Some(line) = run_init_flow(config, false, false, true)?.result_line() {
        eprintln!("{line}");
    }
    Ok(())
}

/// Resolves the directory to upload as the session workspace: the repo root of the nearest
/// `minimal.toml` found walking up from `dir`, or `dir` itself when there is none. A project
/// without one still activates, because the daemon writes a default `minimal.toml` into the
/// session workspace.
///
/// Any other mfile error is returned, so a broken config in an ancestor fails instead of uploading
/// a subdirectory without it. Prints the file's legacy-table hints and unknown-field warnings on
/// stderr. `min dash` calls [`resolve_upload_root_quiet`] instead.
pub(crate) fn resolve_upload_root(
    dir: &camino::Utf8Path,
) -> Result<camino::Utf8PathBuf, anyhow::Error> {
    let (root, diagnostics) =
        resolve_upload_root_and_diagnostics(dir).map_err(crate::print_file_refusal)?;
    diagnostics.print();
    Ok(root)
}

/// [`resolve_upload_root`], for a caller that owns the screen. It prints
/// nothing. A refused file's hints come back on a [`crate::FileRefusal`].
pub(crate) fn resolve_upload_root_quiet(
    dir: &camino::Utf8Path,
) -> Result<camino::Utf8PathBuf, anyhow::Error> {
    Ok(resolve_upload_root_and_diagnostics(dir)?.0)
}

/// [`resolve_upload_root`], with the lines the load of the file has for
/// the person. It prints nothing. A refused file's hints come back on a
/// [`crate::FileRefusal`].
fn resolve_upload_root_and_diagnostics(
    dir: &camino::Utf8Path,
) -> Result<(camino::Utf8PathBuf, crate::FileDiagnostics), anyhow::Error> {
    match mfile::File::from_dir_recursive_quiet(dir.as_std_path()) {
        Ok(f) => {
            let diagnostics = crate::FileDiagnostics::of(&f);
            let root = match f.repo_path() {
                Some(root) => camino::Utf8PathBuf::from_path_buf(root.to_path_buf())
                    .unwrap_or_else(|_| dir.to_path_buf()),
                None => dir.to_path_buf(),
            };
            Ok((root, diagnostics))
        }
        Err(refusal) if matches!(refusal.error(), mfile::Error::NotFound) => {
            Ok((dir.to_path_buf(), crate::FileDiagnostics::default()))
        }
        Err(refusal) => Err(crate::FileRefusal::wrap(
            anyhow::anyhow!(
                "found a broken {name} while walking up from {dir}: {e}",
                name = mfile::MFILE_NAME,
                e = refusal.error(),
            ),
            &refusal,
        )),
    }
}

/// Counts the lifecycle hooks declared in the project's `[session]` block
/// at `root`. Zero when there is no mfile there, no `[session]` block, or
/// the block declares none.
///
/// The hooks reach the daemon only inside the uploaded `minimal.toml`, so this is what a skipped
/// upload would drop. A malformed file was already rejected by [`resolve_upload_root`], so a load
/// error here maps to zero.
pub(crate) fn project_lifecycle_hook_count(root: &camino::Utf8Path) -> usize {
    // Quiet: `min dash` calls this too, and the load before it printed or
    // returned any hint.
    match mfile::File::from_dir_quiet(root.as_std_path()) {
        Ok(file) => file.session.map_or(0, |s| s.lifecycle_hooks.len()),
        Err(_) => 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadDecision {
    Upload,
    /// Empty dir or `$HOME`: skip silently.
    SkipEmptyOrHome,
    /// Non-VCS, no `minimal.toml`, headless: skip with the shared warning.
    SkipUndeclared,
    /// Non-VCS, no `minimal.toml`, interactive: confirm before uploading.
    Confirm,
    /// The user answered the confirm with no, and the session starts on an empty workspace.
    /// Unlike [`Self::SkipUndeclared`], this is never refused.
    Declined,
}

/// Folds the empty/`$HOME` carve-out and [`file_upload::upload_gate`] into one value. Needs no
/// TTY: the caller resolves `Confirm`.
///
/// `home` is passed in so the carve-out is testable.
pub(crate) fn decide_workspace_upload(
    root: &camino::Utf8Path,
    headless: bool,
    home: Option<&std::path::Path>,
) -> UploadDecision {
    // An empty box has nothing to sync, and `$HOME` is too much to bulk-upload on a stray
    // keystroke, even when it is a VCS root. A `$HOME` that is itself a declared project loses
    // its hooks here, so the callers refuse over that count.
    if file_upload::is_empty_or_home(root.as_std_path(), home) {
        return UploadDecision::SkipEmptyOrHome;
    }
    match file_upload::upload_gate(
        file_upload::is_vcs_root(root.as_std_path()),
        project_has_mfile(root),
        headless,
    ) {
        file_upload::UploadGate::Upload => UploadDecision::Upload,
        file_upload::UploadGate::SkipHeadless => UploadDecision::SkipUndeclared,
        file_upload::UploadGate::Prompt => UploadDecision::Confirm,
    }
}

/// `Quiet` is for a caller that owns the screen, such as the `min dash` TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadProgress {
    Bar,
    Quiet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceUpload {
    Uploaded,
    /// `dropped_hooks` counts the lifecycle hooks declared at the root. A `$HOME` that is itself a
    /// declared project skips its `minimal.toml`, the only carrier of those hooks to the daemon.
    SkippedEmptyOrHome {
        dropped_hooks: usize,
    },
    /// The root has no `minimal.toml`, so it declares no hooks and this skip never refuses.
    SkippedUndeclared,
    Declined,
}

/// Runs [`UploadDecision`] against the daemon, resolving `Confirm` through `ask`. Prints nothing.
///
/// An upload failure is returned for the caller to tear down the session, which already exists on
/// the daemon.
pub(crate) async fn run_workspace_upload(
    client: &mut client::Client,
    id: boxes::SessionId,
    root: &camino::Utf8Path,
    decision: UploadDecision,
    ask: impl FnOnce() -> Result<bool, anyhow::Error>,
    progress: UploadProgress,
) -> Result<WorkspaceUpload, anyhow::Error> {
    match decision {
        UploadDecision::SkipEmptyOrHome => Ok(WorkspaceUpload::SkippedEmptyOrHome {
            dropped_hooks: project_lifecycle_hook_count(root),
        }),
        UploadDecision::SkipUndeclared => Ok(WorkspaceUpload::SkippedUndeclared),
        UploadDecision::Confirm => {
            if ask()? {
                upload_workspace(client, id, root, progress).await
            } else {
                Ok(WorkspaceUpload::Declined)
            }
        }
        // A caller that owns the prompt (the `min dash` TUI) already answered the confirm.
        UploadDecision::Declined => Ok(WorkspaceUpload::Declined),
        UploadDecision::Upload => upload_workspace(client, id, root, progress).await,
    }
}

async fn upload_workspace(
    client: &mut client::Client,
    id: boxes::SessionId,
    root: &camino::Utf8Path,
    progress: UploadProgress,
) -> Result<WorkspaceUpload, anyhow::Error> {
    if let (UploadProgress::Bar, Some(notice)) = (progress, linked_worktree_notice(root)) {
        eprintln!("{notice}");
    }
    let result = match progress {
        UploadProgress::Bar => client.upload_workspace_files(id, root.as_std_path()).await,
        UploadProgress::Quiet => {
            client
                .upload_workspace_files_quiet(id, root.as_std_path())
                .await
        }
    };
    result
        .map(|()| WorkspaceUpload::Uploaded)
        .context("Failed to upload project files")
}

/// The notice that the project is a linked git worktree, whose `.git` file
/// names a host path the box cannot reach: the upload leaves it out, so the
/// box holds the files and no repository. `None` for a
/// plain checkout or a directory with no `.git`.
pub(crate) fn linked_worktree_notice(root: &camino::Utf8Path) -> Option<String> {
    let gitdir = file_upload::linked_worktree_gitdir(root.as_std_path())?;
    // the pointer is a cloned repository's text: a control byte in it (an
    // escape sequence) would reach the terminal as it is
    let gitdir = printable(&gitdir);
    Some(format!(
        "{root}'s .git file points at {gitdir}, outside the project (a linked git worktree, \
         or a submodule checked out on its own), which the box cannot reach, so the upload \
         leaves it out; the files are in /workbench, and git there sees no repository"
    ))
}

/// `s` with every control character shown as its escape (`\u{1b}`, `\n`),
/// so text read from a repository prints as text and never as a terminal
/// command.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// The notice that the upload root resolved above the invocation directory. `None` when the two
/// are the same.
pub(crate) fn resolved_upload_root_notice(
    invoked_from: &camino::Utf8Path,
    root: &camino::Utf8Path,
) -> Option<String> {
    (root != invoked_from)
        .then(|| format!("Uploading from project root {root} (resolved from {invoked_from})"))
}

/// Refuses a [`WorkspaceUpload::SkippedEmptyOrHome`] that dropped lifecycle hooks and passes every
/// other outcome. `remedy` is the caller's wording, see [`CLI_DROPPED_HOOKS_REMEDY`]. A caller that
/// has not created anything yet uses [`refuse_dropped_hooks_before_create`].
pub(crate) fn refuse_dropped_hooks(
    outcome: &WorkspaceUpload,
    root: &camino::Utf8Path,
    remedy: &str,
) -> Result<(), anyhow::Error> {
    match outcome {
        // The one skip that can cost hooks: a `$HOME` that is itself a
        // declared project, since home is never uploaded implicitly.
        WorkspaceUpload::SkippedEmptyOrHome { dropped_hooks } if *dropped_hooks > 0 => {
            Err(dropped_hooks_error(root, *dropped_hooks, remedy))
        }
        WorkspaceUpload::Uploaded
        | WorkspaceUpload::SkippedEmptyOrHome { .. }
        | WorkspaceUpload::SkippedUndeclared
        | WorkspaceUpload::Declined => Ok(()),
    }
}

/// [`refuse_dropped_hooks`], decided from the upload decision alone, so it can run before the
/// daemon holds a session.
pub(crate) fn refuse_dropped_hooks_before_create(
    decision: UploadDecision,
    root: &camino::Utf8Path,
    remedy: &str,
) -> Result<(), anyhow::Error> {
    if decision != UploadDecision::SkipEmptyOrHome {
        return Ok(());
    }
    let dropped_hooks = project_lifecycle_hook_count(root);
    if dropped_hooks == 0 {
        return Ok(());
    }
    Err(dropped_hooks_error(root, dropped_hooks, remedy))
}

pub(crate) const CLI_DROPPED_HOOKS_REMEDY: &str =
    "Pass `--no-hooks` to start without them deliberately";

pub(crate) const DASH_DROPPED_HOOKS_REMEDY: &str =
    "Create the box from a terminal with `min session start --no-hooks` instead";

pub(crate) fn dropped_hooks_error(
    root: &camino::Utf8Path,
    dropped_hooks: usize,
    remedy: &str,
) -> anyhow::Error {
    anyhow::anyhow!(
        "{root} is your home directory, so its file upload is being skipped \
         — but its {name} declares {dropped_hooks} lifecycle hook(s) that \
         reach the session only through that upload. They would be silently \
         dropped and never run. {remedy}.",
        name = mfile::MFILE_NAME,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DroppedHooksPolicy {
    Refuse,
    Warn,
    /// The caller already disabled the hooks.
    Ignore,
}

/// Renders a [`WorkspaceUpload`] outcome on `err`. `policy` is the caller's treatment of a
/// `$HOME` skip that would drop lifecycle hooks.
#[expect(
    clippy::let_underscore_must_use,
    reason = "a closed stderr has no reader left to tell; the outcome's own \
              result is the command's answer either way"
)]
pub(crate) fn report_upload_outcome(
    outcome: Result<WorkspaceUpload, anyhow::Error>,
    root: &camino::Utf8Path,
    policy: DroppedHooksPolicy,
    err: &mut impl std::io::Write,
) -> Result<(), anyhow::Error> {
    let outcome = outcome?;
    if policy == DroppedHooksPolicy::Refuse {
        refuse_dropped_hooks(&outcome, root, CLI_DROPPED_HOOKS_REMEDY)?;
    }
    match outcome {
        WorkspaceUpload::Uploaded => Ok(()),
        WorkspaceUpload::SkippedEmptyOrHome { dropped_hooks } => {
            let _ = writeln!(err, "Starting with an empty box (nothing here to sync)");
            if dropped_hooks > 0 && policy == DroppedHooksPolicy::Warn {
                // Name the hooks so the warning does not read as a healthy start.
                let _ = writeln!(
                    err,
                    "{dropped_hooks} lifecycle hook(s) declared in {} will not run: \
                     the file upload is skipped.",
                    root.join(mfile::MFILE_NAME)
                );
            }
            Ok(())
        }
        WorkspaceUpload::SkippedUndeclared => {
            let _ = writeln!(
                err,
                "{}",
                file_upload::skipped_upload_warning(root.as_std_path())
            );
            Ok(())
        }
        WorkspaceUpload::Declined => {
            let _ = writeln!(
                err,
                "Skipping file upload; the session will start with an empty workspace."
            );
            Ok(())
        }
    }
}

/// The CLI's workspace-upload step: notice, confirm, spinner bar and stderr lines. The failure is
/// returned for the caller to tear the session down.
pub(crate) async fn cli_workspace_upload(
    client: &mut client::Client,
    id: boxes::SessionId,
    invoked_from: &camino::Utf8Path,
    root: &camino::Utf8Path,
    decision: UploadDecision,
    policy: DroppedHooksPolicy,
) -> Result<(), anyhow::Error> {
    if decision != UploadDecision::SkipEmptyOrHome
        && let Some(notice) = resolved_upload_root_notice(invoked_from, root)
    {
        eprintln!("{notice}");
    }
    let outcome = run_workspace_upload(
        client,
        id,
        root,
        decision,
        || {
            confirm(
                &format!(
                    "{root} is not a version control repository root. \
                     Upload all files from this directory?"
                ),
                false,
            )
        },
        UploadProgress::Bar,
    )
    .await;
    report_upload_outcome(outcome, root, policy, &mut std::io::stderr())
}

pub fn build_config(global: &GlobalArgs) -> Result<mctx::Config, mctx::Error> {
    let mut builder = mctx::ConfigBuilder::new();
    if let Some(dir) = &global.minimal_dir {
        builder = builder.with_state_dir(dir).with_cache_dir(dir);
    }
    if let Some(dir) = &global.repo_dir {
        builder = builder.with_repo_dir(dir);
    }
    Ok(builder.build()?)
}

/// Returned rather than printed: `min init` prints the line on stdout, but `min activate`'s
/// scaffold offer prints it on stderr, where stdout carries only the session id.
pub(crate) enum InitOutcome {
    Declined,
    Created(std::path::PathBuf),
    Updated(std::path::PathBuf),
}

impl InitOutcome {
    fn result_line(&self) -> Option<String> {
        match self {
            Self::Declined => None,
            Self::Created(path) => {
                Some(format!("Created {}", crate::human_output::shown_path(path)))
            }
            Self::Updated(path) => {
                Some(format!("Updated {}", crate::human_output::shown_path(path)))
            }
        }
    }

    fn path(&self) -> Option<&std::path::Path> {
        match self {
            Self::Declined => None,
            Self::Created(path) | Self::Updated(path) => Some(path),
        }
    }
}

/// The lines under `min init`'s result: what the written file's default
/// session entry holds, then the step that starts a box from it.
pub(crate) fn init_written_lines(
    style: crate::human_output::Style,
    path: Option<&std::path::Path>,
) -> String {
    let packages: Vec<String> = path
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| text.parse::<toml::Table>().ok())
        .and_then(|table| {
            let entry = table
                .get("sessions")?
                .get(mfile::entry::DEFAULT_ENTRY_NAME)?;
            Some(
                entry
                    .get("packages")?
                    .as_array()?
                    .iter()
                    .filter_map(|p| p.as_str().map(crate::human_errors::printable))
                    .collect(),
            )
        })
        .unwrap_or_default();
    let what = match packages.as_slice() {
        [] => "A session entry.".to_owned(),
        [one] => format!("A session entry with {one}."),
        [init @ .., last] => format!("A session entry with {} and {last}.", init.join(", ")),
    };
    format!(
        "{}{what}\n{}\n",
        crate::human_output::INDENT,
        style.next_step("min", "start a box and step inside")
    )
}

/// Detects the project's stack, generates a `minimal.toml`, shows the plan, asks for
/// confirmation and writes the file in the entry shape ([`to_entry_shape`]).
pub(crate) fn run_init_flow(
    config: mctx::Config,
    skip_confirm: bool,
    force: bool,
    can_ask: bool,
) -> Result<InitOutcome, anyhow::Error> {
    use op::ProjectOp as _;
    let mut env = mctx::ProjectSetup::for_init(config).map_err(|e| anyhow::anyhow!("{e}"))?;
    // The refusal comes before the plan, which can clone the packages repository and load its
    // graph. The check after the plan covers a file whose path the plan reads differently.
    refuse_init_question_off_terminal(&init_toml_path(&env), skip_confirm, force, can_ask)?;
    let plan = op::InitProject
        .run(&mut env)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    refuse_init_question_off_terminal(&plan.toml_path, skip_confirm, force, can_ask)?;
    write_init_plan(plan, skip_confirm, force)
}

/// The `minimal.toml` that `min init` writes in `env`, read before the
/// plan: the project's file when it has one, else `minimal.toml` in the
/// project folder.
pub(crate) fn init_toml_path(env: &impl op::ProjectEnv) -> std::path::PathBuf {
    env.minimal_file()
        .and_then(|file| file.file_path().cloned())
        .unwrap_or_else(|| env.repo_dir().join(mfile::MFILE_NAME))
}

/// `min init` asks before it writes. Without a terminal, or with `--no-input`, nothing can
/// answer, so the question is an immediate usage error (exit 2) that names `--yes`. A file that
/// exists without `--force` is left to its own refusal, which `--yes` would not answer.
pub(crate) fn refuse_init_question_off_terminal(
    path: &std::path::Path,
    skip_confirm: bool,
    force: bool,
    can_ask: bool,
) -> Result<(), InitRefusal> {
    if skip_confirm || can_ask || (path.exists() && !force) {
        return Ok(());
    }
    Err(InitRefusal::usage(format!(
        "min init asks before it writes {}, and nothing can answer here. Run min init --yes \
         to write it without asking.",
        path.display()
    )))
}

/// The write half of [`run_init_flow`], split out so a test can run it without the packages
/// checkout that [`op::InitProject`] needs.
pub(crate) fn write_init_plan(
    mut plan: op::InitPlan,
    skip_confirm: bool,
    force: bool,
) -> Result<InitOutcome, anyhow::Error> {
    plan.content = to_entry_shape(&plan.content)?;

    // Overwriting an existing minimal.toml is destructive and leaves no backup, so require
    // --force rather than let confirm() read a non-TTY EOF as a silent "yes".
    let exists = plan.toml_path.exists();
    if exists && !force {
        return Err(InitFileExists {
            path: plan.toml_path.clone(),
        }
        .into());
    }

    if !skip_confirm {
        let verb = if exists { "overwrite" } else { "create" };
        eprintln!("\nWill {verb} {}:\n", plan.toml_path.display());
        eprintln!("---");
        eprint!("{}", plan.content);
        eprintln!("---");
        eprintln!();
        if !confirm("Continue?", true)? {
            eprintln!("Aborted.");
            return Ok(InitOutcome::Declined);
        }
    }

    // `existed` is read under the lock and decides Created vs Updated. `refused` keeps the
    // refusal out of the "writing" context meant for I/O errors.
    let mut existed = exists;
    let mut refused = false;
    let written = mfile::File::edit_exclusively::<anyhow::Error>(&plan.toml_path, |content| {
        // The `exists` check above ran before the lock was taken, so a concurrent writer may
        // have created the file since. Clobbering it without --force is the same destructive
        // overwrite.
        existed = content.is_some();
        if existed && !force {
            refused = true;
            return Err(InitFileExists {
                path: plan.toml_path.clone(),
            }
            .into());
        }
        Ok(Some(plan.content.clone()))
    });
    match written {
        Err(e) if refused => return Err(e),
        written => written.with_context(|| format!("writing {}", plan.toml_path.display()))?,
    }

    Ok(if existed {
        InitOutcome::Updated(plan.toml_path)
    } else {
        InitOutcome::Created(plan.toml_path)
    })
}

/// `min init` found a `minimal.toml` already, and no `--force`. A person reads
/// [`InitFileExists::problem`], which names the two ways on.
#[derive(Debug)]
pub struct InitFileExists {
    pub path: std::path::PathBuf,
}

impl InitFileExists {
    #[must_use]
    pub fn problem(&self) -> crate::human_output::Problem {
        let dir = self.path.parent().unwrap_or(&self.path);
        crate::human_output::Problem::new(format!(
            "{} already has {}.",
            crate::human_errors::printable(&crate::human_output::shown_path(dir)),
            mfile::MFILE_NAME,
        ))
        .then("min init --session <name>", "add an entry to it")
        .then("min init --force", "replace it")
    }
}

impl std::fmt::Display for InitFileExists {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "refusing to overwrite existing {} without confirmation; pass --force",
            self.path.display()
        )
    }
}

impl std::error::Error for InitFileExists {}

/// The message `min init` prints when it gets more than one way to name the
/// entry's type.
pub const INIT_ONE_TYPE_FLAG: &str = "Pass one of --session, --task or --type.";

/// A refusal from `min init`: the text for the user and the exit code the
/// run ends with. Nothing is written when one is returned.
///
/// `cmd_init` returns it as the error, and `main.rs` `failure_exit_code`
/// ends the run with [`InitRefusal::code`], so the `cmd` span closes and
/// its outcome record reaches the spool first.
#[derive(Debug, PartialEq, Eq)]
pub struct InitRefusal {
    /// The exit code: 2 for a usage error, 3 for a type this release
    /// refuses or for a name or type that makes `minimal.toml` invalid, 1
    /// for anything else.
    pub code: u8,
    /// What was refused, why, and the next step.
    pub message: String,
}

impl InitRefusal {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for InitRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for InitRefusal {}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InitRequest {
    Scaffold,
    Append { entry: String, box_type: String },
}

/// Read the request from the arguments. A noun flag is the same request as
/// `<entry> --type <noun>`, and only one of the noun flags and `--type` can
/// be given.
pub(crate) fn init_request(args: &InitArgs) -> Result<InitRequest, InitRefusal> {
    let nouns: Vec<(&str, &String)> = [("session", &args.session), ("task", &args.task)]
        .into_iter()
        .filter_map(|(noun, name)| name.as_ref().map(|name| (noun, name)))
        .collect();
    if nouns.len() + usize::from(args.box_type.is_some()) > 1 {
        return Err(InitRefusal::usage(INIT_ONE_TYPE_FLAG));
    }
    let (entry, box_type) = match (&args.entry, &args.box_type, nouns.first()) {
        (None, None, None) => return Ok(InitRequest::Scaffold),
        (Some(entry), Some(box_type), None) => (entry.clone(), box_type.clone()),
        (None, None, Some((noun, name))) => ((*name).clone(), (*noun).to_owned()),
        (Some(entry), None, Some((noun, _))) => {
            return Err(InitRefusal::usage(format!(
                "Name the entry once. Run min init {entry} --type {noun}."
            )));
        }
        (Some(entry), None, None) => {
            return Err(InitRefusal::usage(format!(
                "Give the entry a type. Run min init {entry} --type <type>."
            )));
        }
        (None, Some(box_type), None) => {
            return Err(InitRefusal::usage(format!(
                "Name the entry to append. Run min init <entry> --type {box_type}."
            )));
        }
        (_, Some(_), Some(_)) => return Err(InitRefusal::usage(INIT_ONE_TYPE_FLAG)),
    };
    check_entry_name(&entry)?;
    Ok(InitRequest::Append { entry, box_type })
}

/// Refuse an entry name that no entry can take: `self`, or a name that is
/// not a DNS label. It runs before any file read, so a
/// refused name leaves `minimal.toml` unread and unchanged.
fn check_entry_name(entry: &str) -> Result<(), InitRefusal> {
    if entry == mfile::entry::RESERVED_ENTRY_NAME {
        return Err(InitRefusal {
            code: 3,
            message: format!(
                "min init did not add the entry {entry}: the name {entry} is reserved. \
                 Choose another name."
            ),
        });
    }
    if !mfile::entry::is_dns_safe(entry) {
        return Err(InitRefusal {
            code: 3,
            message: format!(
                "min init did not add the entry {entry:?}: an entry name must be 1 to 63 \
                 characters of a-z, 0-9 and -, and must not start or end with -. \
                 Choose another name."
            ),
        });
    }
    Ok(())
}

/// Rewrites the scaffold of the project initializer into the entry shape: one session entry,
/// `[sessions.default]`, so the first `min session start` names its box after the project.
///
/// The keys of `[defaults.session]` and of a top-level `[session]` move into the entry with their
/// values and order. `[defaults.task]` is removed. Other `[defaults]` keys, including the
/// project-wide `state_key`, stay, and `[defaults]` is removed when nothing is left in it.
pub(crate) fn to_entry_shape(legacy: &str) -> Result<String, anyhow::Error> {
    use toml_edit::{DocumentMut, Item, Table};
    let mut doc: DocumentMut = legacy
        .parse()
        .context("reading the generated minimal.toml")?;

    let mut entry = Table::new();
    let mut take = |item: Option<Item>| -> Result<(), anyhow::Error> {
        match item {
            None => Ok(()),
            Some(Item::Table(table)) => {
                for (key, value) in table {
                    entry.insert(&key, value);
                }
                Ok(())
            }
            Some(_) => bail!("the generated session table is not a table"),
        }
    };
    take(doc.remove("session"))?;
    if let Some(defaults) = doc.get_mut("defaults") {
        let defaults = defaults
            .as_table_mut()
            .context("the generated [defaults] is not a table")?;
        defaults.remove("task");
        take(defaults.remove("session"))?;
        if defaults.is_empty() {
            doc.remove("defaults");
        }
    }

    // `[sessions.*]` sets the type `session`, so the entry has no `type` key.
    let mut sessions = Table::new();
    sessions.set_implicit(true);
    sessions.insert(mfile::entry::DEFAULT_ENTRY_NAME, Item::Table(entry));
    doc.insert("sessions", Item::Table(sessions));
    Ok(doc.to_string())
}

/// The built-in type that `box_type` resolves to, through the `extends`
/// chain of the file's `[box_types]`.
fn resolve_builtin_root(
    doc: &toml_edit::DocumentMut,
    entry: &str,
    box_type: &str,
) -> Result<String, InitRefusal> {
    let is_builtin = |name: &str| mfile::box_types::builtin(name).is_some();
    let mut current = box_type.to_owned();
    let mut seen: Vec<String> = Vec::new();
    while !is_builtin(&current) {
        if seen.contains(&current) {
            return Err(InitRefusal {
                code: 3,
                message: format!(
                    "min init did not add the entry {entry}: type {box_type} extends itself \
                     through [box_types] in minimal.toml. Fix the extends keys there."
                ),
            });
        }
        let declared = doc.get("box_types").and_then(|types| types.get(&current));
        let extends = declared
            .and_then(|ty| ty.get("extends"))
            .and_then(toml_edit::Item::as_str)
            .map(str::to_owned);
        match extends {
            Some(parent) => {
                seen.push(current);
                current = parent;
            }
            // A declared type with no `extends` is invalid configuration.
            None if declared.is_some() => {
                return Err(InitRefusal {
                    code: 3,
                    message: format!(
                        "min init did not add the entry {entry}: [box_types.{current}] in \
                         minimal.toml has no extends key. Add extends = \"session\" or \
                         extends = \"task\" there."
                    ),
                });
            }
            None if seen.is_empty() => {
                return Err(InitRefusal::usage(format!(
                    "min init did not add the entry {entry}: {box_type} is not a built-in \
                     type or a [box_types] entry in minimal.toml. Use --type session or \
                     --type task."
                )));
            }
            None => {
                return Err(InitRefusal {
                    code: 3,
                    message: format!(
                        "min init did not add the entry {entry}: type {box_type} extends \
                         {current}, which is not a built-in type or a [box_types] entry \
                         in minimal.toml."
                    ),
                });
            }
        }
    }
    Ok(current)
}

/// Append the entry to the `minimal.toml` text, or refuse with the file
/// unchanged.
pub(crate) fn append_entry_text(
    content: &str,
    entry: &str,
    box_type: &str,
) -> Result<String, InitRefusal> {
    use toml_edit::{DocumentMut, Item, Table, value};
    let mut doc: DocumentMut = content.parse().map_err(|e| InitRefusal {
        code: 3,
        message: format!(
            "min init did not add the entry {entry}: minimal.toml does not parse: {e}"
        ),
    })?;

    // A type whose built-in root is not session or task is refused with exit 3.
    let root = resolve_builtin_root(&doc, entry, box_type)?;
    if root == "build" {
        // `min` makes a build box for each package build, so an entry for one is never written.
        return Err(InitRefusal {
            code: 3,
            message: format!(
                "min init did not add the entry {entry}: min makes a box of type build for each \
                 package build, and never from an entry in minimal.toml. Use --type session or \
                 --type task."
            ),
        });
    }
    // The same test as every entry expansion.
    if !mfile::expand::is_expandable_root(&root) {
        let what = if root == box_type {
            format!("type {box_type} is not supported yet")
        } else {
            format!("type {box_type} extends {root}, which is not supported yet")
        };
        return Err(InitRefusal {
            code: 3,
            message: format!(
                "min init did not add the entry {entry}: {what}. Use --type session or \
                 --type task."
            ),
        });
    }

    if mfile::entry::EntryTable::ALL
        .iter()
        .any(|table| doc.get(table.key()).and_then(|t| t.get(entry)).is_some())
    {
        return Err(InitRefusal {
            code: 3,
            message: format!(
                "minimal.toml already has an entry named {entry}. Choose another name."
            ),
        });
    }

    let boxes = doc
        .entry("boxes")
        .or_insert_with(|| {
            let mut boxes = Table::new();
            boxes.set_implicit(true);
            Item::Table(boxes)
        })
        .as_table_mut()
        .ok_or_else(|| InitRefusal {
            code: 3,
            message: format!(
                "min init did not add the entry {entry}: boxes in minimal.toml is not a table."
            ),
        })?;
    let mut table = Table::new();
    table.insert("type", value(box_type));
    // A task needs a command. The placeholder runs as written and tells the person to replace
    // it.
    if root == boxes::TASK_BOX_TYPE {
        table.insert(TASK_PLACEHOLDER_KEY, value(task_placeholder(entry)));
    }
    // The type `box` sets no terminal, and `min box start` admits only an
    // entry with one, so the entry states it.
    if box_type == boxes::UNTYPED_BOX_TYPE {
        table.insert("pty_enabled", value(true));
    }
    boxes.insert(entry, Item::Table(table));
    Ok(doc.to_string())
}

/// The project's `minimal.toml`, found the way the other commands find it:
/// in `dir` and its ancestors when `search_ancestors` is set
/// (`MFileSearchStrategy::CurrentDirRecursive`), or in `dir` only for
/// `--repo-dir` (`MFileSearchStrategy::Override`). Both layouts in one
/// directory are refused, as `mfile` refuses them.
fn find_init_mfile(
    dir: &std::path::Path,
    search_ancestors: bool,
) -> Result<std::path::PathBuf, anyhow::Error> {
    let found = if search_ancestors {
        mfile::File::from_dir_recursive(dir)
    } else {
        mfile::File::from_dir(dir)
    };
    match found {
        Ok(file) => {
            file.print_diagnostics();
            file.file_path().cloned().ok_or_else(|| {
                anyhow::anyhow!("the minimal.toml found from {} has no path", dir.display())
            })
        }
        Err(mfile::Error::NotFound) => Err(InitRefusal {
            code: 1,
            message: format!(
                "No minimal.toml in {}{}. Run min init to create one, then append the entry.",
                dir.display(),
                if search_ancestors {
                    " or its parent directories"
                } else {
                    ""
                }
            ),
        }
        .into()),
        Err(mfile::Error::ConflictingLayouts(paths)) => Err(InitRefusal {
            code: 3,
            message: format!(
                "min init did not add the entry: the project has two minimal.toml files, {}. \
                 Remove one of them, then run the command again.",
                paths
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" and ")
            ),
        }
        .into()),
        Err(e @ mfile::Error::IO(..)) => Err(anyhow::Error::new(e).context("reading minimal.toml")),
        // A file that does not parse or validate is invalid configuration, exit 3.
        Err(e) => {
            let file = located_init_mfile(dir, search_ancestors)
                .map_or_else(|| "minimal.toml".to_string(), |p| p.display().to_string());
            Err(InitRefusal {
                code: 3,
                message: format!(
                    "min init did not add the entry: {file} is not valid. \
                     Fix the file, then run the command again.\n{}",
                    format!("{:#}", anyhow::Error::new(e)).trim_end()
                ),
            }
            .into())
        }
    }
}

/// The `minimal.toml` a command in `dir` reads: in `dir` or a folder above
/// it, as `mfile::File::from_dir_recursive` finds it.
pub(crate) fn located_mfile(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    located_init_mfile(dir, true)
}

/// The `minimal.toml` that [`find_init_mfile`] read, found by the same search as
/// `mfile::File::from_dir` and `from_dir_recursive`, so a refusal can name a file whose parse
/// error does not carry its path.
fn located_init_mfile(dir: &std::path::Path, search_ancestors: bool) -> Option<std::path::PathBuf> {
    let home = std::env::home_dir();
    let mut dir = dir;
    loop {
        for path in [
            dir.join(mfile::MFILE_NAME),
            dir.join(".minimal").join(mfile::MFILE_NAME),
        ] {
            if path.exists() {
                return Some(path);
            }
        }
        let parent = dir.parent()?;
        if !search_ancestors || home.as_deref() == Some(parent) {
            return None;
        }
        dir = parent;
    }
}

/// Appends the entry to the project's `minimal.toml` under its edit lock and returns the path. A
/// refusal comes back as an [`InitRefusal`] inside the error and leaves the file unchanged.
#[cfg(test)]
pub(crate) fn append_entry_in(
    dir: &std::path::Path,
    search_ancestors: bool,
    entry: &str,
    box_type: &str,
) -> Result<std::path::PathBuf, anyhow::Error> {
    append_entry_with_root(dir, search_ancestors, entry, box_type).map(|(path, _)| path)
}

pub(crate) const TASK_PLACEHOLDER_KEY: &str = "echo";

pub(crate) fn task_placeholder(entry: &str) -> String {
    format!("Replace this with the command of the task {entry} in minimal.toml")
}

pub(crate) fn appended_entry_lines(entry: &str, root: &str) -> Vec<String> {
    let mut lines = Vec::new();
    if root == boxes::TASK_BOX_TYPE {
        lines.push(format!(
            "Its command is a placeholder that prints a reminder. Set exec, bash or echo in \
             [boxes.{entry}] to the task's command."
        ));
    }
    lines.push(match root {
        "session" => format!("Next: min session start {entry} starts a box from it."),
        "task" => format!("Next: min task run {entry} runs it."),
        _ => format!("Next: min box start {entry} starts a box from it."),
    });
    lines
}

/// [`append_entry_in`], with the built-in root of the entry's type.
pub(crate) fn append_entry_with_root(
    dir: &std::path::Path,
    search_ancestors: bool,
    entry: &str,
    box_type: &str,
) -> Result<(std::path::PathBuf, String), anyhow::Error> {
    let path = find_init_mfile(dir, search_ancestors)?;
    let mut appended_root = String::new();
    mfile::File::edit_exclusively::<anyhow::Error>(&path, |content| {
        let Some(content) = content else {
            return Err(InitRefusal {
                code: 1,
                message: format!("{} was removed. Run min init to create it.", path.display()),
            }
            .into());
        };
        let doc: Option<toml_edit::DocumentMut> = content.parse().ok();
        if let Some(doc) = &doc {
            appended_root = resolve_builtin_root(doc, entry, box_type).unwrap_or_default();
        }
        Ok(Some(append_entry_text(content, entry, box_type)?))
    })?;
    Ok((path, appended_root))
}

pub async fn cmd_init(global: &GlobalArgs, args: InitArgs) -> Result<(), mctx::Error> {
    let request = match init_request(&args) {
        Ok(request) => request,
        Err(refusal) => {
            tracing::info!(verb = "init", outcome = "refused", code = refusal.code);
            return Err(mctx::Error::Other(anyhow::Error::new(refusal)));
        }
    };
    let (entry, box_type) = match request {
        InitRequest::Scaffold => {
            let config = build_config(global)?;
            let can_ask = !global.no_input && crate::can_prompt_interactively();
            let outcome =
                run_init_flow(config, args.yes, args.force, can_ask).map_err(mctx::Error::Other)?;
            tracing::info!(
                verb = "init",
                shape = "entry",
                entry = mfile::entry::DEFAULT_ENTRY_NAME,
                outcome = if outcome.result_line().is_some() {
                    "written"
                } else {
                    "declined"
                },
            );
            // stdout: the result line is `min init`'s scriptable output, so it
            // survives `min init > audit.log` while the preview and prompt above
            // stay on stderr.
            if let Some(line) = outcome.result_line() {
                println!(
                    "{}",
                    crate::human_output::Style::for_stdout().success(&line)
                );
                eprint!(
                    "{}",
                    init_written_lines(crate::human_output::Style::for_stderr(), outcome.path())
                );
            }
            return Ok(());
        }
        InitRequest::Append { entry, box_type } => (entry, box_type),
    };
    // `--repo-dir` names the project root, as `MFileSearchStrategy::Override`
    // does. Without it the search walks up from the current directory.
    let (dir, search_ancestors) = match &global.repo_dir {
        Some(dir) => (dir.clone(), false),
        None => (
            std::env::current_dir()
                .context("reading the current directory")
                .map_err(mctx::Error::Other)?,
            true,
        ),
    };
    match append_entry_with_root(&dir, search_ancestors, &entry, &box_type) {
        Ok((path, root)) => {
            tracing::info!(verb = "init", entry, box_type, outcome = "appended");
            println!("Added the {box_type} entry {entry} to {}", path.display());
            for line in appended_entry_lines(&entry, &root) {
                eprintln!("{line}");
            }
            Ok(())
        }
        Err(e) => {
            match e.downcast_ref::<InitRefusal>() {
                Some(refusal) => tracing::info!(
                    verb = "init",
                    entry,
                    box_type,
                    outcome = "refused",
                    code = refusal.code
                ),
                None => tracing::info!(verb = "init", entry, box_type, outcome = "failed"),
            }
            Err(mctx::Error::Other(e))
        }
    }
}

/// Whether `min update` / `min add` should warm the host artifact cache after
/// moving a pin.
///
/// Only a native daemon reads the host cache. A VM-backed host caches on its own guest data
/// volume, so warming the host cache there spends bandwidth and disk on artifacts no session start
/// reads.
pub(crate) fn should_warm_host_cache(use_minvmd: bool) -> bool {
    client::client_host_kind(use_minvmd) != paths::HostKind::Minvmd
}

/// Whether the user typed the old `--session` spelling of `min add --box`.
/// `typed` is the process argv. clap gives the alias no trace in the
/// parsed args, so this counts every typed `--session` word, before and
/// after a `--`. A package list can hold a literal `--session` (the list
/// is a trailing var arg), so the words that clap put in the package list
/// do not count.
pub(crate) fn typed_add_session_flag(typed: &[String], packages: &[String]) -> bool {
    let is_session = |arg: &&String| arg.as_str() == "--session";
    typed.iter().filter(is_session).count() > packages.iter().filter(is_session).count()
}

/// The line `min add --session` prints on stderr before it does what `min add --box` does.
pub(crate) fn add_session_renamed_hint(packages: &[String]) -> String {
    format!(
        "min add --session is now --box. min add --box {} does the same. \
         0.9 removes --session.",
        packages.join(" ")
    )
}

/// The refusal of `min add --session` from the refusing release on. It names the `--box`
/// command with the packages filled in.
pub(crate) fn add_session_refusal(packages: &[String]) -> String {
    format!(
        "min add --session is now --box. Run min add --box {}",
        packages.join(" ")
    )
}

/// `min add --session` typed from the refusing release on. It is a usage error, so the run ends
/// with exit 2 (`main.rs`), as `min add --session` inside a box does.
#[derive(Debug)]
pub struct AddSessionRefusal {
    /// The refusal, with the `min add --box` command to run.
    pub message: String,
}

impl AddSessionRefusal {
    pub const EXIT_CODE: u8 = 2;
}

impl std::fmt::Display for AddSessionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AddSessionRefusal {}

/// What a typed `min add --session` does at `release`: the hint line to print before the add
/// inside the grace window, or the refusal from the refusing release on.
pub(crate) fn add_session_flag_at(packages: &[String], release: &str) -> Result<String, String> {
    if mfile::legacy::past_grace(release) {
        Err(add_session_refusal(packages))
    } else {
        Ok(add_session_renamed_hint(packages))
    }
}

/// The line `min add --box` prints on stderr after it writes the packages
/// to `minimal.toml`. The host-side add does not install into a running
/// box. Inside a box, the helper's `min add` with no flag adds to the box
/// itself.
pub(crate) fn add_box_note(packages: &[String]) -> String {
    format!(
        "{}Running boxes don't change. Inside one: min add {}",
        crate::human_output::INDENT,
        packages.join(" ")
    )
}

/// The result line of a host-side `min add --box`: the packages, and the
/// `minimal.toml` that now gives them to new session boxes.
pub(crate) fn add_box_result(style: crate::human_output::Style, added: &mctx::AddedDeps) -> String {
    style.success(&format!(
        "Added {} to new session boxes in {}",
        added.packages.join(", "),
        crate::human_output::shown_path(&added.file)
    ))
}

pub async fn cmd_add(global: &GlobalArgs, args: AddArgs) -> Result<(), mctx::Error> {
    let typed = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if args.kind.in_box && typed_add_session_flag(&typed, &args.packages) {
        match add_session_flag_at(&args.packages, mfile::legacy::this_release()) {
            Ok(hint) => eprintln!("{hint}"),
            Err(refusal) => {
                tracing::info!(spelling = "--session", "refused the old min add flag");
                return Err(mctx::Error::Other(anyhow::Error::new(AddSessionRefusal {
                    message: refusal,
                })));
            }
        }
    }
    let config = build_config(global)?;
    let mut ctx = match mctx::Context::new(config) {
        Ok(ctx) => ctx,
        // A project with no `minimal.toml` cannot take a dependency, so offer the scaffold before
        // failing with the `min init` hint.
        Err(mctx::Error::MFile(mfile::Error::NotFound)) => {
            let project_path = match &global.repo_dir {
                Some(dir) => camino::Utf8PathBuf::from_path_buf(dir.clone()).map_err(|_| {
                    mctx::Error::Other(anyhow::anyhow!("Project path is not valid UTF-8"))
                })?,
                None => {
                    let cwd = std::env::current_dir().map_err(|e| {
                        mctx::Error::IO("Getting current directory", std::path::PathBuf::new(), e)
                    })?;
                    camino::Utf8PathBuf::from_path_buf(cwd).map_err(|_| {
                        mctx::Error::Other(anyhow::anyhow!("Project path is not valid UTF-8"))
                    })?
                }
            };
            offer_mfile_scaffold(&project_path, global, None).map_err(mctx::Error::Other)?;
            match mctx::Context::new(build_config(global)?) {
                Ok(ctx) => ctx,
                Err(e @ mctx::Error::MFile(mfile::Error::NotFound)) => {
                    return Err(mctx::Error::Other(anyhow::Error::new(
                        crate::human_errors::NoProjectFile {
                            dir: project_path.clone().into_std_path_buf(),
                            message: format!(
                                "{e}\nRun 'min init' to give the project its own config."
                            ),
                        },
                    )));
                }
                Err(e) => return Err(e),
            }
        }
        Err(e) => return Err(e),
    };

    let graph = ctx.graph_from_package_names(args.packages.clone())?;

    match args.kind {
        AddKind { build: true, .. } => ctx.add_deps(
            &graph,
            graph.top_levels.clone(),
            mctx::AddDepMode::BuildPackages,
        )?,
        AddKind { runtime: true, .. } => ctx.add_deps(
            &graph,
            graph.top_levels.clone(),
            mctx::AddDepMode::RuntimePackages,
        )?,
        AddKind {
            task: Some(task), ..
        } => ctx.add_deps(
            &graph,
            graph.top_levels.clone(),
            mctx::AddDepMode::TaskPackages { name: task },
        )?,
        AddKind { in_box: true, .. } => {
            let added = ctx.add_deps_quietly(
                &graph,
                graph.top_levels.clone(),
                mctx::AddDepMode::SessionPackages,
            )?;
            if added.line.is_some() {
                println!(
                    "{}",
                    add_box_result(crate::human_output::Style::for_stdout(), &added)
                );
            }
            eprintln!("{}", add_box_note(&args.packages));
        }
        _ => unreachable!(),
    }

    if should_warm_host_cache(global.use_minvmd()) {
        ctx.download_if_available(&graph, graph.top_levels.clone())
            .await?;
    } else {
        eprintln!(
            "Note: packages are not downloaded now; they are downloaded the \
             next time you run `min session start`."
        );
    }

    Ok(())
}

/// Re-pin `[upstream]` (and sideloads) to their branch heads and refresh the
/// local checkouts to match.
pub async fn cmd_update(global: &GlobalArgs, _args: UpdateArgs) -> Result<(), mctx::Error> {
    use op::ProjectOp as _;
    let config = build_config(global)?;
    let mut ctx = match mctx::Context::new(config) {
        Ok(ctx) => ctx,
        Err(e @ mctx::Error::MFile(mfile::Error::NotFound)) => {
            let dir = global
                .repo_dir
                .clone()
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            return Err(mctx::Error::Other(anyhow::Error::new(
                crate::human_errors::NoProjectFile {
                    dir,
                    message: format!("{e}\nRun 'min init' to give the project its own config."),
                },
            )));
        }
        Err(e) => return Err(e),
    };

    let mut env = ctx.project_setup()?;
    let report = op::UpdateProject.run(&mut env)?;

    let warms = should_warm_host_cache(global.use_minvmd());
    let text = update_result(
        &report,
        warms,
        crate::human_output::Style::for_stdout(),
        crate::human_output::Style::for_stderr(),
    );
    // A write, not `print!`: a reader that went away is an error the run
    // ends with quietly (141), never a panic.
    {
        use std::io::Write as _;
        let mut out = std::io::stdout().lock();
        out.write_all(text.result.as_bytes())
            .and_then(|()| out.flush())
            .map_err(|e| mctx::Error::Other(anyhow::Error::new(e)))?;
    }
    crate::human_output::to_stderr(&text.notes);

    ctx = ctx.cloned_reinit()?;
    let graph = ctx.graph_from_all_packages()?;
    let ensure_pkgs = ctx.scaffolding_packages()?;
    // Without the warm cache, the result above says when the packages
    // download.
    if warms {
        ctx.download_if_available(&graph, ensure_pkgs).await?;
    }

    Ok(())
}

fn short_commit(commit: &str) -> &str {
    commit.get(..7).unwrap_or(commit)
}

/// What `min update` prints: the result on stdout, the rest on stderr.
struct UpdateText {
    /// A result line for each pin it moved, or the line that nothing moved.
    /// The first asks for the commit.
    result: String,
    /// A pin that minimal.toml changed under, then what happens next. When
    /// the packages do not download now (`warms` is false), a line says
    /// when they do.
    notes: String,
}

fn update_result(
    report: &op::UpdateReport,
    warms: bool,
    out: crate::human_output::Style,
    err: crate::human_output::Style,
) -> UpdateText {
    let moved = |c: &op::RevChange| {
        format!(
            "({} → {})",
            c.from.as_deref().map_or("unpinned", short_commit),
            short_commit(&c.to)
        )
    };
    let mut pins: Vec<String> = Vec::new();
    if let Some(c) = &report.upstream {
        pins.push(format!(
            "Updated the package registry pin in {} {}.",
            mfile::MFILE_NAME,
            moved(c)
        ));
    }
    for c in &report.sideloads {
        pins.push(format!(
            "Updated the pin of the sideload {}:{} in {} {}.",
            c.repo,
            c.branch,
            mfile::MFILE_NAME,
            moved(c)
        ));
    }
    let mut result = String::new();
    let mut notes = String::new();
    for (at, pin) in pins.iter().enumerate() {
        let line = if at == 0 {
            format!("{pin} Commit the change.")
        } else {
            pin.clone()
        };
        result.push_str(&out.success(&line));
        result.push('\n');
    }
    for c in &report.skipped {
        notes.push_str(&err.warning(&c.skipped_message("min update")));
        notes.push('\n');
    }
    if report.repinned() {
        if !warms {
            notes.push_str(
                "  New packages download the next time a box starts, which can take a few \
                 minutes.\n",
            );
        }
        notes.push_str("  This doesn't update min itself; run the installer for that.\n");
    } else if report.skipped.is_empty() {
        result.push_str(&out.success(&format!(
            "Already up to date. No pin moved, and {} is unchanged.",
            mfile::MFILE_NAME
        )));
        result.push('\n');
    }
    UpdateText { result, notes }
}

#[cfg(test)]
mod update_tests {
    use super::*;

    fn change(repo: &str, from: Option<&str>, to: &str) -> op::RevChange {
        op::RevChange {
            repo: repo.to_owned(),
            branch: "main".to_owned(),
            from: from.map(str::to_owned),
            to: to.to_owned(),
        }
    }

    #[test]
    fn update_result_is_one_line_with_short_commits() {
        let report = op::UpdateReport {
            upstream: Some(change(
                "https://github.com/gominimal/pkgs",
                Some("1ab13ae617974827030008d4fb09e1e3e1f8a225"),
                "b018b202544a1862a547c13c014ca66b2e8c09b1",
            )),
            ..op::UpdateReport::default()
        };
        let tty = crate::human_output::Style::detect(true, |name| {
            (name == "NO_COLOR").then(|| "1".into())
        });
        let text = update_result(&report, false, tty, tty);
        assert_eq!(
            text.result,
            "✓ Updated the package registry pin in minimal.toml (1ab13ae → b018b20). \
             Commit the change.\n"
        );
        assert_eq!(
            text.notes,
            "  New packages download the next time a box starts, which can take a few \
             minutes.\n  This doesn't update min itself; run the installer for that.\n"
        );
        let plain = crate::human_output::Style::plain();
        let piped = update_result(&report, true, plain, plain);
        assert!(
            piped.result.starts_with("Updated the package registry pin"),
            "{}",
            piped.result
        );
        assert!(!piped.notes.contains("New packages"), "{}", piped.notes);
        let all = format!("{}{}", piped.result, piped.notes);
        for internal in ["materializes", "closure", "activate", "Re-pinned", "Note:"] {
            assert!(!all.contains(internal), "{internal}: {all}");
        }
    }

    #[test]
    fn update_result_without_a_moved_pin_says_so() {
        let plain = crate::human_output::Style::plain();
        let text = update_result(&op::UpdateReport::default(), false, plain, plain);
        assert_eq!(
            text.result,
            "Already up to date. No pin moved, and minimal.toml is unchanged.\n"
        );
        assert_eq!(text.notes, "");
    }
}

#[cfg(test)]
mod notice_tests {
    use super::*;

    #[test]
    fn the_notice_prints_a_pointer_as_text_and_names_the_file_for_both_shapes() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let root = camino::Utf8Path::from_path(dir.path()).expect("utf-8");
        assert_eq!(
            linked_worktree_notice(root),
            None,
            "no .git file, no notice"
        );
        std::fs::write(
            dir.path().join(".git"),
            "gitdir: /home/me/repo/.git/worktrees/x\n",
        )
        .unwrap();
        let n = linked_worktree_notice(root).expect("a worktree's pointer");
        assert!(
            n.contains("points at /home/me/repo/.git/worktrees/x, outside the project"),
            "{n}"
        );
        std::fs::write(dir.path().join(".git"), "gitdir: ../.git/modules/x\n").unwrap();
        let n = linked_worktree_notice(root).expect("a submodule's pointer");
        assert!(
            n.contains("points at ../.git/modules/x, outside the project"),
            "{n}"
        );
        std::fs::write(dir.path().join(".git"), "gitdir: /x\u{1b}]0;owned\u{7}\n").unwrap();
        let n = linked_worktree_notice(root).expect("a pointer with an escape in it");
        assert!(n.contains("/x\\u{1b}]0;owned\\u{7},"), "{n}");
        assert!(!n.contains('\u{1b}'), "{n}");
        std::fs::write(dir.path().join(".git"), "not a pointer\n").unwrap();
        assert_eq!(
            linked_worktree_notice(root),
            None,
            "no pointer, nothing left out, no notice"
        );
    }
}

#[cfg(test)]
mod init_tests {
    use super::*;

    /// The scaffold written by `op::project::init::generate_mfile`.
    const INIT_SCAFFOLD: &str = "# Generated by `min init`\n\n\
        [upstream] # Source of software & tooling\n\
        repo = \"https://github.com/gominimal/pkgs\"\n\
        locked_commit = \"abc123\"\n\n\
        [defaults]\n\
        state_key = \"dev\"\n\n\
        [defaults.session] # min session attach\n\
        packages = [\"base\", \"vim\", \"git\"]\n";

    fn init_args(argv: &[&str]) -> InitArgs {
        let cli = crate::Cli::try_parse_from(std::iter::once("min").chain(argv.iter().copied()))
            .expect("the arguments parse");
        match cli.command {
            Some(crate::Command::Init(args)) => args,
            _ => panic!("not an init command"),
        }
    }

    fn project(content: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("a temp dir");
        std::fs::write(dir.path().join(mfile::MFILE_NAME), content).expect("write minimal.toml");
        dir
    }

    fn read(dir: &tempfile::TempDir) -> String {
        std::fs::read_to_string(dir.path().join(mfile::MFILE_NAME)).expect("read minimal.toml")
    }

    /// Run `min init <argv>` as far as the file: the request, then the append.
    fn run(dir: &tempfile::TempDir, argv: &[&str]) -> Result<(), InitRefusal> {
        match init_request(&init_args(argv))? {
            InitRequest::Scaffold => panic!("expected an append"),
            InitRequest::Append { entry, box_type } => {
                append_entry_in(dir.path(), true, &entry, &box_type)
                    .map(|_| ())
                    .map_err(|e| e.downcast::<InitRefusal>().expect("a refusal"))
            }
        }
    }

    #[test]
    fn init_scaffolds_entry_shape() {
        assert_eq!(
            init_request(&init_args(&["init"])),
            Ok(InitRequest::Scaffold)
        );
        let shaped = to_entry_shape(INIT_SCAFFOLD).expect("the scaffold converts");
        let doc: toml::Table = shaped.parse().expect("the scaffold parses");
        assert!(
            doc.get("session").is_none(),
            "no legacy [session]:\n{shaped}"
        );
        assert_eq!(
            doc["defaults"]
                .as_table()
                .map(|d| d.keys().collect::<Vec<_>>()),
            Some(vec![&"state_key".to_owned()]),
            "{shaped}"
        );
        assert_eq!(doc["defaults"]["state_key"].as_str(), Some("dev"));
        let entry = doc["sessions"]["default"]
            .as_table()
            .unwrap_or_else(|| panic!("[sessions.default] is a table:\n{shaped}"));
        assert!(entry.get("type").is_none(), "no type key:\n{shaped}");
        assert!(doc.get("boxes").is_none(), "no [boxes]:\n{shaped}");
        assert_eq!(
            doc["sessions"]["default"]["packages"],
            toml::Value::Array(vec!["base".into(), "vim".into(), "git".into()]),
            "{shaped}"
        );
        assert!(!shaped.contains("# min session attach"), "{shaped}");

        let legacy = "[defaults]\nstate_key = \"dev\"\n\n[defaults.build]\nx = 1\n\n\
                      [defaults.task]\nstate_key = \"t\"\n\n\
                      [session]\npackages = [\"base\"]\n";
        let shaped_legacy = to_entry_shape(legacy).expect("the legacy scaffold converts");
        let legacy_doc: toml::Table = shaped_legacy.parse().expect("it parses");
        assert!(legacy_doc.get("session").is_none(), "{shaped_legacy}");
        assert_eq!(
            legacy_doc["defaults"]["state_key"].as_str(),
            Some("dev"),
            "{shaped_legacy}"
        );
        assert!(
            legacy_doc["defaults"].get("task").is_none(),
            "{shaped_legacy}"
        );
        assert_eq!(legacy_doc["defaults"]["build"]["x"].as_integer(), Some(1));
        assert_eq!(
            legacy_doc["sessions"]["default"]["packages"],
            toml::Value::Array(vec!["base".into()]),
            "{shaped_legacy}"
        );
        assert_eq!(doc["upstream"]["locked_commit"].as_str(), Some("abc123"));
        assert!(shaped.starts_with("# Generated by `min init`"), "{shaped}");
        let dir = project(&shaped);
        let loaded = mfile::File::from_dir(dir.path()).expect("the scaffold loads");
        assert!(
            loaded.diagnostics().is_empty(),
            "{:?} for:\n{shaped}",
            loaded.diagnostics()
        );
    }

    #[test]
    fn init_entry_type_appends_one() {
        let dir = project(&to_entry_shape(INIT_SCAFFOLD).unwrap());
        let before: toml::Table = read(&dir).parse().unwrap();
        run(&dir, &["init", "build", "--type", "task"]).expect("the entry is appended");
        let after_text = read(&dir);
        let after: toml::Table = after_text.parse().unwrap();
        let boxes = after["boxes"].as_table().unwrap();
        assert_eq!(boxes.len(), 1, "{after_text}");
        assert_eq!(boxes["build"]["type"].as_str(), Some("task"));
        assert_eq!(after["sessions"]["default"], before["sessions"]["default"]);
        assert_eq!(
            after["upstream"], before["upstream"],
            "the rest of the file is kept"
        );
        assert!(
            after_text.starts_with("# Generated by `min init`"),
            "{after_text}"
        );

        let dir = project("[box_types.web]\nextends = \"session\"\n");
        run(&dir, &["init", "site", "--type", "web"]).expect("the entry is appended");
        let after: toml::Table = read(&dir).parse().unwrap();
        assert_eq!(after["boxes"]["site"]["type"].as_str(), Some("web"));

        let refusal = run(&dir, &["init", "site", "--type", "task"]).unwrap_err();
        assert_eq!(refusal.code, 3);
    }

    #[test]
    fn init_box_type_without_extends_exit3_appends_nothing() {
        let original = "[box_types.web]\nimage = \"x\"\n\n[sessions.default]\n";
        let dir = project(original);
        let refusal = run(&dir, &["init", "x", "--type", "web"]).unwrap_err();
        assert_eq!(refusal.code, 3, "{}", refusal.message);
        assert!(
            refusal.message.contains("[box_types.web]"),
            "{}",
            refusal.message
        );
        assert!(refusal.message.contains("extends"), "{}", refusal.message);
        assert_eq!(read(&dir), original, "the file is unchanged");

        let refusal = run(&dir, &["init", "x", "--type", "api"]).unwrap_err();
        assert_eq!(refusal.code, 2, "{}", refusal.message);
        assert!(
            refusal
                .message
                .contains("is not a built-in type or a [box_types] entry"),
            "{}",
            refusal.message
        );
        assert_eq!(read(&dir), original, "the file is unchanged");
    }

    #[test]
    fn init_refused_type_exit3_appends_nothing() {
        let original = "[box_types.reviewer]\nextends = \"agent\"\n\n[sessions.default]\n";
        let dir = project(original);
        for ty in ["agent", "service", "build", "container-build", "reviewer"] {
            let refusal = run(&dir, &["init", "bot", "--type", ty]).unwrap_err();
            assert_eq!(refusal.code, 3, "{ty}: {}", refusal.message);
            assert!(refusal.message.contains(ty), "{}", refusal.message);
            // A build box is min's to make, so it has its own reason.
            assert_eq!(
                refusal.message.contains("is not supported yet"),
                ty != "build",
                "{}",
                refusal.message
            );
            assert!(
                !refusal.message.contains("gominimal/inbox"),
                "{}",
                refusal.message
            );
            assert_eq!(read(&dir), original, "{ty}: the file is unchanged");
        }
        for flag in ["--agent", "--service"] {
            assert!(
                crate::Cli::try_parse_from(["min", "init", flag, "bot"]).is_err(),
                "{flag}"
            );
        }
        assert_eq!(read(&dir), original);
    }

    #[test]
    fn init_noun_flag_is_type_alias() {
        for noun in ["session", "task"] {
            let by_flag = project(INIT_SCAFFOLD);
            let by_type = project(INIT_SCAFFOLD);
            let flag = format!("--{noun}");
            run(&by_flag, &["init", flag.as_str(), "web"]).expect("appended by flag");
            run(&by_type, &["init", "web", "--type", noun]).expect("appended by type");
            assert_eq!(read(&by_flag), read(&by_type), "{noun}");
            assert_eq!(
                init_request(&init_args(&["init", flag.as_str(), "web"])),
                init_request(&init_args(&["init", "web", "--type", noun])),
            );
        }
    }

    #[test]
    fn init_entry_name_invalid_exit3_appends_nothing() {
        let long = "a".repeat(64);
        let dir = project(INIT_SCAFFOLD);
        let empty = tempfile::tempdir().expect("a temp dir");
        for name in ["self", "My_Box", "-dev", long.as_str(), ""] {
            let task_flag = format!("--task={name}");
            for argv in [
                vec!["init", "--type", "session", "--", name],
                vec!["init", task_flag.as_str()],
            ] {
                let refusal = run(&dir, &argv).unwrap_err();
                assert_eq!(refusal.code, 3, "{argv:?}: {}", refusal.message);
                assert!(
                    refusal.message.contains(name),
                    "{argv:?}: names the value: {}",
                    refusal.message
                );
                assert_eq!(read(&dir), INIT_SCAFFOLD, "{argv:?}: the file is unchanged");
                assert_eq!(run(&empty, &argv).unwrap_err().code, 3, "{argv:?}");
            }
        }
        let refusal = run(&dir, &["init", "My_Box", "--type", "session"]).unwrap_err();
        assert!(
            refusal
                .message
                .contains("1 to 63 characters of a-z, 0-9 and -"),
            "states the rule: {}",
            refusal.message
        );
        run(&dir, &["init", "web-2", "--type", "session"]).expect("a DNS label is accepted");
    }

    #[test]
    fn init_noun_flags_exclusive_exit2_appends_nothing() {
        let dir = project(INIT_SCAFFOLD);
        for argv in [
            &["init", "--session", "a", "--task", "b"][..],
            &["init", "--session", "a", "--type", "task"],
            &["init", "a", "--type", "task", "--task", "b"],
        ] {
            let refusal = run(&dir, argv).unwrap_err();
            assert_eq!(
                refusal,
                InitRefusal {
                    code: 2,
                    message: INIT_ONE_TYPE_FLAG.to_owned()
                },
                "{argv:?}"
            );
            assert_eq!(read(&dir), INIT_SCAFFOLD, "{argv:?}: the file is unchanged");
        }
        assert_eq!(
            INIT_ONE_TYPE_FLAG,
            "Pass one of --session, --task or --type."
        );
    }

    /// Run the append from `dir`, searching its ancestors as `min init` does
    /// without `--repo-dir`.
    fn append_from(dir: &std::path::Path, entry: &str) -> Result<std::path::PathBuf, InitRefusal> {
        append_entry_in(dir, true, entry, "task")
            .map_err(|e| e.downcast::<InitRefusal>().expect("a refusal"))
    }

    #[test]
    fn init_entry_type_appends_from_subdirectory() {
        let root = project(INIT_SCAFFOLD);
        let sub = root.path().join("src").join("bin");
        std::fs::create_dir_all(&sub).expect("create the subdirectory");
        let path = append_from(&sub, "worker").expect("the entry is appended");
        assert_eq!(path, root.path().join(mfile::MFILE_NAME));
        let after: toml::Table = read(&root).parse().unwrap();
        assert_eq!(after["boxes"]["worker"]["type"].as_str(), Some("task"));
        assert!(
            !sub.join(mfile::MFILE_NAME).exists(),
            "no file in the subdirectory"
        );
        assert!(
            !sub.join(".minimal").exists(),
            "no file in the subdirectory"
        );
        assert!(!root.path().join("src").join(mfile::MFILE_NAME).exists());
    }

    #[test]
    fn init_invalid_mfile_exit3_appends_nothing() {
        const BROKEN: &str = "[sessions.default\npackages = [\"base\"]\n";
        let root = project(BROKEN);
        let sub = root.path().join("src");
        std::fs::create_dir(&sub).expect("create the subdirectory");
        let file = root.path().join(mfile::MFILE_NAME);
        for dir in [root.path(), sub.as_path()] {
            let refusal = append_from(dir, "worker").unwrap_err();
            assert_eq!(refusal.code, 3, "{}", refusal.message);
            assert!(
                refusal
                    .message
                    .starts_with("min init did not add the entry"),
                "{}",
                refusal.message
            );
            assert!(
                refusal.message.contains(&file.display().to_string()),
                "{}",
                refusal.message
            );
            assert!(
                refusal.message.contains("invalid TOML"),
                "{}",
                refusal.message
            );
            assert_eq!(read(&root), BROKEN, "the file is unchanged");
        }
    }

    #[test]
    fn init_conflicting_layouts_exit3_appends_nothing() {
        let root = project(INIT_SCAFFOLD);
        let dot = root.path().join(".minimal");
        std::fs::create_dir(&dot).expect("create .minimal");
        let dot_file = dot.join(mfile::MFILE_NAME);
        std::fs::write(&dot_file, INIT_SCAFFOLD).expect("write .minimal/minimal.toml");
        let sub = root.path().join("src");
        std::fs::create_dir(&sub).expect("create the subdirectory");
        for dir in [root.path(), sub.as_path()] {
            let refusal = append_from(dir, "worker").unwrap_err();
            assert_eq!(refusal.code, 3, "{}", refusal.message);
            let root_file = root.path().join(mfile::MFILE_NAME);
            for path in [&root_file, &dot_file] {
                assert!(
                    refusal.message.contains(&path.display().to_string()),
                    "{}",
                    refusal.message
                );
            }
            assert_eq!(read(&root), INIT_SCAFFOLD, "the root file is unchanged");
            assert_eq!(
                std::fs::read_to_string(&dot_file).unwrap(),
                INIT_SCAFFOLD,
                "the .minimal file is unchanged"
            );
        }
    }
}

#[cfg(test)]
mod add_tests {
    use super::*;

    fn add_args(argv: &[&str]) -> Result<AddArgs, clap::Error> {
        use clap::Parser as _;
        let cli = crate::Cli::try_parse_from(std::iter::once("min").chain(argv.iter().copied()))?;
        match cli.command {
            Some(crate::Command::Add(args)) => Ok(args),
            _ => panic!("not an add command"),
        }
    }

    #[test]
    fn add_box_parses_and_session_still_works_hidden() {
        let args = add_args(&["add", "--box", "ripgrep"]).expect("--box parses");
        assert!(args.kind.in_box);
        assert_eq!(args.packages, ["ripgrep"]);
        let args = add_args(&["add", "--session", "ripgrep"]).expect("--session still parses");
        assert!(args.kind.in_box, "--session is --box");
        assert_eq!(args.packages, ["ripgrep"]);
        for other in ["--runtime", "--build"] {
            let err = add_args(&["add", other, "--session", "ripgrep"])
                .err()
                .unwrap_or_else(|| panic!("{other} and --session conflict"));
            assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
            let err = err.to_string();
            assert!(
                !err.contains("--session"),
                "the conflict leaves out --session:\n{err}"
            );
        }
        let err = add_args(&["add", "ripgrep"]).expect_err("min add needs one kind flag");
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        let err = err.to_string();
        assert!(err.contains("--box"), "the error names --box:\n{err}");
        assert!(
            !err.contains("--session"),
            "the error leaves out --session:\n{err}"
        );

        let help = {
            use clap::Parser as _;
            crate::Cli::try_parse_from(["min", "add", "--help"])
                .map(|_| ())
                .expect_err("--help ends the parse")
                .to_string()
        };
        assert!(
            help.contains("--box"),
            "min add --help shows --box:\n{help}"
        );
        assert!(
            !help.contains("--session"),
            "min add --help hides --session:\n{help}"
        );
    }

    #[test]
    fn add_session_hint_names_the_box_command() {
        let packages = ["ripgrep".to_owned(), "jq".to_owned()];
        assert_eq!(
            add_session_renamed_hint(&packages),
            "min add --session is now --box. min add --box ripgrep jq does the same. \
             0.9 removes --session."
        );
        assert_eq!(
            add_box_note(&packages),
            "  Running boxes don't change. Inside one: min add ripgrep jq"
        );
        let added = mctx::AddedDeps {
            line: Some(String::new()),
            packages: vec!["jq".to_owned()],
            file: std::path::PathBuf::from("/srv/ux-proj/minimal.toml"),
        };
        assert_eq!(
            add_box_result(crate::human_output::Style::plain(), &added),
            "Added jq to new session boxes in /srv/ux-proj/minimal.toml"
        );
        assert_eq!(
            add_box_result(crate::human_output::Style::detect(true, |_| None), &added),
            "\x1b[32m✓\x1b[0m Added jq to new session boxes in /srv/ux-proj/minimal.toml"
        );
    }

    #[test]
    fn add_session_flag_is_refused_from_0_9() {
        let packages = ["ripgrep".to_owned(), "jq".to_owned()];
        for release in ["0.9.0", "0.9.0-dev.1.gabc", "1.0.0"] {
            assert_eq!(
                add_session_flag_at(&packages, release),
                Err("min add --session is now --box. Run min add --box ripgrep jq".to_owned())
            );
        }
        for release in ["0.8.0", "0.8.4"] {
            assert_eq!(
                add_session_flag_at(&packages, release),
                Ok(add_session_renamed_hint(&packages))
            );
        }
    }

    #[test]
    fn add_session_hint_follows_the_typed_flag() {
        let argv = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>();
        assert!(typed_add_session_flag(
            &argv(&["min", "add", "--session", "ripgrep"]),
            &argv(&["ripgrep"])
        ));
        assert!(!typed_add_session_flag(
            &argv(&["min", "add", "--box", "ripgrep"]),
            &argv(&["ripgrep"])
        ));
        assert!(!typed_add_session_flag(
            &argv(&["min", "add", "--box", "ripgrep", "--session"]),
            &argv(&["ripgrep", "--session"])
        ));
        assert!(!typed_add_session_flag(
            &argv(&["min", "add", "--box", "--", "--session"]),
            &argv(&["--session"])
        ));
        assert!(typed_add_session_flag(
            &argv(&["min", "add", "--session", "--", "ripgrep", "--session"]),
            &argv(&["ripgrep", "--session"])
        ));
        assert!(!typed_add_session_flag(
            &argv(&["min", "add", "--box", "--", "ripgrep", "--session"]),
            &argv(&["ripgrep", "--session"])
        ));
    }
}
