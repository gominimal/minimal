use super::*;

/// Whether the project already has a `minimal.toml`, in either the root
/// (`<project>/minimal.toml`) or `.minimal/`
/// (`<project>/.minimal/minimal.toml`) layout.
///
/// Uses [`mfile::File::from_dir`] — the same resolver the CLI loads config
/// with — rather than a naive `join(MFILE_NAME)`, so detection matches the
/// path the init writer would target and we never scaffold over a config
/// living under `.minimal/`. Any outcome other than [`mfile::Error::NotFound`]
/// (including a present-but-malformed file) counts as "exists".
pub(crate) fn project_has_mfile(project_path: &camino::Utf8Path) -> bool {
    !matches!(
        mfile::File::from_dir(project_path.as_std_path()),
        Err(mfile::Error::NotFound)
    )
}

/// Offer to initialize a `minimal.toml` at the project path when it has
/// none, on the way into an activation or a `min add`.
///
/// Purely an offer: declining or skipping returns `Ok` and leaves the
/// project untouched. `decline_notice`, when `Some`, is printed in that
/// case. `min session start` passes the session-specific wording; `min
/// add` passes `None` and reports its own `min init` hint if the project
/// still has no config afterwards.
///
/// The daemon never reads this path — it is a path on the *client's*
/// machine — and fabricates a default shell-stack `minimal.toml` inside the
/// session's own workspace instead, so a session comes up either way.
/// Scaffolding here is a convenience for the interactive case (the project
/// gets a real config it can grow), not a precondition.
pub(crate) fn offer_mfile_scaffold(
    project_path: &camino::Utf8Path,
    global: &GlobalArgs,
    decline_notice: Option<&str>,
) -> Result<(), anyhow::Error> {
    if project_has_mfile(project_path) {
        return Ok(());
    }

    // Off a terminal with no notice to give, the caller's own error says
    // there is no file, so this line would only say it twice (#4006).
    let can_ask = !global.no_input && std::io::stdin().is_terminal();
    if can_ask || decline_notice.is_some() {
        eprintln!("\nNo {} found at {}.", mfile::MFILE_NAME, project_path);
    }

    // `confirm` treats empty/EOF input as "yes", so on non-interactive
    // stdin (CI, pipes, agents) it would silently default this scaffold to
    // "yes" — and, when a config is discovered under `.minimal/`, the init
    // writer would clobber it. Only prompt on a real terminal that hasn't
    // been told to skip prompts (--no-input); anywhere else (and on a
    // declined prompt) carry on without scaffolding.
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
    // stderr, unlike `cmd_init`: this scaffold runs inside `min activate`,
    // whose stdout is reserved for the bare session id that scripted callers
    // read (`id=$(min activate)`). A result line on stdout here would land
    // ahead of that id and corrupt the capture.
    if let Some(line) = run_init_flow(config, false, false, true)?.result_line() {
        eprintln!("{line}");
    }
    Ok(())
}

/// Resolves the directory whose tree should be uploaded as the session
/// workspace, walking up from `dir` to the nearest `minimal.toml` and using
/// its repo root. Falls back to `dir` itself when no mfile is found, so a
/// project without one still activates — the daemon fabricates a default
/// config inside the session workspace. Any other mfile error (malformed
/// TOML, I/O) is propagated: a broken config in an ancestor should fail
/// loudly rather than silently uploading a subdir with no config.
///
/// It prints the file's legacy-table hints and unknown-field warnings on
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
/// The project's hooks reach the daemon only inside the workspace tree
/// upload — the daemon composes them from the uploaded `minimal.toml` — so
/// this count is exactly what a skipped upload would silently discard. A
/// malformed mfile is already rejected by [`resolve_upload_root`] before
/// this runs, so any load error here can only mean "no readable hooks to
/// lose" and maps to zero rather than a second failure surface.
pub(crate) fn project_lifecycle_hook_count(root: &camino::Utf8Path) -> usize {
    // Quiet: `min dash` calls this too, and the load before it printed or
    // returned any hint.
    match mfile::File::from_dir_quiet(root.as_std_path()) {
        Ok(file) => file.session.map_or(0, |s| s.lifecycle_hooks.len()),
        Err(_) => 0,
    }
}

/// What [`decide_workspace_upload`] decided to do about the workspace upload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadDecision {
    /// Upload from the resolved root.
    Upload,
    /// Empty dir or `$HOME`: skip silently.
    SkipEmptyOrHome,
    /// Non-VCS, no `minimal.toml`, headless: skip with the shared warning.
    SkipUndeclared,
    /// Non-VCS, no `minimal.toml`, interactive: confirm before uploading.
    Confirm,
    /// The user answered that confirm with no: nothing is uploaded and the
    /// session starts on an empty workspace. Kept apart from
    /// [`Self::SkipUndeclared`], the *headless* skip, which is nobody's
    /// choice: a deliberate decline is never refused, and never reads as one.
    Declined,
}

/// The upload decision, resolved from inputs that need no TTY. [`resolve_upload_root`]
/// already ran, so this folds the empty/`$HOME` carve-out and
/// [`file_upload::upload_gate`] into one value the callers can act on: the
/// interactive `Confirm` case is resolved by the caller (the CLI prompts, the
/// dashboard asks its own UI), and nothing here touches the daemon.
///
/// `home` is the reader for `$HOME`, passed in rather than read here so the
/// carve-out is testable off this machine's own home directory.
pub(crate) fn decide_workspace_upload(
    root: &camino::Utf8Path,
    headless: bool,
    home: Option<&std::path::Path>,
) -> UploadDecision {
    // An empty box has nothing to sync, and `$HOME` — even when non-empty or
    // itself a VCS root — is far too much to bulk-upload on a stray keystroke.
    // A `$HOME` that is itself a declared project loses its hooks here; the callers refuse over that count rather than let the
    // session come up without them.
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

/// Which upload transport the caller wants: the CLI's spinner bar while the
/// tree streams, or the bar-free path a screen-owning caller (the `min dash`
/// TUI) needs. The bar reports wire bytes, not a fraction — there is no
/// percentage to render — so this is the only presentation the mechanism
/// still owns; the notices are the caller's to render.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadProgress {
    Bar,
    Quiet,
}

/// What [`run_workspace_upload`] did, for the caller to report in its own way:
/// the CLI renders it on stderr, the `min dash` TUI on its own screen. The
/// shared step prints nothing itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceUpload {
    /// The workspace tree was streamed to the daemon.
    Uploaded,
    /// An empty directory or `$HOME`: nothing to sync. `dropped_hooks` counts
    /// the lifecycle hooks declared at the root, because a `$HOME` that is
    /// itself a declared project has its `minimal.toml` skipped with the tree
    /// — and that file is the only thing that carries them to the daemon. The
    /// refusing callers will not create a session without them.
    SkippedEmptyOrHome { dropped_hooks: usize },
    /// An undeclared non-VCS root was not uploaded. It has no `minimal.toml`
    /// (a root that carries one uploads), so it declares no hooks and this
    /// skip cannot drop any: it warns, and never refuses.
    SkippedUndeclared,
    /// The interactive confirm was declined.
    Declined,
}

/// Runs [`UploadDecision`] against the daemon: resolves the interactive
/// `Confirm` through `ask`, then streams the workspace or reports the skip.
/// Pure mechanism — it prints nothing; `progress` picks the transport and the
/// caller renders the returned [`WorkspaceUpload`].
///
/// The upload's failure is returned to the caller, which owns the teardown
/// (`withdraw_box_row` for the CLI, `AbortSession` for the dashboard) — the
/// session exists on the daemon by the time this runs.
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
        // The confirm was answered before this ran, by a caller that owns
        // the prompt (the `min dash` TUI); the answer needs no daemon.
        UploadDecision::Declined => Ok(WorkspaceUpload::Declined),
        UploadDecision::Upload => upload_workspace(client, id, root, progress).await,
    }
}

/// Streams the workspace tree, mapped onto [`WorkspaceUpload`] with the shared
/// failure context.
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
/// box holds the files and no repository (gominimal/inbox#854). `None` for a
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

/// The notice that the upload root resolved above the invocation directory —
/// `min activate ./subdir` uploads the whole project — shared by the CLI
/// callers so the wording cannot drift. `None` when the two are the same.
pub(crate) fn resolved_upload_root_notice(
    invoked_from: &camino::Utf8Path,
    root: &camino::Utf8Path,
) -> Option<String> {
    (root != invoked_from)
        .then(|| format!("Uploading from project root {root} (resolved from {invoked_from})"))
}

/// The rule of [`report_upload_outcome`]'s refusal, split out for a caller
/// that words the refusal itself. Every other outcome passes — a
/// [`WorkspaceUpload::Declined`] is the user's own answer, never an accident
/// to refuse. `remedy` is the one part of the refusal each caller words for
/// itself; see [`CLI_DROPPED_HOOKS_REMEDY`]. A caller that has resolved its
/// decision but not yet created anything refuses through
/// [`refuse_dropped_hooks_before_create`] instead.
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

/// The refusal [`refuse_dropped_hooks`] applies, decided from the upload
/// decision alone and so available before the daemon holds anything. A caller
/// that resolves its decision in its plan step refuses the create there
/// instead of creating a session and tearing it down.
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

/// What a refusing CLI caller tells the user of a `$HOME` create: the flag
/// that starts the box without the hooks on purpose.
pub(crate) const CLI_DROPPED_HOOKS_REMEDY: &str =
    "Pass `--no-hooks` to start without them deliberately";

/// What `min dash`, which has no `--no-hooks`, tells the user of the same
/// create: the command that does.
pub(crate) const DASH_DROPPED_HOOKS_REMEDY: &str =
    "Create the box from a terminal with `min session start --no-hooks` instead";

/// The refusal for the skip that would drop the project's lifecycle hooks,
/// for the callers that refuse rather than start a box without them. `min
/// task run` has no upload flag to offer, so it prints the same facts as a
/// warning instead. `remedy` is the caller's own, because what can be done
/// about it differs by caller.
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

/// What a caller wants done when a skipped upload would drop the project's
/// lifecycle hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DroppedHooksPolicy {
    /// Refuse the activation with the CLI's upload remedy.
    Refuse,
    /// Warn with the count and continue.
    Warn,
    /// Say nothing about hooks: the caller already disabled them.
    Ignore,
}

/// Renders a [`WorkspaceUpload`] outcome on `err`, the sink its caller owns:
/// the CLI's stderr, or a buffer in a test. `policy` selects the caller's
/// treatment of the `$HOME` skip that would drop lifecycle hooks: activate
/// refuses unless `--no-hooks` disabled them; task run, which has no upload
/// flag to offer, warns with the count. `Ok(())` when the session may
/// proceed.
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
                // Name the hooks so the warning does not read as a healthy
                // start. `Refuse` returned above, and `Ignore` belongs to a
                // caller that already disabled them.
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

/// The CLI's whole workspace-upload step: the resolved-root notice, the
/// interactive confirm, the spinner-bar transport, and the outcome's stderr
/// lines. `decision` comes from the caller's plan step and `policy` is its
/// treatment of an empty-or-`$HOME` skip that would drop the project's
/// hooks. The failure is returned for the caller to tear the session down.
pub(crate) async fn cli_workspace_upload(
    client: &mut client::Client,
    id: boxes::SessionId,
    invoked_from: &camino::Utf8Path,
    root: &camino::Utf8Path,
    decision: UploadDecision,
    policy: DroppedHooksPolicy,
) -> Result<(), anyhow::Error> {
    // The resolved-root notice is CLI presentation, and precedes the upload
    // bar it explains.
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

/// Build an `mctx::Config` from the shared global args.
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

/// What [`run_init_flow`] did. Returned rather than printed because the two
/// callers publish it on different streams: `min init` puts the line on
/// stdout — it is that command's whole scriptable result — while
/// `min activate`'s scaffold offer keeps it on stderr, where stdout carries
/// only the session id (see [`activate_box`]).
pub(crate) enum InitOutcome {
    /// The operator declined the confirmation; nothing was written.
    Declined,
    /// A `minimal.toml` was created at this path.
    Created(std::path::PathBuf),
    /// An existing `minimal.toml` at this path was overwritten.
    Updated(std::path::PathBuf),
}

impl InitOutcome {
    /// The one-line result to report, or `None` when nothing was written.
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

    /// The file written, or `None` when nothing was.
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

/// Run the init flow for a given config: detect the project's stack,
/// generate a `minimal.toml`, show the plan, prompt for confirmation,
/// and write the file. Shared by `cmd_init` and the `cmd_activate`
/// missing-mfile prompt.
///
/// The file is always written in the entry shape (BCLI-017):
/// [`to_entry_shape`] moves the initializer's session packages into the
/// `[sessions.default]` session entry, and writes no `[defaults.<type>]`
/// table.
pub(crate) fn run_init_flow(
    config: mctx::Config,
    skip_confirm: bool,
    force: bool,
    can_ask: bool,
) -> Result<InitOutcome, anyhow::Error> {
    use op::ProjectOp as _;
    let mut env = mctx::ProjectSetup::for_init(config).map_err(|e| anyhow::anyhow!("{e}"))?;
    // The refusal comes before the plan, which can clone the packages
    // repository and load its graph: a run that cannot be answered pays
    // for neither (#4006). The check after the plan covers a file whose
    // path the plan reads differently.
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

/// Rule 6 of the output guide: `min init` asks before it writes, and
/// without a terminal, or with `--no-input`, nothing can answer. Then the
/// question is an immediate error that names `--yes`, with exit 2, and the
/// command does not wait (#4006). A file that exists without `--force` is
/// left to its own refusal, which `--yes` would not answer.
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

/// The write half of [`run_init_flow`]: convert the initializer's plan to
/// the entry shape, show it, prompt for confirmation, and write the file.
/// Split out so a test can drive it without the packages checkout that
/// [`op::InitProject`] needs.
pub(crate) fn write_init_plan(
    mut plan: op::InitPlan,
    skip_confirm: bool,
    force: bool,
) -> Result<InitOutcome, anyhow::Error> {
    plan.content = to_entry_shape(&plan.content)?;

    // Overwriting an existing minimal.toml is destructive — no backup is
    // written — so require an explicit --force rather than let confirm() read
    // a non-TTY EOF as a silent "yes". Mirrors `min session destroy --all`,
    // which likewise refuses non-interactively and names the flag to proceed.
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

    // Whether the file existed under the lock, which decides Created vs
    // Updated, and whether the edit refused, so the refusal is not wrapped
    // in the "writing" context meant for I/O errors.
    let mut existed = exists;
    let mut refused = false;
    let written = mfile::File::edit_exclusively::<anyhow::Error>(&plan.toml_path, |content| {
        // The `exists` check above ran before the lock was taken, so a
        // concurrent writer (another `min add`/`min update` scaffolding
        // this file) may have created it since. Re-check under the lock:
        // clobbering it without --force is the same destructive overwrite
        // that check exists to prevent.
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

/// `min init` with no entry found a `minimal.toml` already, and no
/// `--force`. Its `Display` is the text the refusal always had; a person
/// reads [`InitFileExists::problem`], which names the two ways on (#4006).
#[derive(Debug)]
pub struct InitFileExists {
    /// The file that exists.
    pub path: std::path::PathBuf,
}

impl InitFileExists {
    /// The person's text: what exists, then adding an entry to it or
    /// replacing it.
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
/// entry's type. The task fixes this text.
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

/// What one `min init` run does.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InitRequest {
    /// Write a new `minimal.toml` in the entry shape (BCLI-017).
    Scaffold,
    /// Append the entry `entry` of type `box_type` (BCLI-018).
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
/// not a DNS label (BOX-007, BOX-046). It runs before any file read, so a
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

/// Rewrite the scaffold that the project initializer generates into the
/// entry shape (BCLI-017): the file declares one session entry,
/// `[sessions.default]`, so the first `min session start` names its box
/// after the project. The scaffold writes no `[defaults.<type>]` table.
/// The keys of the generated `[defaults.session]`, and of a legacy
/// `[session]`, move into `[sessions.default]` with their values and
/// order. `[defaults.task]` is removed. `[defaults] state_key`, the
/// project-wide state key, is kept, as is any other key of `[defaults]`.
/// `[defaults]` is removed when nothing is left in it.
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
/// chain of the file's `[box_types]` (BOX-059).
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
            // A declared type with no `extends` is invalid minimal.toml:
            // exit 3, as for any other validation error.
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

    // BOX-063: an entry whose type, or whose type's built-in root, is not
    // session or task is refused with exit 3.
    let root = resolve_builtin_root(&doc, entry, box_type)?;
    if root == "build" {
        // A build box is never written by hand: `min` makes one for each
        // package build (BOX-209), so no epic tracks the entry.
        return Err(InitRefusal {
            code: 3,
            message: format!(
                "min init did not add the entry {entry}: min makes a box of type build for each \
                 package build, and never from an entry in minimal.toml. Use --type session or \
                 --type task."
            ),
        });
    }
    // BOX-063: the same decision as every entry expansion.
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
    // A task needs a command. The entry gets one that says what to do, so
    // it runs as written and the person knows to replace it (#4006).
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
        // A file that does not parse or validate is invalid configuration:
        // exit 3, as the architecture's exit-code table fixes it.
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

/// The `minimal.toml` path that [`find_init_mfile`] read, found by the
/// same search as `mfile::File::from_dir` and `from_dir_recursive`, so a
/// refusal can name a file whose parse error does not carry its path.
/// The `minimal.toml` a command in `dir` reads: in `dir` or a folder above
/// it, as `mfile::File::from_dir_recursive` finds it.
pub(crate) fn located_mfile(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    located_init_mfile(dir, true)
}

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

/// Append the entry to the project's `minimal.toml`, found from `dir` by
/// [`find_init_mfile`], under the file's edit lock, and return the path
/// written. A refusal comes back as an [`InitRefusal`] inside the error,
/// and leaves the file unchanged.
#[cfg(test)]
pub(crate) fn append_entry_in(
    dir: &std::path::Path,
    search_ancestors: bool,
    entry: &str,
    box_type: &str,
) -> Result<std::path::PathBuf, anyhow::Error> {
    append_entry_with_root(dir, search_ancestors, entry, box_type).map(|(path, _)| path)
}

/// The action key of the command `min init` writes for a task entry.
pub(crate) const TASK_PLACEHOLDER_KEY: &str = "echo";

/// The placeholder command `min init` writes for the task `entry`: an
/// `echo` that says what to replace.
pub(crate) fn task_placeholder(entry: &str) -> String {
    format!("Replace this with the command of the task {entry} in minimal.toml")
}

/// The lines `min init` prints on stderr after it appended `entry`, whose
/// type has the built-in root `root`: the placeholder note for a task, then
/// the next step.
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

/// `min init`: scaffold a `minimal.toml` in the entry shape, or append one
/// entry to it.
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
                // What it wrote, then the next step (#4006).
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
/// Only a native daemon reads the host cache. A VM-backed host caches on
/// its own guest data volume and never reads the host cache, so warming it
/// there spends bandwidth and disk on artifacts no session start reads — the
/// daemon re-fetches the whole closure on the next activate regardless.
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

/// The line `min add --session` prints on stderr before it does what
/// `min add --box` does. 0.8 keeps `--session` as a hidden alias.
pub(crate) fn add_session_renamed_hint(packages: &[String]) -> String {
    format!(
        "min add --session is now --box. min add --box {} does the same. \
         0.9 removes --session.",
        packages.join(" ")
    )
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

/// Add packages as dependencies to the project's `minimal.toml`.
pub async fn cmd_add(global: &GlobalArgs, args: AddArgs) -> Result<(), mctx::Error> {
    let typed = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if args.kind.in_box && typed_add_session_flag(&typed, &args.packages) {
        eprintln!("{}", add_session_renamed_hint(&args.packages));
    }
    let config = build_config(global)?;
    let mut ctx = match mctx::Context::new(config) {
        Ok(ctx) => ctx,
        // A project with no `minimal.toml` cannot take a dependency, so offer
        // the same scaffold `min session start` does before failing with
        // the `min init` hint `min update` already gives.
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
            // The host-side add updates `minimal.toml`; unlike the
            // in-box helper it does not install into a running box.
            // The result says where the packages go, and the line under it
            // that running boxes keep what they have.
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
        // Point a user with no `minimal.toml` at `min init`, matching the hint
        // `min session start` gives in the same situation.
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

    // Re-initialize the context to pick up the updated minimal.toml, then
    // download any newly-reachable packages.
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

/// A commit as a line names it: its first seven characters.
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

/// What `min update` prints, the result in `out` and the notes in `err`.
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

    // Mike's 0.8.0-rc2 report (#4006): one result line with short commits,
    // when the packages download, and that min itself is not updated.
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
        // The result is stdout's (Karl, 2026-12-09); what happens next is
        // stderr's.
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
        // Piped: the same words, without the mark. With the warm cache the
        // packages download now, so no line says when.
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

    /// A `.git` pointer is a cloned repository's text: an escape sequence in
    /// it is printed as its escape, and a plain path as it is. The notice
    /// says the same for a worktree's absolute pointer and a submodule's
    /// relative one, since the upload leaves both out by the one test.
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

    /// The scaffold the project initializer writes today
    /// (`op::project::init::generate_mfile`).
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

    // BCLI-017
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
        // `[defaults]` keeps the project-wide state key and nothing else.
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

        // A legacy [session] moves into the entry too, [defaults.task] is
        // removed, and the state key and any other [defaults] key are kept.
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
        // The project loader still reads the scaffold.
        let dir = project(&shaped);
        let loaded = mfile::File::from_dir(dir.path()).expect("the scaffold loads");
        // #3949: the file `min init` writes loads with no hint.
        assert!(
            loaded.diagnostics().is_empty(),
            "{:?} for:\n{shaped}",
            loaded.diagnostics()
        );
    }

    // BCLI-018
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

        // A project type rooted at session is accepted too.
        let dir = project("[box_types.web]\nextends = \"session\"\n");
        run(&dir, &["init", "site", "--type", "web"]).expect("the entry is appended");
        let after: toml::Table = read(&dir).parse().unwrap();
        assert_eq!(after["boxes"]["site"]["type"].as_str(), Some("web"));

        // A name that is already an entry is refused.
        let refusal = run(&dir, &["init", "site", "--type", "task"]).unwrap_err();
        assert_eq!(refusal.code, 3);
    }

    // BCLI-018: a [box_types] entry with no extends is invalid minimal.toml.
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

        // A type with no [box_types] entry at all stays a usage error.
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

    // BCLI-018, BOX-063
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
        // `--agent` and `--service` are not flags of `min init`.
        for flag in ["--agent", "--service"] {
            assert!(
                crate::Cli::try_parse_from(["min", "init", flag, "bot"]).is_err(),
                "{flag}"
            );
        }
        assert_eq!(read(&dir), original);
    }

    // BCLI-018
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

    // BCLI-018, BOX-007, BOX-046: the name check runs before any file read.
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
                // No minimal.toml: the name is refused before the file is looked for.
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

    // BCLI-018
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

    // BCLI-018: the append finds minimal.toml the way the other commands do.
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

    // BCLI-018: a minimal.toml that does not parse is invalid configuration,
    // exit 3, and the refusal names the file.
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

    // BCLI-018: both layouts in one directory are refused, as mfile refuses them.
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

    /// `min add --box` is the flag. 0.8 keeps `--session` as a hidden alias
    /// that does the same, and `cmd_add` prints the rename hint for it.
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

    /// The hint prints for a typed `--session`, not for `--box`, and not
    /// for a literal `--session` in the package list.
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
