//! Loadout selection and composition for session activation, and `loadout list`.

use anyhow::{Context as _, bail};
use std::path::PathBuf;
use std::time::Duration;

use crate::config::{read_client_config, read_user_policy, resolve_minimal_config_dir};
use crate::{GlobalArgs, LoadoutListArgs};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoadoutSelection {
    None,
    Cli(Vec<String>),
    Defaults,
}

impl LoadoutSelection {
    /// Clap rejects both flags together, so they never both reach here.
    pub(crate) fn from_flags(cli_loadouts: &[String], no_loadouts: bool) -> Self {
        if no_loadouts {
            Self::None
        } else if cli_loadouts.is_empty() {
            Self::Defaults
        } else {
            Self::Cli(cli_loadouts.to_vec())
        }
    }
}

/// Reads the layers up to `entry` and the loadouts a `--loadout` flag names, never a loadout
/// file, so a sealed box reads no default loadout.
pub(crate) fn entry_loadout_gate(
    bytes: Option<&[u8]>,
    entry: &mfile::entry::BoxEntry,
    named: &[String],
) -> Result<mfile::expand::LoadoutMode, mfile::Error> {
    let layers = mfile::expand::entry_layers(bytes, entry, named)?;
    let mode = mfile::expand::loadout_gate(entry, &layers)?;
    tracing::info!(entry = %entry.name, loadout_mode = ?mode, "the box's loadout mode");
    Ok(mode)
}

pub(crate) fn entry_verb_facts(
    bytes: Option<&[u8]>,
    entry: &mfile::entry::BoxEntry,
) -> Result<mfile::expand::EntryVerbFacts, mfile::Error> {
    let layers = mfile::expand::entry_layers(bytes, entry, &[])?;
    mfile::expand::verb_facts(entry, &layers)
}

/// A sealed box selects no loadout, so its default loadouts are never read.
pub(crate) fn gate_selection(
    selection: LoadoutSelection,
    mode: mfile::expand::LoadoutMode,
) -> LoadoutSelection {
    match mode {
        mfile::expand::LoadoutMode::Open => selection,
        mfile::expand::LoadoutMode::Sealed => LoadoutSelection::None,
    }
}

const DEFAULT_LOADOUT_NAME: &str = "default";

pub(crate) const SHIPPED_DEFAULT_LOADOUT: &str = include_str!("default-loadout.toml");

/// A symlink whose target is missing counts, because it may be either layout. A directory without
/// `loadout.toml` is the asset directory of a flat loadout, not a loadout.
fn holds_a_loadout(dir: &std::path::Path) -> std::io::Result<bool> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let path = entry?.path();
        let flat = path.extension().is_some_and(|ext| ext == "toml");
        let directory = present(&path.join("loadout.toml"))?;
        let dangling = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_symlink())
            && std::fs::metadata(&path).is_err();
        if flat || directory || dangling {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A dangling symlink is present. A missing path or a parent that is not a directory is absence,
/// and any other error propagates so the caller does not read it as absence.
fn present(path: &std::path::Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// The write never replaces a file, so a `default.toml` written first by another process stays.
/// A failure is logged and the start goes on.
fn write_default_loadout(loadouts_dir: &paths::HostAbsPath, enabled: bool) {
    use std::io::Write as _;
    if !enabled {
        return;
    }
    let dir = loadouts_dir.as_utf8_path().as_std_path();
    match holds_a_loadout(dir) {
        Ok(false) => {}
        Ok(true) => return,
        Err(error) => {
            tracing::debug!(%error, "the loadouts directory does not read, so no default loadout is written");
            return;
        }
    }
    let path = dir.join(format!("{DEFAULT_LOADOUT_NAME}.toml"));
    let written = std::fs::create_dir_all(dir)
        .and_then(|()| tempfile::NamedTempFile::new_in(dir))
        .and_then(|mut file| {
            file.write_all(SHIPPED_DEFAULT_LOADOUT.as_bytes())?;
            file.persist_noclobber(&path).map_err(|e| e.error)
        });
    match written {
        Ok(_) => tracing::info!(path = %path.display(), "wrote the default loadout"),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => tracing::debug!(
            %error,
            path = %path.display(),
            "could not write the default loadout"
        ),
    }
}

#[derive(Debug)]
pub(crate) struct ActiveLoadouts {
    pub(crate) loadouts: Vec<boxes::core::loadout::Loadout>,
    /// Travels with the loadouts so everything anchored at a loadout's own directory (hook scripts,
    /// `$LOADOUT_ROOT` in attachment sources) resolves against the directory the files came from.
    pub(crate) loadouts_dir: paths::HostAbsPath,
    /// One hint for each 0.7 variable key that a loadout file sets. Each names the file.
    pub(crate) legacy_hints: Vec<String>,
}

/// With no flags and an empty `default_loadouts`, applies the `default` loadout when one is on
/// disk, in either layout. Before it looks, writes the shipped one to a loadouts directory that
/// holds none, unless `[loadouts].write_default` is false.
pub(crate) fn resolve_active_loadouts(
    selection: LoadoutSelection,
    cfg: &boxes::client::config::Config,
    global: &GlobalArgs,
) -> Result<ActiveLoadouts, anyhow::Error> {
    let loadouts_dir = resolve_loadouts_dir_for_activation(global)?;
    let (names, source): (Vec<String>, &str) = match selection {
        LoadoutSelection::None => {
            return Ok(ActiveLoadouts {
                loadouts: Vec::new(),
                loadouts_dir,
                legacy_hints: Vec::new(),
            });
        }
        LoadoutSelection::Cli(names) => (names, "--loadout"),
        LoadoutSelection::Defaults => {
            let configured = cfg.loadouts.default_loadouts.clone();
            if configured.is_empty() {
                write_default_loadout(&loadouts_dir, cfg.loadouts.write_default);
                // Probed through the resolver so both layouts are found by one rule, and a broken
                // `default` is reported as an error instead of read as absence.
                if !default_loadout_exists(&loadouts_dir)? {
                    return Ok(ActiveLoadouts {
                        loadouts: Vec::new(),
                        loadouts_dir,
                        legacy_hints: Vec::new(),
                    });
                }
                (vec![DEFAULT_LOADOUT_NAME.to_string()], "default_loadouts")
            } else {
                (configured, "default_loadouts")
            }
        }
    };
    let loadouts = names
        .iter()
        .map(|name| {
            // Validate before the name reaches a path join: `--loadout ../../evil` would read an
            // arbitrary `.toml`, and the post-read stem check misses it because
            // `file_stem("../../evil.toml")` is `evil`. `LoadoutName`'s own error says only
            // "failed the predicate test", so the rule is spelled out here.
            let name = boxes::core::loadout::LoadoutName::try_new(name)
                .map_err(|_| {
                    anyhow::anyhow!(
                        "`{name}` is not a loadout name: names are the file or directory \
                         a loadout is filed under, so they cannot be empty, be `.` or \
                         `..`, or contain `/`, `\\`, or NUL"
                    )
                })
                .with_context(|| format!("{source} `{name}`"))?;
            // `LoadError`'s Display already embeds its I/O source, so flatten
            // it to a leaf before adding context; otherwise anyhow re-renders
            // the underlying error a second time from the chain.
            let dir = loadouts_dir.as_utf8_path().as_std_path();
            // The loadout keeps its file, so a refusal of its keys names
            // the file.
            boxes::client::disk::load_loadout(dir, &name)
                .map(|(loadout, layout)| {
                    let path = layout.path_for(dir, &name);
                    loadout.with_path(path)
                })
                .map_err(|e| match e {
                    boxes::client::disk::LoadError::NotFound { .. } => {
                        anyhow::Error::new(LoadoutNotFound {
                            message: e.to_string(),
                        })
                    }
                    e => anyhow::anyhow!("{e}"),
                })
                .with_context(|| format!("{source} `{name}`"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (loadouts, legacy_hints) = settle_legacy_keys(loadouts)?;
    Ok(ActiveLoadouts {
        loadouts,
        loadouts_dir,
        legacy_hints,
    })
}

fn settle_legacy_keys(
    mut loadouts: Vec<boxes::core::loadout::Loadout>,
) -> Result<(Vec<boxes::core::loadout::Loadout>, Vec<String>), anyhow::Error> {
    let mut hints = Vec::new();
    for loadout in &mut loadouts {
        let found = mfile::legacy::settle_loadout(loadout, mfile::legacy::this_release()).map_err(
            |error| {
                let mut diagnostics = crate::FileDiagnostics::default();
                diagnostics.add_lines(&hints);
                crate::FileRefusal::with_lines(
                    crate::ProjectFileInvalid { error }.into(),
                    &diagnostics,
                )
            },
        )?;
        for legacy in found {
            tracing::info!(
                rule = "BOX-206",
                loadout = %loadout.name(),
                key = %legacy.what(),
                "read a 0.7 loadout key as env_vars"
            );
            hints.push(legacy.to_string());
        }
    }
    Ok((loadouts, hints))
}

#[derive(Debug)]
pub struct LoadoutNotFound {
    pub message: String,
}

impl LoadoutNotFound {
    pub const EXIT_CODE: u8 = 4;
}

impl std::fmt::Display for LoadoutNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LoadoutNotFound {}

/// Only a not-found is absence. Any other error means the file is there and unusable.
fn default_loadout_exists(loadouts_dir: &paths::HostAbsPath) -> Result<bool, anyhow::Error> {
    let name = boxes::core::loadout::LoadoutName::try_new(DEFAULT_LOADOUT_NAME)
        .expect("`default` is a valid loadout name");
    match boxes::client::disk::load_loadout(loadouts_dir.as_utf8_path().as_std_path(), &name) {
        Ok(_) => Ok(true),
        Err(boxes::client::disk::LoadError::NotFound { .. }) => Ok(false),
        Err(e) => Err(anyhow::anyhow!("{e}")).context("default_loadouts `default`"),
    }
}

/// UTF-8 is required because the directory anchors a loadout's own files (hook scripts,
/// `$LOADOUT_ROOT` attachment sources), and those anchors travel through UTF-8 path types to the
/// daemon.
///
/// A relative `--config-dir` is anchored at the working directory rather than refused, because
/// every other consumer of the flag reads it off the CWD. The join is lexical: the directory need
/// not exist, and resolving symlinks would change which path a loadout's hook scripts are checked
/// against. A relative dir containing `..` stays unnormalized, so `$LOADOUT_ROOT` expansion, which
/// rejects `..`, fails under it.
fn resolve_loadouts_dir_for_activation(
    global: &GlobalArgs,
) -> Result<paths::HostAbsPath, anyhow::Error> {
    let dir = resolve_minimal_config_dir(global).join("loadouts");
    let utf8 = camino::Utf8PathBuf::from_path_buf(dir)
        .map_err(|p| anyhow::anyhow!("loadouts directory is not valid UTF-8: {}", p.display()))?;
    match paths::HostAbsPath::try_new(utf8) {
        Ok(abs) => Ok(abs),
        Err(paths::Error::NotAbsolute(rel)) => {
            let cwd = paths::HostAbsPath::from_cwd()
                .context("resolving a relative --config-dir against the working directory")?;
            paths::HostAbsPath::try_new(cwd.as_utf8_path().join(rel))
                .map_err(|e| anyhow::anyhow!("loadouts directory: {e}"))
        }
        Err(e) => Err(anyhow::anyhow!("loadouts directory: {e}")),
    }
}

pub(crate) fn loadout_display_list(active: &ActiveLoadouts) -> String {
    if active.loadouts.is_empty() {
        return "none".to_string();
    }
    active
        .loadouts
        .iter()
        .map(|l| l.name().as_ref())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn compose_options_from_config(
    cfg: &boxes::client::config::Config,
) -> boxes::core::compose::ComposeOptions {
    boxes::core::compose::ComposeOptions::default()
        .with_follow_symlinks(cfg.loadouts.follow_symlinks)
}

/// Only loadout scripts are staged. The daemon resolves a project's external scripts from the
/// uploaded workspace, and [`check_project_hooks`] validates them without staging them.
pub(crate) fn stage_loadout_hook_scripts(
    active: &ActiveLoadouts,
    project_root: &paths::HostAbsPath,
    hooks_enabled: bool,
) -> Result<Vec<boxes::client::hookscripts::StagedScript>, anyhow::Error> {
    use boxes::client::hookscripts::{ScriptAnchors, stage_external_scripts};
    use boxes::core::source::{ProvenancedHook, Source};

    if !hooks_enabled {
        return Ok(Vec::new());
    }

    let hooks: Vec<ProvenancedHook> = active
        .loadouts
        .iter()
        .flat_map(|l| {
            let source = Source::UserLoadout {
                name: l.name().as_ref().to_owned(),
            };
            l.lifecycle_hooks()
                .iter()
                .map(move |h| ProvenancedHook::new(h.clone(), source.clone()))
        })
        .collect();

    let anchors = ScriptAnchors {
        loadouts_dir: active.loadouts_dir.clone(),
        project_root: project_root.clone(),
    };
    stage_external_scripts(&hooks, &anchors).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Refuses an external script that is missing, not a regular file or reached through a symlink,
/// and an empty inline script. The daemon would surface these only when the hook ran, which for
/// `on_destroy` is at teardown. The hooks checked are the ones the box of `entry` runs
/// ([`crate::entry_project_hooks`]). A project with no mfile has none.
pub(crate) fn check_project_hooks(
    project_root: &paths::HostAbsPath,
    entry: Option<&str>,
) -> Result<(), anyhow::Error> {
    use boxes::client::hookscripts::{ScriptAnchors, stage_external_scripts};
    use boxes::core::lifecyclehook::{HookScript, HookScriptBody};
    use boxes::core::source::{ProvenancedHook, Source};

    let hooks = &crate::entry_project_hooks(project_root.as_utf8_path(), entry)?;
    if hooks.is_empty() {
        return Ok(());
    }

    for hook in hooks {
        let scripts = [
            ("on_activate", hook.on_activate()),
            ("on_destroy", hook.on_destroy()),
            ("on_attach", hook.on_attach()),
            ("on_detach", hook.on_detach()),
        ];
        for (event, script) in scripts {
            let Some(HookScriptBody::Inline(body)) = script.map(HookScript::body) else {
                continue;
            };
            if body.trim().is_empty() {
                anyhow::bail!(
                    "the project's `{event}` lifecycle hook has an empty inline script \
                     (in {}/minimal.toml)",
                    project_root,
                );
            }
        }
    }

    // Resolved against the project root, the same anchor the daemon uses.
    // The loadouts dir is irrelevant here and is never consulted, since
    // every hook is tagged `Project`.
    let provenanced: Vec<ProvenancedHook> = hooks
        .iter()
        .map(|h| {
            ProvenancedHook::new(
                h.clone(),
                Source::Project {
                    path: paths::HostPath::try_new(project_root.as_str())
                        .expect("an absolute host path is a valid host path"),
                },
            )
        })
        .collect();
    let anchors = ScriptAnchors {
        loadouts_dir: project_root.clone(),
        project_root: project_root.clone(),
    };
    stage_external_scripts(&provenanced, &anchors).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

/// The summed `on_activate` timeouts of the active loadouts' hooks and of the project's hooks that
/// `entry` takes, so the `FinalizeSession` deadline can be sized to cover them. The daemon runs
/// setup hooks in sequence with no aggregate budget, so this sum bounds the call. Zero when hooks
/// are disabled. A file or an entry that does not read contributes nothing.
pub(crate) fn activate_hook_budget(
    active: &ActiveLoadouts,
    project_root: &camino::Utf8Path,
    entry: Option<&str>,
    hooks_enabled: bool,
    diagnostics: &mut crate::FileDiagnostics,
) -> Duration {
    if !hooks_enabled {
        return Duration::ZERO;
    }
    let loadout: Duration = active
        .loadouts
        .iter()
        .flat_map(|l| l.lifecycle_hooks())
        .filter_map(|h| h.on_activate())
        .map(|s| s.timeout())
        .sum();
    let project: Duration = match crate::project_file_quiet(project_root) {
        Ok(file) => {
            if let Some(file) = &file {
                diagnostics.add(file);
            }
            crate::entry_project_hooks(project_root, entry)
                .inspect_err(|error| {
                    tracing::debug!(
                        "could not read the entry's hooks to size the finalize: {error:#}"
                    );
                })
                .unwrap_or_default()
                .iter()
                .filter_map(|h| h.on_activate())
                .map(|s| s.timeout())
                .sum()
        }
        Err(refusal) => {
            diagnostics.add_refusal(&refusal);
            Duration::ZERO
        }
    };
    loadout + project
}

/// User-origin items pass the allow step, but the policy's `deny` and `ignore` rules still apply,
/// so a loadout attachment matching a deny rule fails here rather than at the daemon. Returns the policy
/// because a hook (interactive prompt) may have appended rules the caller persists.
pub(crate) fn compose_user_contribution(
    active: ActiveLoadouts,
    policy: boxes::core::policy::UserPolicy,
    options: boxes::core::compose::ComposeOptions,
    hooks_enabled: bool,
) -> Result<
    (
        boxes::wire::request::WireContribution,
        boxes::core::policy::UserPolicy,
    ),
    anyhow::Error,
> {
    let loadouts_display = loadout_display_list(&active);
    // `--no-hooks` strips the loadouts' transition scripts before they reach the composer, so a
    // hook the user opted out of never participates in composition, rides the wire or has a script
    // staged. The daemon applies the same flag to the project's hooks.
    let loadouts: Vec<_> = if hooks_enabled {
        active.loadouts
    } else {
        active
            .loadouts
            .into_iter()
            .map(boxes::core::loadout::Loadout::without_lifecycle_hooks)
            .collect()
    };

    let mut composer = boxes::client::composer::UserComposer::new()
        .with_orientation(boxes::core::compose::Orientation { loadouts_display })
        .with_loadouts_dir(active.loadouts_dir);
    composer
        .add_all(loadouts)
        .map_err(|e| anyhow::anyhow!("composing loadouts: {e}"))?;
    composer
        .compose(policy, options)
        .map_err(|e| anyhow::anyhow!("composing loadouts: {e}"))
}

/// The CLI-only fields ([`Self::initial_policy`], [`Self::compose_options`],
/// [`Self::loadout_names`]) let the interactive-pending flows gate and print their orientation line
/// without re-reading the config. The dashboard ignores them.
pub struct ActivationInputs {
    pub contribution: boxes::wire::request::WireContribution,
    pub hook_scripts: Vec<boxes::client::hookscripts::StagedScript>,
    pub hook_budget: Duration,
    pub user_policy: boxes::core::policy::UserPolicy,
    pub initial_policy: boxes::core::policy::UserPolicy,
    pub compose_options: boxes::core::compose::ComposeOptions,
    pub loadout_names: Vec<String>,
    /// The CLI prints these on stderr, and the dashboard puts them on its status line.
    pub diagnostics: crate::FileDiagnostics,
}

impl ActivationInputs {
    /// Never called by the dashboard, which owns its screen.
    pub(crate) fn announce_loadouts(&self) {
        if let Some(line) = self.loadouts_line() {
            eprintln!("{line}");
        }
    }

    pub(crate) fn loadouts_line(&self) -> Option<String> {
        (!self.loadout_names.is_empty())
            .then(|| format!("Applying loadouts: {}", self.loadout_names.join(", ")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HookPrep {
    Enforce,
    Disabled,
}

/// Runs before the daemon connection, so a missing loadout, a malformed config or a mistyped hook
/// script fails on this machine before a session exists.
/// `cfg` is read by the caller first, because the read can print store-rule refusals and
/// organization-file errors, and `min dash` must print them before it takes over the screen.
/// `user_policy_override` lets a caller that already read and amended the policy compose and gate
/// under those rules even when persisting them failed.
pub(crate) fn prepare_activation_inputs_with_config(
    cfg: &boxes::client::config::Config,
    global: &GlobalArgs,
    project: &camino::Utf8Path,
    entry: Option<&str>,
    selection: LoadoutSelection,
    hooks: HookPrep,
    user_policy_override: Option<boxes::core::policy::UserPolicy>,
) -> Result<ActivationInputs, anyhow::Error> {
    let hooks_enabled = hooks != HookPrep::Disabled;
    let project =
        paths::HostAbsPath::try_new(project.to_path_buf()).context("Invalid project root")?;
    let project = &project;
    let user_policy = match user_policy_override {
        Some(policy) => policy,
        None => read_user_policy(global)?,
    };
    let initial_policy = user_policy.clone();
    let compose_options = compose_options_from_config(cfg);
    let active = resolve_active_loadouts(selection, cfg, global)?;
    // A refusal below carries the hints for a loadout's 0.7 keys, so they print before it.
    let mut diagnostics = crate::FileDiagnostics::default();
    diagnostics.add_lines(&active.legacy_hints);
    let refuse = |error: anyhow::Error, diagnostics: &crate::FileDiagnostics| {
        crate::FileRefusal::with_lines(error, diagnostics)
    };
    // The gate reads the mode before any loadout, so a loadout's `loadout_mode` would do nothing.
    // Refuse it so its author learns.
    if let Some(loadout) = active.loadouts.iter().find(|l| l.sets_loadout_mode()) {
        return Err(refuse(
            crate::ProjectFileInvalid {
                error: mfile::Error::LoadoutSetsLoadoutMode {
                    loadout: Some(loadout.name().as_ref().to_owned()),
                },
            }
            .into(),
            &diagnostics,
        ));
    }
    // A variable name that is not POSIX-shaped, a 0.7 key's included, is refused here as the
    // expansion refuses it, so a start with no minimal.toml refuses it too.
    for loadout in &active.loadouts {
        let layer = crate::loadout_layer(loadout, None)?;
        mfile::expand::check_loadout_vars(&layer)
            .map_err(|error| refuse(crate::ProjectFileInvalid { error }.into(), &diagnostics))?;
    }
    let loadout_names = active
        .loadouts
        .iter()
        .map(|l| l.name().as_ref().to_owned())
        .collect();
    let hook_scripts = stage_loadout_hook_scripts(&active, project, hooks_enabled)
        .map_err(|error| refuse(error, &diagnostics))?;
    // The project's hooks reach the daemon inside the uploaded mfile and skip the staging above.
    if hooks == HookPrep::Enforce {
        check_project_hooks(project, entry).map_err(|error| refuse(error, &diagnostics))?;
    }
    let hook_budget = activate_hook_budget(
        &active,
        project.as_utf8_path(),
        entry,
        hooks_enabled,
        &mut diagnostics,
    );
    let (contribution, user_policy) =
        compose_user_contribution(active, user_policy, compose_options, hooks_enabled)?;
    Ok(ActivationInputs {
        contribution,
        hook_scripts,
        hook_budget,
        user_policy,
        initial_policy,
        compose_options,
        loadout_names,
        diagnostics,
    })
}

fn resolve_loadouts_dir(args: &LoadoutListArgs, global: &GlobalArgs) -> PathBuf {
    if let Some(dir) = &args.dir {
        return dir.clone();
    }
    resolve_minimal_config_dir(global).join("loadouts")
}

pub fn cmd_loadout_list(args: LoadoutListArgs, global: &GlobalArgs) -> Result<(), anyhow::Error> {
    let dir = resolve_loadouts_dir(&args, global);
    let entries = match boxes::client::disk::list_loadouts(&dir) {
        Ok(entries) => entries,
        Err(boxes::client::disk::ListError::NotFound { path }) => {
            eprintln!(
                "No loadouts directory at {} yet — add your own as `<name>.toml` \
                 there, or as `<name>/loadout.toml` to keep one under version control.",
                path.display()
            );
            Vec::new()
        }
        Err(e) => bail!("{e}"),
    };

    let defaults: std::collections::HashSet<String> = read_client_config(global)?
        .loadouts
        .default_loadouts
        .into_iter()
        .collect();

    // A typo in `default_loadouts` would otherwise be invisible.
    let present: std::collections::HashSet<&str> =
        entries.iter().map(|e| e.name.as_str()).collect();
    defaults
        .iter()
        .filter(|missing| !present.contains(missing.as_str()))
        .for_each(|missing| {
            eprintln!(
                "Warning: `{missing}` listed in default_loadouts but no `{missing}.toml` \
                 or `{missing}/loadout.toml` in {}",
                dir.display(),
            );
        });

    // Parse failures go to stderr and force a non-zero exit so a script can detect a broken file.
    // Keeping them out of the table preserves the layout their multi-line errors would corrupt.
    let mut rows: Vec<LoadoutRow> = Vec::with_capacity(entries.len());
    let mut failures = 0usize;
    for entry in &entries {
        match &entry.loadout {
            Ok(loadout) => rows.push(LoadoutRow::from_entry(entry, loadout, &defaults)),
            Err(e) => {
                eprintln!("{e}");
                failures += 1;
            }
        }
    }

    let name_w = rows.iter().map(|r| r.name.len()).max().unwrap_or(4).max(4);
    let desc_w = rows
        .iter()
        .map(|r| r.desc.len())
        .max()
        .unwrap_or(11)
        .max(11);
    println!(
        "  {:<name_w$}  {:<desc_w$}  CONTRIBUTES",
        "NAME", "DESCRIPTION"
    );
    rows.into_iter().for_each(
        |LoadoutRow {
             marker,
             name,
             desc,
             counts,
         }| { println!("{marker} {name:<name_w$}  {desc:<desc_w$}  {counts}") },
    );
    if !defaults.is_empty() {
        println!();
        println!("* default (from `[loadouts].default_loadouts`)");
    }
    if failures > 0 {
        // "failed to load", not "failed to parse": a conflicting pair
        // of layouts is counted here too, and it parses fine.
        bail!(
            "{failures} loadout{} failed to load",
            if failures == 1 { "" } else { "s" }
        );
    }
    Ok(())
}

struct LoadoutRow {
    marker: &'static str,
    name: String,
    desc: String,
    counts: String,
}

impl LoadoutRow {
    fn from_entry(
        entry: &boxes::client::disk::LoadoutEntry,
        loadout: &boxes::core::loadout::Loadout,
        defaults: &std::collections::HashSet<String>,
    ) -> Self {
        let marker = if defaults.contains(&entry.name) {
            "*"
        } else {
            " "
        };
        Self {
            marker,
            name: entry.name.clone(),
            desc: loadout.description().unwrap_or("").to_string(),
            counts: format!(
                "{} pkg / {} var / {} attachment",
                loadout.packages().len(),
                loadout.vars().len(),
                loadout.attachments().iter().count(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `min loadout list` counts each variable of a loadout's one
    // `env_vars` table once, a lower-case name included.
    #[test]
    fn loadout_list_counts_each_env_var_once() {
        let src = "description = \"proxy\"\n[env_vars]\nEDITOR = \"vi\"\nhttp_proxy = \"http://proxy:3128\"\n";
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("proxy.toml"), src).unwrap();
        let entries = boxes::client::disk::list_loadouts(tmp.path()).expect("lists");
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        let loadout = entry.loadout.as_ref().expect("loads");
        let row = LoadoutRow::from_entry(entry, loadout, &std::collections::HashSet::new());
        assert_eq!(row.counts, "0 pkg / 2 var / 0 attachment");
    }

    /// The hook check, the hook count and the dropped-hooks refusal read
    /// the hooks that the created entry's box runs. A task entry takes no
    /// hook from the session entries' table, so a broken hook there does
    /// not refuse it. Its own broken hook does. A session entry is refused
    /// by the session table's hook, named or picked.
    #[test]
    fn the_hook_check_reads_the_hooks_of_the_created_entry() {
        use crate::{
            CLI_DROPPED_HOOKS_REMEDY, UploadDecision, project_lifecycle_hook_count,
            refuse_dropped_hooks_before_create,
        };
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[[defaults.session.lifecycle_hooks]]\n\
             on_activate = { type = \"inline\", value = \"\" }\n\n\
             [sessions.dev]\n\n\
             [tasks.build]\nexec = [\"true\"]\n\n\
             [tasks.own]\nexec = [\"true\"]\n\n\
             [[tasks.own.lifecycle_hooks]]\n\
             on_activate = { type = \"inline\", value = \"\" }\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let abs = paths::HostAbsPath::try_new(root.to_path_buf()).unwrap();
        let dropped = |entry| {
            refuse_dropped_hooks_before_create(
                UploadDecision::SkipEmptyOrHome,
                root,
                entry,
                CLI_DROPPED_HOOKS_REMEDY,
            )
        };

        check_project_hooks(&abs, Some("build")).expect("the task takes no session hook");
        assert_eq!(project_lifecycle_hook_count(root, Some("build")), 0);
        dropped(Some("build")).expect("a skipped upload drops no hook of the task");

        for entry in [Some("own"), Some("dev"), None] {
            let refusal = check_project_hooks(&abs, entry).expect_err("a broken hook");
            assert_eq!(
                refusal.to_string(),
                format!(
                    "the project's `on_activate` lifecycle hook has an empty inline script \
                     (in {root}/minimal.toml)"
                ),
                "{entry:?}"
            );
            assert_eq!(project_lifecycle_hook_count(root, entry), 1, "{entry:?}");
            let refusal = dropped(entry).expect_err("the skip drops the entry's hook");
            assert_eq!(
                refusal.to_string(),
                format!(
                    "{root} is your home directory, so its file upload is being skipped \
                     — but its minimal.toml declares 1 lifecycle hook(s) that reach the box \
                     only through that upload. They would be silently dropped and never run. \
                     Pass `--no-hooks` to start the box without them deliberately."
                ),
                "{entry:?}"
            );
        }
    }

    /// The prep refuses a project hook the staging check would reject,
    /// unless `--no-hooks` disabled the hooks.
    #[test]
    fn hook_prep_checks_the_project_hooks_unless_disabled() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[[defaults.session.lifecycle_hooks]]\n\
             on_activate = { type = \"inline\", value = \"\" }\n",
        )
        .unwrap();
        let root = camino::Utf8Path::from_path(dir.path()).expect("temp path is UTF-8");
        let global = GlobalArgs::default();
        let cfg = boxes::client::config::Config::default();
        let prepare = |hooks| {
            prepare_activation_inputs_with_config(
                &cfg,
                &global,
                root,
                None,
                LoadoutSelection::None,
                hooks,
                Some(boxes::core::policy::UserPolicy::default()),
            )
        };
        assert!(
            prepare(HookPrep::Enforce).is_err(),
            "an empty inline hook is refused where the check runs"
        );
        assert!(
            prepare(HookPrep::Disabled).is_ok(),
            "disabled hooks are not checked"
        );
    }

    /// Never touched on disk, so the path only has to be well-formed.
    fn stub_loadouts_dir() -> paths::HostAbsPath {
        paths::HostAbsPath::try_new("/nonexistent/minimal/loadouts").unwrap()
    }

    #[test]
    fn loadout_selection_from_flags_truth_table() {
        assert!(matches!(
            LoadoutSelection::from_flags(&[], true),
            LoadoutSelection::None
        ));
        assert!(matches!(
            LoadoutSelection::from_flags(&[], false),
            LoadoutSelection::Defaults
        ));
        let cli = ["helix".to_string(), "fish".to_string()];
        match LoadoutSelection::from_flags(&cli, false) {
            LoadoutSelection::Cli(names) => assert_eq!(names, cli),
            other => panic!("expected Cli, got {other:?}"),
        }
    }

    #[test]
    fn resolve_active_loadouts_none_short_circuits() {
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(PathBuf::from("/definitely/does/not/exist")),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        let out = resolve_active_loadouts(LoadoutSelection::None, &cfg, &global)
            .expect("None → Ok(empty), no I/O");
        assert!(out.loadouts.is_empty());
        assert_eq!(loadout_display_list(&out), "none");
    }

    #[test]
    fn resolve_active_loadouts_cli_missing_file_errors() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("minimal/loadouts")).unwrap();
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        let selection = LoadoutSelection::Cli(vec!["missing".to_string()]);
        let err = resolve_active_loadouts(selection, &cfg, &global)
            .expect_err("a missing --loadout must error");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("missing.toml"), "got: {rendered}");
        assert!(rendered.contains("missing/loadout.toml"), "got: {rendered}");
    }

    #[test]
    fn resolve_active_loadouts_cli_error_not_doubled() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("minimal/loadouts");
        std::fs::create_dir_all(&loadouts).unwrap();
        let malformed = "= not = toml =";
        std::fs::write(loadouts.join("broken.toml"), malformed).unwrap();
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        let selection = LoadoutSelection::Cli(vec!["broken".to_string()]);
        let err = resolve_active_loadouts(selection, &cfg, &global)
            .expect_err("a malformed --loadout file must error");
        let rendered = format!("{err:#}");
        let needle = toml::from_str::<boxes::core::loadout::LoadoutFile>(malformed)
            .expect_err("the fixture must not parse")
            .to_string();
        assert_eq!(
            rendered.matches(&needle).count(),
            1,
            "parse error should appear once in `{rendered}`",
        );
    }

    #[test]
    fn resolve_active_loadouts_rejects_a_traversing_name() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("minimal/loadouts")).unwrap();
        std::fs::write(
            tmp.path().join("evil.toml"),
            "description = \"should never load\"\n",
        )
        .unwrap();
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        // The dot forms carry no separator, so they need their own
        // refusal: under the directory layout `..` would resolve
        // `<loadouts>/../loadout.toml`, one level above the loadouts
        // directory, and `.` would resolve `<loadouts>/./loadout.toml`
        // — aliasing the flat loadout named `loadout` under a name
        // taken from the parent directory.
        for name in ["../evil", "../../evil", "sub/evil", ".", "..", "  ..  "] {
            let selection = LoadoutSelection::Cli(vec![name.to_string()]);
            assert!(
                resolve_active_loadouts(selection, &cfg, &global).is_err(),
                "`{name}` must be refused as a loadout name",
            );
        }
    }

    #[test]
    fn loadout_lifecycle_hook_composes_alongside_other_items() {
        let loadout: boxes::core::loadout::Loadout = toml::from_str(
            r#"
name = "dev"
packages = ["helix"]

[env_vars]
EDITOR = "hx"

[[lifecycle_hooks]]
on_activate = { type = "inline", value = "echo activated" }
"#,
        )
        .expect("loadout parses");
        assert_eq!(loadout.lifecycle_hooks().len(), 1);

        let (wire, _policy) = compose_user_contribution(
            ActiveLoadouts {
                loadouts: vec![loadout],
                loadouts_dir: stub_loadouts_dir(),
                legacy_hints: Vec::new(),
            },
            boxes::core::policy::UserPolicy::empty(),
            boxes::core::compose::ComposeOptions::default(),
            true,
        )
        .expect("composition succeeds with the declared hook");

        assert_eq!(
            wire.lifecycle_hooks.len(),
            1,
            "declared lifecycle hook must reach the contribution"
        );
        assert_eq!(wire.requested_packages.len(), 1);
        assert_eq!(wire.vars.len(), 1);
        assert_eq!(wire.orientation.loadouts_display, "dev");
    }

    #[test]
    fn activate_hook_budget_reflects_declared_on_activate_timeout() {
        let loadout: boxes::core::loadout::Loadout = toml::from_str(
            r#"
name = "slow"

[[lifecycle_hooks]]
on_activate = { type = "inline", value = "sleep 90", timeout = 90 }
"#,
        )
        .expect("loadout parses");
        let active = ActiveLoadouts {
            loadouts: vec![loadout],
            loadouts_dir: stub_loadouts_dir(),
            legacy_hints: Vec::new(),
        };
        let tmp = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(tmp.path()).unwrap();

        assert_eq!(
            activate_hook_budget(&active, root, None, true, &mut Default::default()),
            Duration::from_secs(90),
        );
        assert_eq!(
            activate_hook_budget(&active, root, None, false, &mut Default::default()),
            Duration::ZERO,
            "--no-hooks contributes no budget",
        );

        // Only the hooks of the created entry count.
        std::fs::write(
            tmp.path().join(mfile::MFILE_NAME),
            "[[defaults.session.lifecycle_hooks]]\n\
             on_activate = { type = \"inline\", value = \"true\", timeout = 30 }\n\n\
             [box_types.ci]\nextends = \"task\"\n\n\
             [[box_types.ci.defaults.lifecycle_hooks]]\n\
             on_activate = { type = \"inline\", value = \"true\", timeout = 7 }\n\n\
             [boxes.build]\ntype = \"ci\"\nexec = \"true\"\n",
        )
        .unwrap();
        for (entry, project) in [(None, 30), (Some("build"), 7)] {
            assert_eq!(
                activate_hook_budget(&active, root, entry, true, &mut Default::default()),
                Duration::from_secs(90 + project),
                "{entry:?}",
            );
        }
    }

    fn config_without_write() -> boxes::client::config::Config {
        let mut cfg = boxes::client::config::Config::default();
        cfg.loadouts.write_default = false;
        cfg
    }

    fn global_in(dir: &std::path::Path) -> GlobalArgs {
        GlobalArgs {
            config_dir: Some(dir.to_path_buf()),
            ..GlobalArgs::default()
        }
    }

    #[test]
    fn default_selection_writes_the_shipped_default_into_an_empty_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let out = resolve_active_loadouts(
            LoadoutSelection::Defaults,
            &boxes::client::config::Config::default(),
            &global_in(tmp.path()),
        )
        .expect("the shipped default loadout resolves");
        let written = tmp.path().join("minimal/loadouts/default.toml");
        assert_eq!(
            std::fs::read_to_string(&written).unwrap(),
            SHIPPED_DEFAULT_LOADOUT
        );
        assert_eq!(out.loadouts.len(), 1);
        let l = &out.loadouts[0];
        assert!(l.vars().is_empty(), "{:?}", l.vars());
        assert!(l.packages().iter().any(|p| p == "coreutils"));
        assert!(l.lifecycle_hooks().is_empty());
        let layer = crate::loadout_layer(l, None).expect("the layer");
        mfile::expand::check_loadout_vars(&layer).expect("nothing to refuse");
        assert_eq!(
            layer.table["network"]["uses"],
            toml::Value::Array(vec!["github".into()])
        );
        assert_eq!(loadout_display_list(&out), "default");
    }

    #[test]
    fn default_loadout_is_written_only_into_an_empty_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("minimal/loadouts");
        let default = loadouts.join("default.toml");
        let global = global_in(tmp.path());

        let out =
            resolve_active_loadouts(LoadoutSelection::Defaults, &config_without_write(), &global)
                .unwrap();
        assert!(out.loadouts.is_empty());
        assert!(!default.exists(), "write_default = false");

        let cfg = boxes::client::config::Config::default();
        resolve_active_loadouts(LoadoutSelection::None, &cfg, &global).unwrap();
        assert!(!default.exists(), "--no-loadouts");

        std::fs::create_dir_all(&loadouts).unwrap();
        std::fs::write(loadouts.join("dev.toml"), "description = \"d\"\n").unwrap();
        let out = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global).unwrap();
        assert!(out.loadouts.is_empty());
        assert!(!default.exists(), "another loadout exists");

        std::fs::remove_file(loadouts.join("dev.toml")).unwrap();
        // A loadout whose link is broken is still a loadout, in either
        // layout. An asset directory without `loadout.toml` is not.
        std::fs::create_dir_all(loadouts.join("assets")).unwrap();
        #[cfg(unix)]
        for link in ["dev.toml", "tool"] {
            std::os::unix::fs::symlink(tmp.path().join("missing"), loadouts.join(link)).unwrap();
            let out = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global).unwrap();
            assert!(out.loadouts.is_empty(), "{link}");
            assert!(!default.exists(), "a broken {link} link");
            std::fs::remove_file(loadouts.join(link)).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let locked = loadouts.join("locked");
            std::fs::create_dir_all(&locked).unwrap();
            std::fs::write(locked.join("loadout.toml"), "").unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Root searches it anyway, so the case only holds for another user.
            if std::fs::symlink_metadata(locked.join("loadout.toml")).is_err() {
                let out =
                    resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global).unwrap();
                assert!(out.loadouts.is_empty());
                assert!(!default.exists(), "a loadout directory min cannot search");
            }
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::remove_dir_all(&locked).unwrap();
        }
        std::fs::write(&default, "description = \"mine\"\n").unwrap();
        let out = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global).unwrap();
        assert_eq!(out.loadouts[0].description(), Some("mine"));
        assert_eq!(
            std::fs::read_to_string(&default).unwrap(),
            "description = \"mine\"\n"
        );
    }

    #[test]
    fn loadout_display_list_joins_names() {
        let mk = |name: &str| -> boxes::core::loadout::Loadout {
            toml::from_str(&format!("name = \"{name}\"\n")).expect("loadout parses")
        };
        let active = ActiveLoadouts {
            loadouts: vec![mk("helix"), mk("fish")],
            loadouts_dir: stub_loadouts_dir(),
            legacy_hints: Vec::new(),
        };
        assert_eq!(loadout_display_list(&active), "helix, fish");
    }

    #[test]
    fn compose_carries_orientation_as_field_not_var() {
        let (wire, _policy) = compose_user_contribution(
            ActiveLoadouts {
                loadouts: Vec::new(),
                loadouts_dir: stub_loadouts_dir(),
                legacy_hints: Vec::new(),
            },
            boxes::core::policy::UserPolicy::empty(),
            boxes::core::compose::ComposeOptions::default(),
            true,
        )
        .expect("empty composition succeeds");
        assert_eq!(wire.orientation.loadouts_display, "none");
        assert!(
            wire.vars.iter().all(|v| v.var.name != "MINIMAL_LOADOUTS"),
            "orientation must not ride the var lane"
        );
    }

    #[test]
    fn resolve_active_loadouts_defaults_without_a_default_applies_none() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("minimal/loadouts")).unwrap();
        let cfg = config_without_write();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        let out = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global)
            .expect("no default loadout resolves");
        assert!(out.loadouts.is_empty());
        assert_eq!(loadout_display_list(&out), "none");
    }

    #[test]
    fn resolve_active_loadouts_reads_the_default_file() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("minimal/loadouts");
        std::fs::create_dir_all(&loadouts).unwrap();
        std::fs::write(
            loadouts.join("default.toml"),
            "description = \"user override\"\n",
        )
        .unwrap();
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        let out = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global)
            .expect("user default resolves");
        assert_eq!(out.loadouts.len(), 1);
        assert_eq!(out.loadouts[0].description(), Some("user override"));
        assert_eq!(loadout_display_list(&out), "default");
    }

    #[test]
    fn resolve_active_loadouts_reads_the_directory_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("minimal/loadouts");
        std::fs::create_dir_all(loadouts.join("dev")).unwrap();
        std::fs::write(
            loadouts.join("dev").join("loadout.toml"),
            "description = \"version controlled\"\npackages = [\"helix\"]\n",
        )
        .unwrap();
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        let out = resolve_active_loadouts(
            LoadoutSelection::Cli(vec!["dev".to_string()]),
            &cfg,
            &global,
        )
        .expect("a directory-layout loadout resolves");
        assert_eq!(out.loadouts.len(), 1);
        assert_eq!(out.loadouts[0].name().as_ref(), "dev");
        assert_eq!(out.loadouts[0].description(), Some("version controlled"));
        assert_eq!(out.loadouts[0].packages(), &["helix"]);
        // The anchor is the loadouts dir, not the loadout's own
        // directory — `Source::loadout_dir` appends the name.
        assert_eq!(out.loadouts_dir.as_str(), loadouts.to_str().unwrap());
    }

    #[test]
    fn resolve_active_loadouts_refuses_a_name_in_both_layouts() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("minimal/loadouts");
        std::fs::create_dir_all(loadouts.join("dev")).unwrap();
        std::fs::write(loadouts.join("dev.toml"), "description = \"flat\"\n").unwrap();
        std::fs::write(
            loadouts.join("dev").join("loadout.toml"),
            "description = \"dir\"\n",
        )
        .unwrap();
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        let err = resolve_active_loadouts(
            LoadoutSelection::Cli(vec!["dev".to_string()]),
            &cfg,
            &global,
        )
        .expect_err("an ambiguous loadout must error");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("dev.toml"), "got: {rendered}");
        assert!(rendered.contains("loadout.toml"), "got: {rendered}");
    }

    #[test]
    fn resolve_active_loadouts_reads_the_directory_default() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("minimal/loadouts");
        std::fs::create_dir_all(loadouts.join("default")).unwrap();
        std::fs::write(
            loadouts.join("default").join("loadout.toml"),
            "description = \"user override\"\n",
        )
        .unwrap();
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        let out = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global)
            .expect("user default resolves");
        assert_eq!(out.loadouts.len(), 1);
        assert_eq!(out.loadouts[0].description(), Some("user override"));
        assert_eq!(loadout_display_list(&out), "default");
    }

    #[test]
    fn resolve_active_loadouts_reports_a_broken_user_default() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("minimal/loadouts");
        std::fs::create_dir_all(&loadouts).unwrap();
        std::fs::write(loadouts.join("default.toml"), "= not = toml =").unwrap();
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        assert!(
            resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global).is_err(),
            "a malformed user `default` must be reported, not fall back",
        );
    }

    #[test]
    fn resolve_active_loadouts_carries_the_effective_loadouts_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("minimal/loadouts");
        std::fs::create_dir_all(&loadouts).unwrap();
        let expected = paths::HostAbsPath::try_new(
            camino::Utf8PathBuf::from_path_buf(loadouts.clone()).unwrap(),
        )
        .unwrap();
        let cfg = config_without_write();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };

        let none = resolve_active_loadouts(LoadoutSelection::None, &cfg, &global).unwrap();
        assert_eq!(none.loadouts_dir, expected, "--no-loadouts");

        let empty = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global).unwrap();
        assert!(empty.loadouts.is_empty());
        assert_eq!(empty.loadouts_dir, expected, "no default loadout");

        std::fs::write(loadouts.join("dev.toml"), "description = \"d\"\n").unwrap();
        let named = resolve_active_loadouts(
            LoadoutSelection::Cli(vec!["dev".to_string()]),
            &cfg,
            &global,
        )
        .unwrap();
        assert_eq!(named.loadouts_dir, expected, "--loadout dev");
        assert_eq!(named.loadouts[0].name().as_ref(), "dev");
    }

    #[test]
    fn resolve_active_loadouts_anchors_a_relative_config_dir_at_the_cwd() {
        let cfg = boxes::client::config::Config::default();
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(PathBuf::from("rel-cfg")),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        let out = resolve_active_loadouts(LoadoutSelection::None, &cfg, &global)
            .expect("a relative --config-dir must still resolve");
        let cwd = camino::Utf8PathBuf::from_path_buf(std::env::current_dir().unwrap()).unwrap();
        assert_eq!(
            out.loadouts_dir.as_utf8_path(),
            cwd.join("rel-cfg/minimal/loadouts"),
        );
    }

    #[test]
    fn cmd_loadout_list_errors_on_malformed_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("loadouts");
        std::fs::create_dir_all(&loadouts).unwrap();
        std::fs::write(loadouts.join("broken.toml"), "packages = 1\n").unwrap();
        let args = LoadoutListArgs {
            dir: Some(loadouts),
        };
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        assert!(cmd_loadout_list(args, &global).is_err());
    }

    #[test]
    fn cmd_loadout_list_errors_on_a_name_in_both_layouts() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("loadouts");
        std::fs::create_dir_all(loadouts.join("dev")).unwrap();
        std::fs::write(loadouts.join("dev.toml"), "description = \"flat\"\n").unwrap();
        std::fs::write(
            loadouts.join("dev").join("loadout.toml"),
            "description = \"dir\"\n",
        )
        .unwrap();
        std::fs::write(loadouts.join("fine.toml"), "description = \"ok\"\n").unwrap();
        let args = LoadoutListArgs {
            dir: Some(loadouts),
        };
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        assert!(cmd_loadout_list(args, &global).is_err());
    }

    #[test]
    fn cmd_loadout_list_lists_both_layouts() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("loadouts");
        std::fs::create_dir_all(loadouts.join("vc")).unwrap();
        std::fs::write(loadouts.join("flat.toml"), "description = \"flat\"\n").unwrap();
        std::fs::write(
            loadouts.join("vc").join("loadout.toml"),
            "description = \"dir\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(loadouts.join("flat")).unwrap();
        std::fs::write(loadouts.join("flat").join("config.toml"), "x = 1\n").unwrap();

        let entries = boxes::client::disk::list_loadouts(&loadouts).expect("lists");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["flat", "vc"]);
        assert!(entries.iter().all(|e| e.loadout.is_ok()));

        let args = LoadoutListArgs {
            dir: Some(loadouts),
        };
        let global = GlobalArgs {
            repo_dir: None,
            minimal_dir: None,
            config_dir: Some(tmp.path().to_path_buf()),
            provider: None,
            no_input: false,
            vm: None,
            verbose: false,
        };
        assert!(cmd_loadout_list(args, &global).is_ok());
    }

    #[test]
    fn no_hooks_strips_loadout_hooks_from_the_contribution() {
        use boxes::core::lifecyclehook::{HookScript, LifecycleHook};
        use boxes::core::loadout::{Loadout, LoadoutName};

        let build = |hooks_enabled: bool| {
            let loadout = Loadout::new(LoadoutName::try_new("dev").unwrap()).with_lifecycle_hook(
                LifecycleHook::builder()
                    .with_on_activate(HookScript::inline("echo hi"))
                    .build()
                    .unwrap(),
            );
            let active = ActiveLoadouts {
                loadouts: vec![loadout],
                loadouts_dir: stub_loadouts_dir(),
                legacy_hints: Vec::new(),
            };
            let (contribution, _) = compose_user_contribution(
                active,
                boxes::core::policy::UserPolicy::empty(),
                boxes::core::compose::ComposeOptions::default(),
                hooks_enabled,
            )
            .expect("composing a hook-only loadout");
            contribution.lifecycle_hooks.len()
        };

        assert_eq!(build(true), 1, "hooks on: the loadout's hook composes in");
        assert_eq!(build(false), 0, "--no-hooks: nothing reaches the wire");
    }
}
