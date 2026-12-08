//! Loadout selection, composition, and the `minimal loadout list`
//! command. Backed by the on-disk primitives in
//! [`boxes::client::disk`] and driven from the client `config.toml`
//! (see [`crate::config`]).

use anyhow::{Context as _, bail};
use std::path::PathBuf;
use std::time::Duration;

use crate::config::{read_client_config, read_user_policy, resolve_minimal_config_dir};
use crate::{GlobalArgs, LoadoutListArgs};

/// The user's choice of which loadouts to apply for a session
/// activation, resolved from CLI flags before disk I/O begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoadoutSelection {
    /// `--no-loadouts` set — apply nothing regardless of config.
    None,
    /// `--loadout` set (one or more) — apply exactly these names,
    /// config defaults ignored.
    Cli(Vec<String>),
    /// Neither flag set — apply `[loadouts].default_loadouts` from
    /// the client config (which may itself be empty).
    Defaults,
}

impl LoadoutSelection {
    /// Fold `--loadout` and `--no-loadouts` into a single value.
    /// Clap enforces the mutual exclusion via `conflicts_with`, so
    /// the two flags together never reach here.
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

/// The loadout gate of `entry`, the entry a box creation expands, in the
/// `minimal.toml` whose bytes are `bytes`. It reads the layers up to and
/// including the entry, the type chain's constraints and `named`, the
/// loadouts a `--loadout` flag names, and never a loadout file. So a
/// sealed box reads no default loadout (BOX-175).
///
/// An entry whose type does not resolve takes the defaults and the
/// constraints of its type name when that name is built in.
///
/// # Errors
///
/// The refusals of [`mfile::expand::loadout_gate`], each with exit 3, and
/// a legacy table this release no longer reads. An entry whose type name
/// is not built in and does not resolve fails with
/// [`mfile::Error::BoxType`], exit 3.
pub(crate) fn entry_loadout_gate(
    bytes: Option<&[u8]>,
    entry: &mfile::entry::BoxEntry,
    named: &[String],
) -> Result<mfile::expand::LoadoutMode, mfile::Error> {
    let mut doc = match bytes {
        Some(bytes) => toml::from_slice::<toml::Table>(bytes).map_err(mfile::Error::Format)?,
        None => toml::Table::new(),
    };
    // The hint for a legacy table prints when the file loads, so the hints
    // this rewrite returns do not print again.
    mfile::legacy::canonicalize(&mut doc, mfile::legacy::this_release())?;
    let defaults = doc
        .get("defaults")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();
    let types = mfile::box_types::BoxTypes::from_file(&doc);
    let project_types = types
        .as_ref()
        .map(|types| types.project().keys().cloned().collect())
        .unwrap_or_default();
    let resolved = match types {
        Ok(types) => mfile::expand::expandable_type(entry, &types),
        Err(error) => Err(error),
    };
    let (type_defaults, type_constraints) = match resolved {
        Ok(resolved) => (resolved.defaults, resolved.constraints),
        // A built-in type name keeps its built-in defaults and its built-in
        // constraints, so a `build` entry that sets `open` is refused. Any
        // other name has constraints the gate cannot read, so the gate
        // refuses the entry rather than decide the mode without them.
        Err(error) => match builtin_type_layer(entry) {
            Some(layer) => {
                tracing::debug!(%error, "the loadout gate reads the entry with its built-in type");
                layer
            }
            None => return Err(mfile::Error::BoxType(Box::new(error))),
        },
    };
    let layers = mfile::expand::Layers {
        type_defaults,
        type_constraints,
        named_loadouts: named.to_vec(),
        ..mfile::expand::Layers::default()
    }
    .with_file_defaults(&defaults, entry.box_type.as_deref(), &project_types);
    let mode = mfile::expand::loadout_gate(entry, &layers)?;
    tracing::info!(entry = %entry.name, loadout_mode = ?mode, "the box's loadout mode");
    Ok(mode)
}

/// A type chain's layers: its defaults and its constraints, each by type.
type TypeLayer = (Vec<(String, toml::Table)>, Vec<(String, toml::Table)>);

/// The type layer of an entry whose type does not resolve: the built-in
/// defaults and the built-in constraints of its type name, when the name
/// is built in.
fn builtin_type_layer(entry: &mfile::entry::BoxEntry) -> Option<TypeLayer> {
    entry
        .box_type
        .as_deref()
        .and_then(mfile::box_types::builtin)
        .map(|root| {
            (
                vec![(root.to_owned(), mfile::box_types::builtin_defaults(root))],
                vec![(root.to_owned(), mfile::box_types::builtin_constraints(root))],
            )
        })
}

/// `selection` under the box's loadout `mode`. A sealed box selects no
/// loadout, so its default loadouts are never read and nothing prints
/// about them (BOX-171, BOX-175). [`entry_loadout_gate`] already refused
/// a `--loadout` for a sealed box (BOX-173).
pub(crate) fn gate_selection(
    selection: LoadoutSelection,
    mode: mfile::expand::LoadoutMode,
) -> LoadoutSelection {
    match mode {
        mfile::expand::LoadoutMode::Open => selection,
        mfile::expand::LoadoutMode::Sealed => LoadoutSelection::None,
    }
}

/// Filename stem and `name` of the built-in `default` loadout.
const BUILTIN_DEFAULT_NAME: &str = "default";

/// The built-in `default` loadout, as inline TOML: a once-only
/// orientation banner and a shaped prompt, and nothing else — no
/// packages. It backs a zero-config box so a fresh install comes up
/// with the minimal mark and a pointer to `min add`, instead of a
/// bare prompt.
///
/// The banner ships through the attach shell's environment via the
/// documented MOTD recipe (see `docs/reference/loadouts.md`, "Vars in
/// the attach shell"): `PROMPT_COMMAND` evaluates the `MINIMAL_MOTD`
/// payload once and then unsets both vars, so it prints exactly once
/// and never for non-interactive commands; the `[ -t 1 ]` guard keeps
/// redirected output clean and the plain text renders under `NO_COLOR`.
///
/// The MOTD is a STATIC template: after the mark it prints the same
/// orientation lines the launcher-baseline banner prints — the session
/// name, the active loadout list, the detach chord, and a `min init`
/// pointer when the session workspace has no blueprint — by
/// interpolating `$MINIMAL_SESSION_NAME` (seeded by the daemon's
/// launcher baseline) and `$MINIMAL_LOADOUTS` (contributed by the
/// client alongside this loadout) in-shell at print time; both carry a
/// `${VAR:-fallback}` so a missing var still renders sanely. The
/// blueprint clause is a SESSION-filesystem fact, so it is tested
/// in-shell against the workspace root when the banner prints — both
/// mfile layouts, `minimal.toml` and `.minimal/minimal.toml` — which
/// stays correct across skipped uploads, an in-session `min init`, and
/// attaches from unrelated host directories. `/workbench` mirrors
/// `sandbox::SESSION_DEFAULT_WD`, the attach shell's initial cwd (a
/// literal here because this client crate doesn't depend on the sandbox
/// crate; the daemon-side template derives it from the constant).
const BUILTIN_DEFAULT_TOML: &str = r#"
name = "default"
description = "orientation banner and shaped prompt"

[env_vars]
PROMPT_COMMAND = 'eval "$MINIMAL_MOTD"; unset PROMPT_COMMAND MINIMAL_MOTD'
PS1 = 'minimal:\w\$ '
MINIMAL_MOTD = '''
[ -t 1 ] && { printf '\n     ████  ████▄\n  ▄▄▄ ▀███▄ ▀███▄\n  ▀███  ▀███  ▀███\n\n'; printf '  minimal · session %s · loadout %s\n  detach: %s' "${MINIMAL_SESSION_NAME:-unnamed}" "${MINIMAL_LOADOUTS:-default (built-in)}" "${MINIMAL_DETACH_HINT:-ctrl-] then d}"; [ -f /workbench/minimal.toml ] || [ -f /workbench/.minimal/minimal.toml ] || printf ' · no minimal.toml here — min init to add one'; printf '\n\n  Add tools to this box:   min add --box <pkg>\n  Search the registry:     min search <query>\n\n'; }
'''
"#;

/// Parse [`BUILTIN_DEFAULT_TOML`] into a [`Loadout`]. The TOML is a
/// compile-time constant exercised by a unit test, so a parse failure
/// is a bug in this file rather than a runtime condition.
///
/// [`Loadout`]: boxes::core::loadout::Loadout
fn builtin_default_loadout() -> boxes::core::loadout::Loadout {
    toml::from_str(BUILTIN_DEFAULT_TOML).expect("built-in default loadout TOML must parse")
}

/// The loadouts resolved for a session activation, plus how the
/// zero-config fallback resolved — the display list interpolated into
/// the orientation banner tags the built-in `default` distinctly.
#[derive(Debug)]
pub(crate) struct ActiveLoadouts {
    /// The loadouts to compose, in application order.
    pub(crate) loadouts: Vec<boxes::core::loadout::Loadout>,
    /// The directory these loadouts were read from — whatever
    /// `--config-dir` / `$XDG_CONFIG_HOME` resolved to for this run.
    ///
    /// Travels with the loadouts rather than being recomputed by each
    /// consumer, so everything anchored at a loadout's own directory
    /// (`<dir>/<name>/`) — its external hook scripts, and
    /// `$LOADOUT_ROOT` in its patch sources — resolves against the
    /// directory the files actually came from.
    pub(crate) loadouts_dir: paths::HostAbsPath,
    /// True when the zero-config fallback used the built-in `default`
    /// loadout (as opposed to user files, including a shadowing user
    /// `default` loadout of their own).
    pub(crate) builtin_default: bool,
    /// One hint for each 0.7 variable key that a loadout file still sets,
    /// which this release read as `env_vars` (BOX-206, #3971). Each names
    /// the file. Nothing printed them.
    pub(crate) legacy_hints: Vec<String>,
}

/// Resolve the loadout names to apply for a session activation
/// and load each from disk.
///
/// Errors out on any missing or malformed loadout so the user
/// doesn't get a silently-empty session when their config is
/// broken.
///
/// With no flags and an empty `default_loadouts`, falls back to the
/// built-in [`builtin_default_loadout`] so a zero-config box is
/// oriented rather than bare; a user `default` loadout on disk — in
/// either layout — shadows the built-in.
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
                builtin_default: false,
                legacy_hints: Vec::new(),
            });
        }
        LoadoutSelection::Cli(names) => (names, "--loadout"),
        LoadoutSelection::Defaults => {
            let configured = cfg.loadouts.default_loadouts.clone();
            if configured.is_empty() {
                // Zero-config: no flags and no configured defaults.
                // Fall back to the built-in `default` loadout unless
                // the user shadows it with their own — in either
                // layout, `default.toml` or `default/loadout.toml` —
                // in which case that file is loaded instead.
                //
                // Probed through the resolver rather than a bare
                // `exists()` so both layouts are found by one rule,
                // and so a `default` that exists but is broken
                // (malformed TOML, both layouts at once) is reported
                // as the error it is instead of being read as absence.
                if !user_default_exists(&loadouts_dir)? {
                    return Ok(ActiveLoadouts {
                        loadouts: vec![builtin_default_loadout()],
                        loadouts_dir,
                        builtin_default: true,
                        legacy_hints: Vec::new(),
                    });
                }
                (vec![BUILTIN_DEFAULT_NAME.to_string()], "default_loadouts")
            } else {
                (configured, "default_loadouts")
            }
        }
    };
    let loadouts = names
        .iter()
        .map(|name| {
            // Validate before the name reaches a path join. Without
            // this, `--loadout ../../evil` would be interpolated
            // straight into a filename and read an arbitrary `.toml`
            // off disk — the post-read stem check does not catch it,
            // since `file_stem("../../evil.toml")` is just `evil`.
            //
            // `LoadoutName`'s own error is the nutype-generated
            // "failed the predicate test", which tells the user
            // nothing about what a loadout name may contain — so the
            // rule is spelled out here instead.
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
            // BCLI-034: a loadout name with no loadout file is not found
            // (exit 4), from `--loadout` and `default_loadouts` alike. The
            // text is the same as before.
            let dir = loadouts_dir.as_utf8_path().as_std_path();
            // The loadout keeps its file, so a refusal of its keys names
            // the file (BOX-206, BOX-207).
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
        builtin_default: false,
        legacy_hints,
    })
}

/// Reads the 0.7 variable keys of each of `loadouts`, `[vars]` and
/// `[[vars_lenient]]`, as `env_vars`, and returns the loadouts with one
/// hint for each key read. Each hint names the loadout's file (BOX-206,
/// #3971).
///
/// # Errors
///
/// Exit 3 ([`crate::ProjectFileInvalid`]) when this release no longer
/// reads a 0.7 key, or when a loadout sets one variable to two values. The
/// hints of the loadouts read before it ride the error as a
/// [`crate::FileRefusal`], so they print before it.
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

/// A loadout name, from `--loadout` or `default_loadouts`, that no loadout
/// file carries. The run ends with exit 4 (`main.rs`), the architecture's
/// code for a thing not found.
#[derive(Debug)]
pub struct LoadoutNotFound {
    /// The loader's own text, which names the paths it looked at.
    pub message: String,
}

impl LoadoutNotFound {
    /// The architecture's exit code for a thing not found.
    pub const EXIT_CODE: u8 = 4;
}

impl std::fmt::Display for LoadoutNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LoadoutNotFound {}

/// Whether the user has a `default` loadout of their own on disk, in
/// either layout — the probe behind the zero-config fallback in
/// [`resolve_active_loadouts`].
///
/// Absence is the normal answer here, so [`LoadError::NotFound`] maps
/// to `Ok(false)`. Every other error means the file is *there* and
/// unusable, which the user wants told rather than silently replaced
/// by the built-in.
///
/// [`LoadError::NotFound`]: boxes::client::disk::LoadError::NotFound
fn user_default_exists(loadouts_dir: &paths::HostAbsPath) -> Result<bool, anyhow::Error> {
    let name = boxes::core::loadout::LoadoutName::try_new(BUILTIN_DEFAULT_NAME)
        .expect("the built-in default's name is a valid loadout name");
    match boxes::client::disk::load_loadout(loadouts_dir.as_utf8_path().as_std_path(), &name) {
        Ok(_) => Ok(true),
        Err(boxes::client::disk::LoadError::NotFound { .. }) => Ok(false),
        Err(e) => Err(anyhow::anyhow!("{e}")).context("default_loadouts `default`"),
    }
}

/// The loadouts directory an activation reads from:
/// `<config>/minimal/loadouts`, under whatever
/// [`resolve_minimal_config_dir`] resolved for this run.
///
/// UTF-8 is required rather than best-effort: the directory is joined
/// with a loadout's name to anchor that loadout's own files (hook
/// scripts, `$LOADOUT_ROOT` patch sources), and those anchors travel
/// through UTF-8 path types all the way to the daemon.
///
/// A **relative** `--config-dir` is anchored at the process working
/// directory rather than refused. Every other consumer of the flag
/// reads it straight off the CWD, so refusing one here would break
/// `--config-dir some/rel/dir` for every activation — including ones
/// that apply no loadouts at all — over an anchor those runs never use.
/// The join is lexical (no `canonicalize`): the directory need not
/// exist yet, and resolving symlinks here would quietly change which
/// path a loadout's hook scripts are checked against. One consequence:
/// a relative dir containing `..` stays unnormalized, so a loadout
/// under it that uses `$LOADOUT_ROOT` fails expansion, which rejects
/// `..` in any pattern.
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

/// Human-readable list of the active loadouts, as interpolated into the
/// orientation banner via `$MINIMAL_LOADOUTS`: comma-joined names,
/// `default (built-in)` for the zero-config fallback, `none` when no
/// loadout applies.
pub(crate) fn loadout_display_list(active: &ActiveLoadouts) -> String {
    if active.builtin_default {
        return format!("{BUILTIN_DEFAULT_NAME} (built-in)");
    }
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

/// Build the [`ComposeOptions`] the client passes to
/// `UserComposer::compose`, translating relevant config fields.
///
/// [`ComposeOptions`]: boxes::core::compose::ComposeOptions
pub(crate) fn compose_options_from_config(
    cfg: &boxes::client::config::Config,
) -> boxes::core::compose::ComposeOptions {
    boxes::core::compose::ComposeOptions::default()
        .with_follow_symlinks(cfg.loadouts.follow_symlinks)
}

/// Resolve and validate every external hook script the active loadouts
/// declare, ready to upload.
///
/// Run before the daemon connection is opened so a mistyped script path
/// fails on this machine, naming the file, instead of surfacing after a
/// session already exists on the daemon.
///
/// Only *loadout* scripts are staged here. A project's external scripts
/// live in the project tree, which the daemon already has from the
/// workspace upload, so it resolves those itself —
/// [`check_project_hooks`] validates them without staging them.
///
/// Returns an empty list when hooks are disabled — `--no-hooks` means
/// nothing is staged, uploaded, or run.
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

/// Validate the hooks a project declares, before a session exists.
///
/// The daemon composes these from the uploaded mfile, so nothing here is
/// staged or sent — but every reason a hook would fail later is knowable
/// now, on the machine that owns the file:
///
/// - an **external** script that is missing, is not a regular file, or
///   traverses a symlink. The daemon would surface this only when the
///   hook ran, which for `on_destroy` is at teardown, long after the
///   mistake.
/// - an **inline** script that is empty, which can only ever be a typo:
///   it declares a transition and then does nothing at it.
///
/// A project with no mfile, or one that does not parse, is not this
/// function's problem — the activation has its own handling for both, and
/// duplicating it here would report the same fault twice.
///
/// The load's legacy-table hints and unknown-field warnings go to
/// `diagnostics`. It prints none of them.
pub(crate) fn check_project_hooks(
    project_root: &paths::HostAbsPath,
    diagnostics: &mut crate::FileDiagnostics,
) -> Result<(), anyhow::Error> {
    use boxes::client::hookscripts::{ScriptAnchors, stage_external_scripts};
    use boxes::core::lifecyclehook::{HookScript, HookScriptBody};
    use boxes::core::source::{ProvenancedHook, Source};

    let mfile = match mfile::File::from_dir_quiet(project_root.as_utf8_path().as_std_path()) {
        Ok(mfile) => mfile,
        Err(refusal) => {
            diagnostics.add_refusal(&refusal);
            return Ok(());
        }
    };
    diagnostics.add(&mfile);
    let Some(session) = mfile.session.as_ref() else {
        return Ok(());
    };
    let hooks = &session.lifecycle_hooks;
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

/// The wall-clock the daemon may spend running `on_activate` hooks inside a
/// single `FinalizeSession`: the summed declared timeouts of every
/// activation hook the client can see — the active loadouts' plus the
/// project's. Setup hooks run sequentially and without an aggregate budget
/// on the daemon, so this sum bounds the round-trip, and it is known before
/// the call — which is what lets the `FinalizeSession` deadline be sized to
/// it so a hook declaring more than the base oneshot timeout can still
/// finish.
///
/// Zero when hooks are disabled or nothing declares an `on_activate`. The
/// project's `minimal.toml` is read the same way [`check_project_hooks`]
/// reads it; an unreadable or session-less file contributes nothing. The
/// load's legacy-table hints and unknown-field warnings go to
/// `diagnostics`, and it prints none of them.
pub(crate) fn activate_hook_budget(
    active: &ActiveLoadouts,
    project_root: &camino::Utf8Path,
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
    let project: Duration = mfile::File::from_dir_quiet(project_root.as_std_path())
        .map_err(|refusal| diagnostics.add_refusal(&refusal))
        .ok()
        .and_then(|f| {
            diagnostics.add(&f);
            f.session
        })
        .map(|s| {
            s.lifecycle_hooks
                .iter()
                .filter_map(|h| h.on_activate())
                .map(|hs| hs.timeout())
                .sum::<Duration>()
        })
        .unwrap_or(Duration::ZERO);
    loadout + project
}

/// Compose the resolved [`ActiveLoadouts`] into a
/// [`boxes::wire::request::WireContribution`] under the user's
/// [`UserPolicy`] loaded from `user_policy.toml`. User-origin items
/// auto-pass the allow step but the policy's `deny` / `ignore` rules
/// still apply, so a loadout patch matching a deny rule fails the
/// composition here rather than at the daemon.
///
/// The contribution also carries the first-prompt orientation as a
/// first-class field (never a var): the loadout display list computed
/// via [`loadout_display_list`], which the daemon seeds into the banner
/// env (`MINIMAL_LOADOUTS`) in the launcher baseline.
///
/// Returns the possibly-mutated policy alongside the wire
/// contribution — a hook (interactive prompt) may have appended
/// allow/ignore/deny rules and the caller wants to persist them.
///
/// [`UserPolicy`]: boxes::core::policy::UserPolicy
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
    // `--no-hooks` strips the loadouts' transition scripts here, before
    // they reach the composer, rather than filtering them out after
    // composition: a hook the user opted out of then never participates
    // in composition, never rides the wire, and has no script staged for
    // it. The daemon applies the same flag to the project's hooks, and
    // the session record carries it for the later transitions.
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
        // Anchors `$LOADOUT_ROOT` in the loadouts' patch sources at the
        // directory they were read from, so a loadout can patch in files
        // shipped beside it without naming an absolute config path.
        .with_loadouts_dir(active.loadouts_dir);
    composer
        .add_all(loadouts)
        .map_err(|e| anyhow::anyhow!("composing loadouts: {e}"))?;
    composer
        .compose(policy, options)
        .map_err(|e| anyhow::anyhow!("composing loadouts: {e}"))
}

// =========================================================================
// Shared activation inputs
// =========================================================================

/// Everything a session activation resolves from the client's config and
/// loadouts before it touches the daemon: the composed contribution, the
/// staged loadout hook scripts, the finalize hook budget, and the user policy
/// the composition may have amended.
///
/// The CLI-only fields ([`Self::initial_policy`], [`Self::compose_options`],
/// [`Self::loadout_names`]) exist so the interactive-pending flows can drive
/// their gating and print their orientation line without re-reading the
/// config; the dashboard ignores them.
pub struct ActivationInputs {
    pub contribution: boxes::wire::request::WireContribution,
    pub hook_scripts: Vec<boxes::client::hookscripts::StagedScript>,
    pub hook_budget: Duration,
    pub user_policy: boxes::core::policy::UserPolicy,
    /// The user policy before composition, so a caller that drives
    /// interactive gating can tell whether a prompt appended rules worth
    /// saving.
    pub initial_policy: boxes::core::policy::UserPolicy,
    /// The compose options the daemon-side pending gate re-uses.
    pub compose_options: boxes::core::compose::ComposeOptions,
    /// The active loadouts' names, for the CLI's "Applying loadouts" line.
    pub loadout_names: Vec<String>,
    /// The project `minimal.toml`'s legacy-table hints and unknown-field
    /// warnings, each once. Nothing printed them: the CLI prints them on
    /// stderr, and the dashboard puts them on its status line.
    pub diagnostics: crate::FileDiagnostics,
}

impl ActivationInputs {
    /// Print the "Applying loadouts" orientation line the CLI emits at
    /// session start. Never called by the dashboard, which owns its screen.
    pub(crate) fn announce_loadouts(&self) {
        if let Some(line) = self.loadouts_line() {
            eprintln!("{line}");
        }
    }

    /// The line [`Self::announce_loadouts`] prints, or `None` when no
    /// loadout applies, so a sealed box prints nothing (BOX-171).
    pub(crate) fn loadouts_line(&self) -> Option<String> {
        (!self.loadout_names.is_empty())
            .then(|| format!("Applying loadouts: {}", self.loadout_names.join(", ")))
    }
}

/// What [`prepare_activation_inputs`] does with lifecycle hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HookPrep {
    /// Stage the loadouts' scripts, check the project's own hooks, and size
    /// the finalize budget: `min session activate` and the dashboard create,
    /// which upload the project tree and so carry the hooks to the daemon.
    Enforce,
    /// Stage the loadouts' scripts and size the budget, but leave the
    /// project's own hooks unchecked. `min task run` shares this prep, never
    /// checked them before the helper was shared, and has no `--no-hooks` to
    /// get past a refusal.
    StageOnly,
    /// Leave every hook alone: `--no-hooks` already disabled them.
    Disabled,
}

/// Read the client config and user policy, resolve `selection` into the
/// active loadouts, and stage/validate/compose everything an activation
/// needs — the one sequence `min session activate`, `min task run`, and the
/// dashboard all run. `project` is the activation's project root: the
/// loadout hook scripts are anchored against it, its own hooks are checked,
/// and its `[session]` hook timeouts size the finalize budget.
///
/// Run before the daemon connection: a missing loadout, a malformed config, or
/// a mistyped hook script must fail on this machine, not after a session
/// exists on the daemon.
///
/// `user_policy_override` short-circuits the policy read. A caller that has
/// already read — and possibly amended — the policy passes it so composition
/// and the later pending gate run under those rules even when persisting them
/// failed.
#[cfg(test)]
pub(crate) fn prepare_activation_inputs(
    global: &GlobalArgs,
    project: &camino::Utf8Path,
    selection: LoadoutSelection,
    hooks: HookPrep,
    user_policy_override: Option<boxes::core::policy::UserPolicy>,
) -> Result<ActivationInputs, anyhow::Error> {
    let cfg = read_client_config(global)?;
    prepare_activation_inputs_with_config(
        &cfg,
        global,
        project,
        selection,
        hooks,
        user_policy_override,
    )
}

/// [`prepare_activation_inputs`] with the client config already read, for a
/// caller that must read it before it takes over the screen (the `min dash`
/// TUI): the read can print store-rule refusals and organization-file
/// errors, and those belong on the terminal the user still owns.
pub(crate) fn prepare_activation_inputs_with_config(
    cfg: &boxes::client::config::Config,
    global: &GlobalArgs,
    project: &camino::Utf8Path,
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
    // #3971: the hints for a loadout's 0.7 keys go where the hints for
    // minimal.toml's legacy tables go. A refusal below carries them, so they
    // print before it, as a refused minimal.toml's hints print before its
    // error.
    let mut diagnostics = crate::FileDiagnostics::default();
    diagnostics.add_lines(&active.legacy_hints);
    let refuse = |error: anyhow::Error, diagnostics: &crate::FileDiagnostics| {
        crate::FileRefusal::with_lines(error, diagnostics)
    };
    // BOX-172: the gate read the mode before any loadout, so a loadout's
    // `loadout_mode` would do nothing. Refuse it, so its author learns.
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
    // BOX-206, BOX-207: a variable name that is not POSIX-shaped, a 0.7
    // key's included, is refused here as the expansion refuses it, so a
    // start with no minimal.toml refuses it too.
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
    // The project's hooks reach the daemon inside the uploaded mfile, so they
    // never pass through the staging above; the checks a staging pass would
    // have made are still worth making here, for the callers that ask.
    if hooks == HookPrep::Enforce {
        check_project_hooks(project, &mut diagnostics)?;
    }
    let hook_budget = activate_hook_budget(
        &active,
        project.as_utf8_path(),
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

// =========================================================================
// `minimal loadout list` — enumerate discovered loadouts.
// =========================================================================

/// Resolve the loadouts directory. Order of precedence:
/// `--dir` on the subcommand, then `--config-dir` via
/// [`resolve_minimal_config_dir`], then the platform default.
fn resolve_loadouts_dir(args: &LoadoutListArgs, global: &GlobalArgs) -> PathBuf {
    if let Some(dir) = &args.dir {
        return dir.clone();
    }
    resolve_minimal_config_dir(global).join("loadouts")
}

/// List loadouts discovered in the loadouts directory, in both
/// layouts (`<name>.toml` and `<name>/loadout.toml`). One row per
/// parseable loadout; ones that fail to load — a parse error, or a
/// name defined in both layouts at once — are reported on stderr and
/// make the command exit non-zero, leaving the table of valid
/// loadouts intact. Loadouts named in
/// `[loadouts].default_loadouts` in the client config are marked
/// with a leading `*`.
pub fn cmd_loadout_list(args: LoadoutListArgs, global: &GlobalArgs) -> Result<(), anyhow::Error> {
    let dir = resolve_loadouts_dir(&args, global);
    let entries = match boxes::client::disk::list_loadouts(&dir) {
        Ok(entries) => entries,
        // A missing directory is the fresh-install case: there are no
        // user loadouts yet, but the built-in `default` row below still
        // orients the user. Note where to add their own and continue.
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

    // Load `<config>/minimal/config.toml` to discover which
    // loadouts should be marked as defaults. Missing file → no
    // defaults; malformed file → error out so the user can see it.
    // Routes through `read_client_config` so this and `cmd_activate`
    // share one config-loading path.
    let defaults: std::collections::HashSet<String> = read_client_config(global)?
        .loadouts
        .default_loadouts
        .into_iter()
        .collect();

    // Warn about defaults that don't have a matching file — a
    // silent typo in `default_loadouts` would otherwise be
    // invisible until the user wondered why their loadout wasn't
    // active.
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

    // The built-in `default` loadout is always available, so it gets a
    // row unless the user has shadowed it with a `default` of their own.
    let show_builtin = !present.contains(BUILTIN_DEFAULT_NAME);

    // Partition discovered entries: parsed loadouts become table rows,
    // while parse failures go to stderr and force a non-zero exit so a
    // script running `loadout list` can detect a broken file. Keeping
    // failures out of the table also preserves the layout their
    // multi-line parse errors would otherwise corrupt.
    let mut rows: Vec<LoadoutRow> = Vec::with_capacity(entries.len());
    let mut failures = 0usize;
    for entry in &entries {
        match &entry.loadout {
            Ok(loadout) => rows.push(LoadoutRow::from_entry(entry, loadout, &defaults)),
            Err(e) => {
                // `LoadError`'s Display already names the file, so the
                // path is not repeated here.
                eprintln!("{e}");
                failures += 1;
            }
        }
    }
    if show_builtin {
        rows.push(LoadoutRow::builtin_default());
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
    if show_builtin {
        println!();
        println!("  default (built-in) applied when no loadouts are configured");
    }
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

/// One row of `loadout list` output. Kept as a struct rather than a
/// tuple so the marker / name / description / counts columns can be
/// widened independently at print time — mirrors the `DirRow` shape
/// used by `crate::dirs`.
struct LoadoutRow {
    marker: &'static str,
    name: String,
    desc: String,
    counts: String,
}

impl LoadoutRow {
    /// Build a row from a successfully parsed loadout. Parse failures
    /// never reach here — the caller reports them on stderr and keeps
    /// them out of the table (see [`cmd_loadout_list`]).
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
                "{} pkg / {} var / {} patch",
                loadout.packages().len(),
                loadout.vars().len(),
                loadout.patches().iter().count(),
            ),
        }
    }

    /// Row for the built-in `default` loadout. Its name column carries
    /// the `(built-in)` tag so the listing distinguishes it from a
    /// user file of the same stem.
    fn builtin_default() -> Self {
        let l = builtin_default_loadout();
        Self {
            marker: " ",
            name: format!("{BUILTIN_DEFAULT_NAME} (built-in)"),
            desc: l.description().unwrap_or("").to_string(),
            counts: format!(
                "{} pkg / {} var / {} patch",
                l.packages().len(),
                l.vars().len(),
                l.patches().iter().count(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // T136: `min loadout list` counts each variable of a loadout's one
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
        assert_eq!(row.counts, "0 pkg / 2 var / 0 patch");

        let builtin = LoadoutRow::builtin_default();
        assert_eq!(builtin.counts, "0 pkg / 3 var / 0 patch");
    }

    /// `HookPrep::StageOnly` leaves alone a project whose hooks the staging
    /// check would reject: `min task run` never refused one before the prep
    /// was shared, and it has no `--no-hooks` to get past a refusal.
    #[test]
    fn hook_prep_stage_only_keeps_task_runs_pre_shared_behaviour() {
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
            prepare(HookPrep::StageOnly).is_ok(),
            "task run keeps its pre-shared behaviour"
        );
    }

    /// The directory these tests pretend their hand-built loadouts were
    /// read from. Nothing here declares a `$LOADOUT_ROOT` patch source
    /// or an external hook script, so the path only has to be
    /// well-formed — it is never touched on disk.
    fn stub_loadouts_dir() -> paths::HostAbsPath {
        paths::HostAbsPath::try_new("/nonexistent/minimal/loadouts").unwrap()
    }

    /// `LoadoutSelection::from_flags` — full truth table.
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

    /// `resolve_active_loadouts` on `LoadoutSelection::None` returns
    /// an empty vec without touching the filesystem. Uses a bogus
    /// config-dir override so a stray disk read would surface as a
    /// panic-shaped failure.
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
        };
        let out = resolve_active_loadouts(LoadoutSelection::None, &cfg, &global)
            .expect("None → Ok(empty), no I/O");
        assert!(out.loadouts.is_empty());
        assert!(!out.builtin_default);
        assert_eq!(loadout_display_list(&out), "none");
    }

    /// `resolve_active_loadouts` errors when a `--loadout NAME`
    /// selection names a loadout that is on disk in neither layout,
    /// and the message names both places it looked — a user who
    /// mistyped needs to know where the file was expected.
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
        };
        let selection = LoadoutSelection::Cli(vec!["missing".to_string()]);
        let err = resolve_active_loadouts(selection, &cfg, &global)
            .expect_err("a missing --loadout must error");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("missing.toml"), "got: {rendered}");
        assert!(rendered.contains("missing/loadout.toml"), "got: {rendered}");
    }

    /// The `--loadout NAME` error names the underlying failure exactly
    /// once. `LoadError`'s Display already embeds its source, so the
    /// context chain must not re-render it (see the flatten in
    /// [`resolve_active_loadouts`]).
    ///
    /// Exercised through a malformed file rather than a missing one:
    /// absence is now [`LoadError::NotFound`], which has no source to
    /// double, so it could not catch a regression here.
    ///
    /// [`LoadError::NotFound`]: boxes::client::disk::LoadError::NotFound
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
        };
        let selection = LoadoutSelection::Cli(vec!["broken".to_string()]);
        let err = resolve_active_loadouts(selection, &cfg, &global)
            .expect_err("a malformed --loadout file must error");
        let rendered = format!("{err:#}");
        // The parse-error text belongs to `toml`, so derive it from the
        // same failing parse and assert it appears once, not twice.
        let needle = toml::from_str::<boxes::core::loadout::LoadoutFile>(malformed)
            .expect_err("the fixture must not parse")
            .to_string();
        assert_eq!(
            rendered.matches(&needle).count(),
            1,
            "parse error should appear once in `{rendered}`",
        );
    }

    /// A `--loadout` value is validated as a name before it is joined
    /// into a path. Without that, `../../evil` would be interpolated
    /// straight into a filename and read an arbitrary `.toml` off
    /// disk — the stem check downstream does not catch it, because
    /// `file_stem("../../evil.toml")` is just `evil`.
    #[test]
    fn resolve_active_loadouts_rejects_a_traversing_name() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("minimal/loadouts")).unwrap();
        // Plant the file the traversal would have reached, so the test
        // fails loudly if the name ever gets through.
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

    /// A loadout that declares a session transition script contributes
    /// it, alongside its other items.
    ///
    /// This inverts what the test asserted while hooks were gated off:
    /// the hook used to be stripped unconditionally before composition,
    /// and now rides the contribution unless `--no-hooks` is given (see
    /// [`no_hooks_strips_loadout_hooks_from_the_contribution`] for the
    /// opt-out direction).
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
        // Sanity: the hook really is present on the loadout we feed in.
        assert_eq!(loadout.lifecycle_hooks().len(), 1);

        let (wire, _policy) = compose_user_contribution(
            ActiveLoadouts {
                loadouts: vec![loadout],
                loadouts_dir: stub_loadouts_dir(),
                builtin_default: false,
                legacy_hints: Vec::new(),
            },
            boxes::core::policy::UserPolicy::empty(),
            boxes::core::compose::ComposeOptions::default(),
            true,
        )
        .expect("composition succeeds with the declared hook");

        // The declared hook rides the contribution...
        assert_eq!(
            wire.lifecycle_hooks.len(),
            1,
            "declared lifecycle hook must reach the contribution"
        );
        // ...while the loadout's other items compose normally.
        assert_eq!(wire.requested_packages.len(), 1);
        assert_eq!(wire.vars.len(), 1);
        // The orientation rides as a first-class field, never a var.
        assert_eq!(wire.orientation.loadouts_display, "dev");
    }

    /// A loadout `on_activate` declaring more than the base oneshot RPC
    /// timeout yields a finalize budget equal to its declared timeout, so
    /// the `FinalizeSession` deadline (base + budget) clears the point at
    /// which such a hook was previously cut off. `--no-hooks` zeroes it.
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
            builtin_default: false,
            legacy_hints: Vec::new(),
        };
        // A tempdir with no minimal.toml: the project side contributes
        // nothing, isolating the loadout hook's declared timeout.
        let tmp = tempfile::tempdir().unwrap();
        let root = camino::Utf8Path::from_path(tmp.path()).unwrap();

        assert_eq!(
            activate_hook_budget(&active, root, true, &mut Default::default()),
            Duration::from_secs(90),
        );
        assert_eq!(
            activate_hook_budget(&active, root, false, &mut Default::default()),
            Duration::ZERO,
            "--no-hooks contributes no budget",
        );
    }

    /// The built-in `default` loadout parses (guarding the `expect` in
    /// [`builtin_default_loadout`]) and has the shape the banner
    /// feature promises: no packages, no lifecycle hooks, and the three
    /// MOTD/prompt vars — no task or run-target lines.
    // BOX-205: the built-in default loadout sets its variables in
    // `[env_vars]`, so the expansion has nothing to refuse and a fresh
    // install's box still gets the orientation banner.
    #[test]
    fn builtin_default_loadout_sets_env_vars() {
        let table: toml::Table = toml::from_str(BUILTIN_DEFAULT_TOML).expect("parses");
        assert!(table.contains_key("env_vars"), "{table:?}");
        assert!(!table.contains_key("vars") && !table.contains_key("vars_lenient"));
        let l = builtin_default_loadout();
        assert_eq!(l.retired_var_keys().count(), 0);
        let names: Vec<&str> = l.vars().keys().map(AsRef::as_ref).collect();
        assert_eq!(names, ["MINIMAL_MOTD", "PROMPT_COMMAND", "PS1"]);
        // The layer the expansion takes carries the banner, and passes.
        let layer = crate::loadout_layer(&l, None).expect("the layer");
        mfile::expand::check_loadout_vars(&layer).expect("nothing to refuse");
        let vars = layer.table["env_vars"].as_table().expect("a table");
        assert!(vars.contains_key("MINIMAL_MOTD") && vars.contains_key("PROMPT_COMMAND"));
    }

    #[test]
    fn builtin_default_loadout_has_banner_shape() {
        let l = builtin_default_loadout();
        assert_eq!(l.name().as_ref(), BUILTIN_DEFAULT_NAME);
        assert!(
            l.packages().is_empty(),
            "built-in default contributes no packages"
        );
        assert!(l.lifecycle_hooks().is_empty());
        assert!(l.patches().is_empty());

        let vars: Vec<String> = l.all_vars().map(|(n, _)| n.as_str().to_owned()).collect();
        assert_eq!(vars.len(), 3);
        assert!(vars.iter().any(|n| n == "PROMPT_COMMAND"));
        assert!(vars.iter().any(|n| n == "MINIMAL_MOTD"));
        assert!(vars.iter().any(|n| n == "PS1"));

        // The MOTD carries the orientation lines as a static template:
        // the dynamic parts are `${MINIMAL_*:-fallback}` interpolations
        // the shell resolves at print time (the mark and the `min add`
        // pointers stay verbatim).
        let motd = l
            .all_vars()
            .find(|(n, _)| n.as_str() == "MINIMAL_MOTD")
            .map(|(_, v)| match v {
                boxes::core::primitives::VarValue::Specified { value } => value.clone(),
                other => panic!("MINIMAL_MOTD must be a literal value, got {other:?}"),
            })
            .expect("MINIMAL_MOTD present");
        assert!(motd.contains("████"), "the mark stays");
        assert!(motd.contains("min add --box"), "the pointers stay");
        assert!(motd.contains("${MINIMAL_SESSION_NAME:-"));
        assert!(motd.contains("${MINIMAL_LOADOUTS:-"));
        // The blueprint clause tests the session workspace itself at
        // print time — both mfile layouts — never a client-probed var.
        assert!(motd.contains("[ -f /workbench/minimal.toml ]"));
        assert!(motd.contains("[ -f /workbench/.minimal/minimal.toml ]"));
        assert!(
            !motd.contains("MINIMAL_BLUEPRINT"),
            "blueprint is a session-filesystem fact, not an env var"
        );
        assert!(motd.contains("detach: %s"));
        assert!(motd.contains("${MINIMAL_DETACH_HINT:-ctrl-] then d}"));
        assert!(motd.contains("min init"));
    }

    /// The display list interpolated into the banner: comma-joined names
    /// for user loadouts, `none` for an empty set (the built-in and
    /// shadow cases are asserted in the resolution tests above).
    #[test]
    fn loadout_display_list_joins_names() {
        let mk = |name: &str| -> boxes::core::loadout::Loadout {
            toml::from_str(&format!("name = \"{name}\"\n")).expect("loadout parses")
        };
        let active = ActiveLoadouts {
            loadouts: vec![mk("helix"), mk("fish")],
            loadouts_dir: stub_loadouts_dir(),
            builtin_default: false,
            legacy_hints: Vec::new(),
        };
        assert_eq!(loadout_display_list(&active), "helix, fish");
    }

    /// The composed contribution carries the loadout display list as a
    /// first-class orientation field — never a var, so user vars and
    /// user policy cannot collide with it. (No blueprint field either:
    /// that is a session-filesystem fact the banner templates test
    /// in-shell at print time.)
    #[test]
    fn compose_carries_orientation_as_field_not_var() {
        let (wire, _policy) = compose_user_contribution(
            ActiveLoadouts {
                loadouts: Vec::new(),
                loadouts_dir: stub_loadouts_dir(),
                builtin_default: true,
                legacy_hints: Vec::new(),
            },
            boxes::core::policy::UserPolicy::empty(),
            boxes::core::compose::ComposeOptions::default(),
            true,
        )
        .expect("empty composition succeeds");
        assert_eq!(wire.orientation.loadouts_display, "default (built-in)");
        assert!(
            wire.vars.iter().all(|v| v.var.name != "MINIMAL_LOADOUTS"),
            "orientation must not ride the var lane"
        );
    }

    /// Zero-config resolution — no flags, empty `default_loadouts`, no
    /// user `default.toml` — falls back to the built-in `default`
    /// loadout instead of returning an empty vec.
    #[test]
    fn resolve_active_loadouts_defaults_falls_back_to_builtin() {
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
        };
        let out = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global)
            .expect("built-in fallback resolves");
        assert_eq!(out.loadouts.len(), 1);
        assert_eq!(out.loadouts[0].name().as_ref(), BUILTIN_DEFAULT_NAME);
        assert!(out.loadouts[0].packages().is_empty());
        assert!(out.builtin_default);
        assert_eq!(loadout_display_list(&out), "default (built-in)");
    }

    /// A user `default.toml` on disk shadows the built-in: zero-config
    /// resolution loads the user's file instead of the built-in.
    #[test]
    fn resolve_active_loadouts_user_default_shadows_builtin() {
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
        };
        let out = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global)
            .expect("user default resolves");
        assert_eq!(out.loadouts.len(), 1);
        assert_eq!(out.loadouts[0].description(), Some("user override"));
        // A user shadow is NOT the built-in — the banner's loadout list
        // must not tag it `(built-in)`.
        assert!(!out.builtin_default);
        assert_eq!(loadout_display_list(&out), "default");
    }

    /// A `--loadout NAME` resolves the directory layout,
    /// `<loadouts>/<name>/loadout.toml`, exactly as it resolves the
    /// flat file — same name, same contents, and the same
    /// `loadouts_dir` anchor, which is what makes `$LOADOUT_ROOT` and
    /// the loadout's hook scripts land in `<loadouts>/<name>/` either
    /// way.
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

    /// One name in both layouts is refused rather than resolved by
    /// precedence, and the error names both files.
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

    /// A user `default/loadout.toml` shadows the built-in just as
    /// `default.toml` does — the zero-config probe looks in both
    /// layouts.
    #[test]
    fn resolve_active_loadouts_directory_default_shadows_builtin() {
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
        };
        let out = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global)
            .expect("user default resolves");
        assert_eq!(out.loadouts.len(), 1);
        assert_eq!(out.loadouts[0].description(), Some("user override"));
        assert!(!out.builtin_default);
        assert_eq!(loadout_display_list(&out), "default");
    }

    /// The zero-config probe reports a `default` that is present but
    /// unusable, instead of reading the failure as absence and
    /// silently substituting the built-in — which would leave the user
    /// wondering why their file had no effect.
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
        };
        assert!(
            resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global).is_err(),
            "a malformed user `default` must be reported, not fall back",
        );
    }

    /// Every resolution carries the loadouts directory it read from,
    /// and that directory follows `--config-dir` — this is what makes
    /// `$LOADOUT_ROOT` (and a loadout's hook scripts) resolve against
    /// the files that are actually in play, not a platform default.
    ///
    /// Asserted across all three exits: the `--no-loadouts`
    /// short-circuit, the zero-config built-in fallback, and a real
    /// file read from disk.
    #[test]
    fn resolve_active_loadouts_carries_the_effective_loadouts_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("minimal/loadouts");
        std::fs::create_dir_all(&loadouts).unwrap();
        let expected = paths::HostAbsPath::try_new(
            camino::Utf8PathBuf::from_path_buf(loadouts.clone()).unwrap(),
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
        };

        let none = resolve_active_loadouts(LoadoutSelection::None, &cfg, &global).unwrap();
        assert_eq!(none.loadouts_dir, expected, "--no-loadouts");

        let builtin = resolve_active_loadouts(LoadoutSelection::Defaults, &cfg, &global).unwrap();
        assert!(builtin.builtin_default);
        assert_eq!(builtin.loadouts_dir, expected, "built-in fallback");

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

    /// A relative `--config-dir` still resolves: it is anchored at the
    /// working directory, the way every other consumer of the flag
    /// reads it.
    ///
    /// Regression guard. `$LOADOUT_ROOT` needs an absolute anchor, but
    /// that requirement must not leak back onto the flag — a run with
    /// no loadouts at all (or none using the reference) has no business
    /// failing because the config dir was spelled relatively.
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
        };
        let out = resolve_active_loadouts(LoadoutSelection::None, &cfg, &global)
            .expect("a relative --config-dir must still resolve");
        let cwd = camino::Utf8PathBuf::from_path_buf(std::env::current_dir().unwrap()).unwrap();
        assert_eq!(
            out.loadouts_dir.as_utf8_path(),
            cwd.join("rel-cfg/minimal/loadouts"),
        );
    }

    /// The built-in listing row carries the `(built-in)` tag and a
    /// zero-package contributes cell.
    #[test]
    fn builtin_default_row_is_tagged_and_packageless() {
        let row = LoadoutRow::builtin_default();
        assert_eq!(row.name, format!("{BUILTIN_DEFAULT_NAME} (built-in)"));
        assert_eq!(row.marker, " ");
        assert!(row.counts.starts_with("0 pkg"), "got: {}", row.counts);
    }

    /// A malformed loadout file makes `cmd_loadout_list` exit non-zero
    /// instead of silently returning `Ok`, so a script can detect the
    /// broken file. The parse error is surfaced on stderr, not folded
    /// into the table.
    #[test]
    fn cmd_loadout_list_errors_on_malformed_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let loadouts = tmp.path().join("loadouts");
        std::fs::create_dir_all(&loadouts).unwrap();
        // Valid TOML, wrong schema: `packages` is a list → parse failure.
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
        };
        assert!(cmd_loadout_list(args, &global).is_err());
    }

    /// A name defined in both layouts is a listing failure, exactly as
    /// a malformed file is: reported on stderr and a non-zero exit,
    /// with the valid loadouts beside it still listed.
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
        };
        assert!(cmd_loadout_list(args, &global).is_err());
    }

    /// The listing shows both layouts, and a `<name>/` directory that
    /// holds no `loadout.toml` is not one of them — it is the asset
    /// directory beside a flat `<name>.toml`, and listing it would
    /// invent a loadout that does not exist.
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
        // Assets beside `flat.toml`: a directory, but not a loadout.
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
        };
        assert!(cmd_loadout_list(args, &global).is_ok());
    }

    /// A loadout carrying a hook contributes it when hooks are on and
    /// contributes nothing when `--no-hooks` turns them off.
    ///
    /// The off case is the one that matters: the hook must be absent
    /// from the *wire contribution*, not merely skipped at run time, so
    /// that a hook the user opted out of is never shipped to the daemon
    /// and never has a script staged for it.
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
                builtin_default: false,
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
