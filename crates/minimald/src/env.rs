//! A session-owned runtime environment.
//!
//! [`Env`] is the minimald-specific counterpart to [`mctx::Env`]. The crucial
//! difference is ownership: this `Env` *owns* the [`mctx::Context`] and
//! [`graph::Graph`] (they are moved into the in-sandbox command actor) instead
//! of borrowing them like `mctx::Env<'a>` does. That makes it `Send + 'static`,
//! so the long-lived session host can hold it directly — no self-referential
//! lifetimes, no leaking the context/graph to fabricate `'static` borrows.
//!
//! ## The in-sandbox `min` command channel
//!
//! Packages, tasks and checks can be driven from *inside* a running session via
//! the `min` helper, which talks to `/run/minenv_sock`. [`sandbox`]'s listener
//! is synchronous — a blocking `accept()` loop on its own OS thread — which is
//! why the equivalent handler in `mctx` has to spin up a fresh tokio runtime per
//! command. Here we bridge that synchronous world to the daemon's async runtime
//! with an actor:
//!
//! - [`BridgeChannel`] is the trivial synchronous [`sandbox::Channel`]. For each
//!   request it clones the connection and forwards it (with the request line)
//!   down an mpsc to the actor, then returns immediately.
//! - [`BoxChannel`] is the actor: it owns the context and graph and processes
//!   requests one at a time on the runtime, so every handler is a plain
//!   `async fn` that `.await`s — no nested runtimes, no sync/async bridge writers.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::Permissions;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;

use crate::traced::spawn_blocking;
use camino::{Utf8Path, Utf8PathBuf};
use graph::{BuildSpecRef, Graph, SetupForPackages, Transitives};
use mctx::{AddDepMode, Context, Error};
use mfile::{EnvAttachments, EnvVarValue};
use op::Runnable;
use ot::OpTracker;
use paths::{DaemonAbsPath, DaemonRelPath, SandboxAbsPath};
use sandbox::config::{ClassifierLeaf, Config, SandboxMapped};
use sandbox::{Container, Sandbox};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// The min helper script installed at `/usr/bin/min` inside the sandbox.
const MIN_SCRIPT: &str = include_str!("env_min_helper.sh");

/// Marks a hook file as ours, so a rootfs that already carries one (zsh's
/// global rc is a file its own package may ship) is appended to once rather
/// than repeatedly.
const ATTACH_ENV_HOOK_MARKER: &str = "minimal: per-attach environment";

/// Directory and file name of the bash rc the session shell is started with
/// (`--rcfile`). Not a shell-owned integration point like the others — this
/// build of bash has no `/etc/bash.bashrc` — so the daemon names it on the
/// shell's own argv; see [`install_attach_env_hooks`]. Because it is the
/// *only* file a session bash reads, it does both jobs the other shells split
/// between a system rc and a user one: the attach-env hook, then the user's
/// own startup file ([`ATTACH_ENV_BASH_USER_RC`]).
const ATTACH_ENV_BASH_RC_DIR: &str = "usr/share/minimal";
const ATTACH_ENV_BASH_RC_NAME: &str = "attach-env.bash";

/// In-sandbox absolute path of that rc, for the shell's argv.
///
/// Read only by the real launcher (`cfg(not(test))`); the mock launcher runs
/// its own program, so tolerate it being unread under `test`.
#[cfg_attr(test, allow(dead_code))]
pub(crate) const ATTACH_ENV_BASH_RC: &str =
    constcat::concat!("/", ATTACH_ENV_BASH_RC_DIR, "/", ATTACH_ENV_BASH_RC_NAME);

/// File name of the POSIX fallback, installed beside the bash rc.
const ATTACH_ENV_POSIX_NAME: &str = "attach-env-posix.sh";

/// In-sandbox absolute path of the POSIX fallback, named by `$ENV`.
///
/// `$ENV` is the one hook POSIX defines: an interactive shell expands it and
/// sources that file at startup. dash, the BusyBox and BSD ashes, ksh, and
/// mksh all honour it (bash only in POSIX mode, which is why bash has its own
/// rc instead).
///
/// It buys startup, not refresh: POSIX has no per-prompt or per-command hook,
/// and none can be synthesized — `PS1` expansion cannot mutate the shell's own
/// environment, since a command substitution runs in a subshell and
/// `${var:=word}` assigns only when the variable is unset. So a POSIX shell
/// gets the terminal that was current when it started, and a long-lived one
/// re-syncs by sourcing `$MINIMAL_ATTACH_ENV` itself. Documented in
/// `docs/reference/loadouts.md`.
pub(crate) const ATTACH_ENV_POSIX: &str =
    constcat::concat!("/", ATTACH_ENV_BASH_RC_DIR, "/", ATTACH_ENV_POSIX_NAME);

/// POSIX shells: no function, no hook, no trap — just read the published
/// file, if it is there. Sourced once, at shell startup, via `$ENV`.
///
/// Deliberately silent and side-effect free: `$ENV` is read by every
/// interactive POSIX shell in the session (and by some ksh builds for
/// non-interactive ones too), so anything that printed or failed here would
/// surface in places that have nothing to do with a terminal.
const ATTACH_ENV_HOOK_POSIX: &str = constcat::concat!(
    "# ",
    ATTACH_ENV_HOOK_MARKER,
    "\n[ -r ",
    crate::box_runtime::ATTACH_ENV_SH,
    " ] && . ",
    crate::box_runtime::ATTACH_ENV_SH,
    "\n: \n",
);

/// bash: a `DEBUG` trap rather than `PROMPT_COMMAND`.
///
/// `PROMPT_COMMAND` is an environment variable, so a composed one replaces
/// ours and the MOTD recipe this project documented for years ends in
/// `unset PROMPT_COMMAND` — either would silently stop the refresh. A trap is
/// shell state, not environment, so nothing a loadout sets can reach it.
const ATTACH_ENV_HOOK_BASH: &str = constcat::concat!(
    "# ",
    ATTACH_ENV_HOOK_MARKER,
    "\n__minimal_attach_env() {\n    [ -r ",
    crate::box_runtime::ATTACH_ENV_SH,
    " ] && . ",
    crate::box_runtime::ATTACH_ENV_SH,
    "\n    return 0\n}\ntrap '__minimal_attach_env' DEBUG\n",
);

/// The second half of the bash rc: the user's own startup file.
///
/// A session bash is started `--noprofile --rcfile <this file>`, so this is
/// the only place a `~/.bashrc` attached into the session home can be reached
/// from. Without it bash is the one shell whose startup file a loadout attachment
/// cannot reach — zsh, fish, and nushell all read theirs out of the session
/// home, which is where attachments land, on their own.
///
/// Sourced *after* the hook above, which is the ordering every other shell
/// gets from its own vendor integration point (`/etc/zsh/zshrc` runs before
/// `~/.zshrc`, `vendor_conf.d` before `config.fish`): the refresh is in place
/// before anything a loadout wrote can run, and a `DEBUG` trap set by the
/// user's file is free to take over from there.
///
/// `~/.bashrc` and nothing else, because that is the file bash itself would
/// have read here. The session shell is an interactive *non-login* bash —
/// no `-l`, and an `argv[0]` of `/usr/bin/bash` with no leading `-`, which
/// are the only two ways bash becomes a login shell — and `~/.bashrc` is
/// what such a shell reads. `--rcfile` displaced it; this puts it back.
///
/// The login chain (`~/.bash_profile`, `~/.bash_login`, `~/.profile`) is
/// deliberately NOT read. bash consults those only for a login shell, and it
/// would consult exactly one of them; a shell that reports `shopt
/// login_shell` as off has no business running files whose whole purpose is
/// once-per-login setup (agent startup, unguarded `PATH` prepends). A
/// dotfiles tree that keeps its bash setup in `~/.bash_profile` reaches this
/// shell by naming the attachment `dest = ".bashrc"` — the destination is the
/// user's to choose, unlike the layout of a real home directory.
const ATTACH_ENV_BASH_USER_RC: &str = r#"# minimal: user startup file
if [ -n "${HOME:-}" ] && [ -r "$HOME/.bashrc" ]; then
    . "$HOME/.bashrc"
fi
"#;

/// The whole bash rc: the attach-env hook, then the user's startup file.
const ATTACH_ENV_BASH_RC_BODY: &str =
    constcat::concat!(ATTACH_ENV_HOOK_BASH, ATTACH_ENV_BASH_USER_RC);

/// zsh: `precmd`, its per-prompt hook. Installed into the global rc, so it
/// runs before any user `~/.zshrc`, which cannot unset a hook it never saw.
const ATTACH_ENV_HOOK_ZSH: &str = constcat::concat!(
    "# ",
    ATTACH_ENV_HOOK_MARKER,
    "\nautoload -Uz add-zsh-hook\n__minimal_attach_env() {\n    [ -r ",
    crate::box_runtime::ATTACH_ENV_SH,
    " ] && . ",
    crate::box_runtime::ATTACH_ENV_SH,
    "\n}\nadd-zsh-hook precmd __minimal_attach_env\nadd-zsh-hook preexec __minimal_attach_env\n",
);

/// fish: its own syntax, from `vendor_conf.d` — the directory fish reserves
/// for exactly this kind of integration.
const ATTACH_ENV_HOOK_FISH: &str = constcat::concat!(
    "# ",
    ATTACH_ENV_HOOK_MARKER,
    "\nfunction __minimal_attach_env --on-event fish_prompt\n    test -r ",
    crate::box_runtime::ATTACH_ENV_FISH,
    "\n    and source ",
    crate::box_runtime::ATTACH_ENV_FISH,
    "\nend\nfunction __minimal_attach_env_preexec --on-event fish_preexec\n    test -r ",
    crate::box_runtime::ATTACH_ENV_FISH,
    "\n    and source ",
    crate::box_runtime::ATTACH_ENV_FISH,
    "\nend\n",
);

/// nushell: the JSON form, from a vendor autoload dir. Nu cannot `source` a
/// path it does not know at parse time, and a literal path that is missing is
/// a parse error rather than a skipped file, so it reads data instead.
const ATTACH_ENV_HOOK_NU: &str = constcat::concat!(
    "# ",
    ATTACH_ENV_HOOK_MARKER,
    "\n$env.config.hooks.pre_prompt ++= [{||\n    let p = \"",
    crate::box_runtime::ATTACH_ENV_JSON,
    "\"\n    if ($p | path exists) { load-env (open $p) }\n}]\n$env.config.hooks.pre_execution ++= [{||\n    let p = \"",
    crate::box_runtime::ATTACH_ENV_JSON,
    "\"\n    if ($p | path exists) { load-env (open $p) }\n}]\n",
);

/// Where the session's workspace appears *inside* the sandbox. The daemon sees
/// the same directory at [`BoxChannel::working`], so this is the prefix
/// that translates a path typed in the sandbox into one the daemon can write.
pub(crate) const WORKSPACE_ROOT: &str = constcat::concat!("/", sandbox::SESSION_DEFAULT_WD);

/// Where the session's home directory appears inside the sandbox, backed by
/// [`BoxChannel::home`]. The second of the two directories a sandbox path
/// can name on the daemon's side.
pub(crate) const HOME_ROOT: &str = constcat::concat!("/", sandbox::SESSION_HOME);

/// The file name of the per-box identity socket that a host with an
/// identity plane puts in a box. No host this daemon runs on has an
/// identity plane, so the daemon puts no file of this name in any box
/// (BOX-140). Only the tests that check the box for it read the name.
#[cfg(test)]
pub(crate) const IDENTITY_SOCKET_NAME: &str = "identity.sock";

/// The first file named [`IDENTITY_SOCKET_NAME`] under any of `roots`, or
/// `None` when no root holds one. A root that does not exist holds none.
/// Symbolic links are not followed.
#[cfg(test)]
pub(crate) fn find_identity_socket(roots: &[&Path]) -> Option<PathBuf> {
    let mut pending: Vec<PathBuf> = roots.iter().map(|root| root.to_path_buf()).collect();
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_name() == IDENTITY_SOCKET_NAME {
                return Some(path);
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(path);
            }
        }
    }
    None
}

/// The parameters used to construct an [`Env`].
///
/// Built with [`EnvArgs::new`] plus the `with_*` setters. `state_base_dir` is the
/// host directory backing the session's `/state`; the caller is responsible for
/// its lifetime (e.g. a persistent state dir or a `TempDir` handed to
/// [`Env::with_temp_dirs`]).
#[derive(Debug, Clone)]
pub struct EnvArgs {
    name: String,
    username: Option<String>,

    cwd: DaemonAbsPath,
    home: DaemonAbsPath,
    state_base_dir: DaemonAbsPath,

    packages: Vec<String>,
    /// The `attachment` table of the task the box runs as its first process,
    /// with the task's name, mounted over the box's home and tree.
    attachments: Option<(String, EnvAttachments)>,
    env_vars: Option<BTreeMap<String, EnvVarValue>>,
    ot: Option<OpTracker>,
    network: sandbox::NetPlan,
    /// Weak handle to the owning session actor, wired into the command channel
    /// so in-sandbox `min` commands can drive session side-ops (e.g. builds).
    /// Every session env has one — this `Env` is always session-scoped.
    session: crate::box_actor::WeakBoxHandle,
    /// The owning session's id, for the helper channel's request spans
    /// (`session.id`), beside the box id: host-side facts about who is
    /// asking, never read from the request.
    session_id: Option<boxes::SessionId>,
    /// When true (default), [`Env::build`] consumes package
    /// [`SetupForPackages`] output for `env_vars`/`fs_mappings`.
    /// When false, the caller supplies both via `env_vars` /
    /// `attachments` and `state_dirs` is derived from resolved values
    /// shaped `/state/<prefix>`.
    ///
    /// [`SetupForPackages`]: graph::SetupForPackages
    include_package_attr_wiring: bool,

    /// The box's classifier leaf (NET-079): the cgroup its egress verdict is
    /// decided on, and the one every process of the box is placed in.
    /// `None` on a host that places no box — the tree the privileged step
    /// installs is absent — whose environments launch exactly as they did
    /// before the classifier existed, never refused on that ground.
    classifier_leaf: Option<ClassifierLeaf>,

    /// The box's id slot under the box launcher, held from before the
    /// build. `None` leaves the box without one.
    id_slot: Option<sandbox::config::IdSlot>,

    /// The CAs, each PEM-encoded, that [`Env::build`] adds to the box's own
    /// trust store (BEP-011): the spec's `trusted_cas`, then its
    /// `infrastructure_cas`. Empty for a box that trusts no added CA: its
    /// trust store is the packages' own.
    trust_cas: Vec<String>,
}

impl EnvArgs {
    /// Creates args for an environment named `name`, with working directory
    /// `cwd` and `/state` backed by `state_base_dir`. `session` is a weak
    /// handle to the owning session actor.
    pub fn new(
        name: impl Into<String>,
        cwd: impl Into<DaemonAbsPath>,
        home: impl Into<DaemonAbsPath>,
        state_base_dir: impl Into<DaemonAbsPath>,
        session: crate::box_actor::WeakBoxHandle,
    ) -> Self {
        Self {
            name: name.into(),
            username: None,
            cwd: cwd.into(),
            home: home.into(),
            state_base_dir: state_base_dir.into(),
            packages: Vec::new(),
            attachments: None,
            env_vars: None,
            ot: None,
            network: sandbox::NetPlan::host(),
            session,
            session_id: None,
            include_package_attr_wiring: true,
            classifier_leaf: None,
            id_slot: None,
            trust_cas: Vec::new(),
        }
    }

    /// Names the owning session, so every helper request the box sends is
    /// served in a span that carries `session.id` (the host's knowledge of
    /// the asker, beside `box.id`).
    #[must_use]
    pub fn with_session_id(mut self, session_id: boxes::SessionId) -> Self {
        self.session_id = Some(session_id);
        self
    }

    /// Opts out of consuming `env_vars` / `fs_mappings` from
    /// `SetupForPackages`. Callers on this path must funnel package
    /// contributions through `.with_resolved_env_vars` /
    /// `.with_attachments` themselves.
    #[must_use]
    pub fn without_package_attr_wiring(mut self) -> Self {
        self.include_package_attr_wiring = false;
        self
    }

    /// Sets the packages (by name) that should be available in the environment.
    #[must_use]
    pub fn with_packages<I, S>(mut self, packages: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.packages = packages.into_iter().map(Into::into).collect();
        self
    }

    /// Mounts the own `attachment` table of task `task`, the box's first
    /// process, in the session layout: `~/` is the box's home, as when the
    /// daemon ran the task in its own sandbox (`mctx::session_attachment_mappings`).
    /// The caller refuses an entry that is not under `~/` first
    /// (`crate::task_attachments::refuse_attachments_outside_home`).
    #[must_use]
    pub fn with_attachments(
        mut self,
        task: impl Into<String>,
        attachments: EnvAttachments,
    ) -> Self {
        self.attachments = Some((task.into(), attachments));
        self
    }

    /// Sets environment variables to apply on top of the package-derived ones.
    #[must_use]
    pub fn with_env_vars(mut self, env_vars: BTreeMap<String, EnvVarValue>) -> Self {
        self.env_vars = Some(env_vars);
        self
    }

    /// Set environment variables from already-resolved values,
    /// wrapping each as [`EnvVarValue::Value`]. Ergonomic shortcut
    /// over `.with_env_vars` for callers with post-gate values.
    #[must_use]
    pub fn with_resolved_env_vars(mut self, env_vars: HashMap<String, String>) -> Self {
        self.env_vars = Some(
            env_vars
                .into_iter()
                .map(|(k, v)| (k, EnvVarValue::Value(v)))
                .collect(),
        );
        self
    }

    /// Sets the operation tracker propagated to downstream operations.
    #[must_use]
    pub fn with_op_tracker(mut self, ot: OpTracker) -> Self {
        self.ot = Some(ot);
        self
    }

    /// Sets the username.
    #[must_use]
    pub fn with_username(mut self, username: String) -> Self {
        self.username = Some(username);
        self
    }

    /// Sets what the session sandbox's network looks like when no provider
    /// decides it — a plan, because that is what the sandbox layer acts on.
    #[must_use]
    pub fn with_network(mut self, plan: sandbox::NetPlan) -> Self {
        self.network = plan;
        self
    }

    /// Places this environment's box in `leaf`, its own classifier leaf
    /// (NET-079) — the cgroup its egress verdict is decided on and the one
    /// every process of the box is placed in. The leaf must already exist:
    /// the launcher creates it before the spawn.
    #[must_use]
    pub fn with_classifier_leaf(mut self, leaf: ClassifierLeaf) -> Self {
        self.classifier_leaf = Some(leaf);
        self
    }

    /// Gives this environment's box the id slot `slot`, for the box
    /// launcher to give it the slot's range of ids where it needs one.
    #[must_use]
    pub fn with_id_slot(mut self, slot: sandbox::config::IdSlot) -> Self {
        self.id_slot = Some(slot);
        self
    }

    /// Adds the CAs `pems`, each PEM-encoded, to the box's trust store
    /// (BEP-011), as [`crate::trust_store`] writes them: the box's own copy
    /// of the CA bundle, a file of their own, and the hashed certificate
    /// directory.
    #[must_use]
    pub fn with_trust_cas(mut self, pems: Vec<String>) -> Self {
        self.trust_cas = pems;
        self
    }
}

/// A fully-owned, session-scoped runtime environment.
///
/// Owns the sandbox and the command-channel actor (which in turn owns the
/// context and graph), so the whole environment can be moved and held for the
/// life of a session. Dropping it tears down the actor and the sandbox (and
/// thus the sandbox's backing files).
pub struct Env {
    sandbox: Sandbox<BridgeChannel>,
    /// The working directory commands in this session start in, resolved from
    /// the sandbox config once at build time. Fixed for the sandbox's lifetime,
    /// so resolving it here keeps the [`command_environment`] accessor total.
    ///
    /// [`command_environment`]: Self::command_environment
    command_cwd: String,
    /// The command-channel actor task. `Some` until [`Drop`] aborts it.
    actor: Option<JoinHandle<()>>,
    /// Variables the channel actor has added since launch; see
    /// [`BoxChannel::runtime_env`].
    runtime_env: RuntimeEnv,
    /// Extra directories kept alive for the environment's lifetime (e.g. a
    /// temporary `/state` directory). Dropped after the sandbox.
    _temp_dirs: Vec<TempDir>,
}

/// Environment variables a *running* session has acquired, on top of the ones
/// it was launched with. Usually happens due to `min add`.
///
/// Shared between [`Env`] and the [`BoxChannel`] actor that learns of them.
#[derive(Clone, Default)]
pub(crate) struct RuntimeEnv(Arc<Mutex<BTreeMap<String, String>>>);

impl RuntimeEnv {
    /// Records a variable the session has just acquired. Last write wins, as it
    /// does in the shell, where a later `export` overrides an earlier one.
    fn record(&self, key: &str, value: &str) {
        self.0
            .lock()
            .expect("runtime env lock is never held across a panic")
            .insert(key.to_string(), value.to_string());
    }

    /// Everything recorded so far.
    fn snapshot(&self) -> BTreeMap<String, String> {
        self.0
            .lock()
            .expect("runtime env lock is never held across a panic")
            .clone()
    }
}

/// Derive the composition-path state-dir set by picking up any
/// resolved env-var value shaped `/state/<single-component>`.
/// Multi-component and empty prefixes are dropped — they can't be
/// distinguished from coincidental `/state/`-prefixed values.
fn state_dirs_from_env_vars(env_vars: &BTreeMap<String, String>) -> BTreeSet<String> {
    env_vars
        .values()
        .filter_map(|v| v.strip_prefix("/state/"))
        .filter(|p| mfile::File::validate_state_component(p).is_ok())
        .map(str::to_owned)
        .collect()
}

/// Looks up a session package by name in `graph`.
///
/// The lookup [`Env::build`] uses at launch. Session activation's finalize
/// check judges the same names against the same graph's names, and both
/// word an unknown name through [`unknown_package`].
pub(crate) fn session_package(graph: &Graph, name: &str) -> std::io::Result<BuildSpecRef> {
    graph
        .by_name(name)
        .copied()
        .ok_or_else(|| unknown_package(name))
}

/// The error for a session package `name` the graph does not declare,
/// shared by the launch ([`session_package`]) and the finalize check, so
/// both report an unknown name in the same words.
pub(crate) fn unknown_package(name: &str) -> std::io::Error {
    std::io::Error::other(format!("no such package: {name}"))
}

/// Makes `packages` and the `min` helper's dependencies (`bash`, `socat`) the
/// graph's top levels, as a box's environment needs them.
fn set_box_top_levels(graph: &mut Graph, packages: &[String]) -> std::io::Result<()> {
    graph.top_levels = packages
        .iter()
        .map(|n| session_package(graph, n))
        .collect::<Result<_, _>>()?;
    for helper_dep in ["bash", "socat"] {
        if let Some(bsr) = graph.by_name(helper_dep).copied()
            && !graph.top_levels.contains(&bsr)
        {
            graph.top_levels.push(bsr);
        }
    }
    Ok(())
}

/// The project's `[upstream]` pin: the repo the session's packages come
/// from and the `locked_commit` they are read at. Captured so a refusal
/// for an unknown package can say which commit it judged against, since a
/// package newer than the pin is unknown until `min update` moves it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpstreamPin {
    /// The `[upstream]` `repo`, as `minimal.toml` writes it.
    pub(crate) repo: String,
    /// The full `locked_commit`.
    pub(crate) locked_commit: String,
}

impl UpstreamPin {
    /// The pin `file` declares. `None` for a `dir` upstream, a git
    /// upstream with no `locked_commit`, or no `[upstream]` at all: none
    /// of those has a commit that `min update` can move.
    pub(crate) fn of(file: &mfile::File) -> Option<Self> {
        match &file.upstream.as_ref()?.link {
            mfile::LinkConfig::Git {
                repo,
                locked_commit: Some(commit),
                ..
            } => Some(Self {
                repo: repo.clone(),
                locked_commit: commit.clone(),
            }),
            _ => None,
        }
    }

    /// The pin in the short form `git log --oneline` prints.
    pub(crate) fn short_commit(&self) -> &str {
        self.locked_commit
            .get(..7)
            .unwrap_or(self.locked_commit.as_str())
    }

    /// The note added once to an unknown-package refusal: where the names
    /// were looked up, and the command that moves the pin.
    pub(crate) fn hint(&self) -> String {
        format!(
            "Packages come from {} at commit {}, the [upstream] pin in minimal.toml. \
             If a package is newer than that commit, run `min update` to move the pin \
             to the head of its branch.",
            self.repo,
            self.short_commit()
        )
    }
}

/// `err` (an unknown-package refusal) with `pin`'s [`UpstreamPin::hint`]
/// appended, or `err` unchanged when the project has no pin.
pub(crate) fn with_upstream_pin(err: std::io::Error, pin: Option<&UpstreamPin>) -> std::io::Error {
    match pin {
        Some(pin) => std::io::Error::new(err.kind(), format!("{err}. {}", pin.hint())),
        None => err,
    }
}

impl Env {
    /// Build a runtime environment. Resolves and locally builds the
    /// requested packages (plus `bash`/`socat` for the `min`
    /// helper), assembles the rootfs, and spawns the command
    /// channel actor.
    pub async fn build(mut ctx: Context, mut graph: Graph, args: EnvArgs) -> std::io::Result<Self> {
        set_box_top_levels(&mut graph, &args.packages)
            .map_err(|e| with_upstream_pin(e, UpstreamPin::of(ctx.minimal_file()).as_ref()))?;

        // Ensure all transitive runtime deps are built and present locally.
        let cache = ctx.local_cache();
        let transitives = Transitives::for_toplevels(&graph, graph.top_levels.clone(), false);
        let all_built = transitives
            .keys()
            .all(|bsr| cache.read_dir(&graph.spec_hash(bsr)).is_ok());
        if !all_built {
            tracing::trace!("missing local packages, building session env");
            ctx.build_graph(&graph, false, None).await.map_err(|e| {
                let failure = e.to_string();
                let text = unreachable_source(&failure, &args.name).unwrap_or(failure.clone());
                std::io::Error::other(PackageNotBuilt::from_failure(&failure, text))
            })?;
        }

        // Collect the package-derived wiring and merge caller-supplied
        // overrides. On the composition path the caller funnels
        // `env_state_wiring` and fs mappings through their own args,
        // so we skip `SetupForPackages`'s output for those fields.
        // `needs_dns` / `needs_internet` are ignored on either
        // branch — they aren't user-gate-able, so if we add a new
        // `SetupForPackages` field make sure to route it through
        // the same branch as `env_vars`/`fs_mappings`, not with these.
        let (legacy_state_dirs, mut pkg_env_vars) = if args.include_package_attr_wiring {
            let SetupForPackages {
                fs_mappings: _,
                fs_mapping_packages: _,
                needs_dns: _,
                needs_internet: _,
                state_dirs,
                env_vars,
            } = SetupForPackages::build(&graph, transitives.keys())
                .map_err(std::io::Error::other)?;
            (state_dirs, env_vars)
        } else {
            (BTreeSet::<String>::new(), BTreeMap::new())
        };

        if let Some(vars) = &args.env_vars {
            for (k, v) in vars {
                let value = match v {
                    EnvVarValue::Value(v) => v.clone(),
                    EnvVarValue::Inherit => std::env::var(k).map_err(|e| {
                        std::io::Error::other(format!("inheriting environment variable '{k}': {e}"))
                    })?,
                };
                pkg_env_vars.insert(k.clone(), value);
            }
        }

        // Composition path: state_dirs come from the resolved
        // env-var values shaped `/state/<prefix>`. Matches what
        // `SetupForPackages` produces for `env_state_wiring` and
        // means a session that has been correctly gated (e.g. a
        // `deny` policy on some GOCACHE env var) also skips creating
        // its state dir — no orphaned `/state` slot for a var the
        // session doesn't actually have.
        let state_dirs: BTreeSet<String> = if args.include_package_attr_wiring {
            legacy_state_dirs
        } else {
            state_dirs_from_env_vars(&pkg_env_vars)
        };

        let rootfs_dirs = transitives
            .keys()
            .map(|bsr| cache.read_dir(&graph.spec_hash(bsr)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| std::io::Error::other(format!("loading dependency: {e}")))?;
        // BEP-011: the trust variables of a box with any added CA, below
        // every variable the caller set, so a box spec keeps its own value.
        // The bundle variables follow whether the packages ship a bundle,
        // because the box's variables are fixed before its rootfs exists.
        // The condition is the one the store write below takes.
        let any_ca = !args.trust_cas.is_empty();
        let ships_bundle = any_ca
            && crate::trust_store::layers_ship_ca_bundle(rootfs_dirs.iter().map(|ce| ce.path()));
        crate::box_runtime::layer_trust_env(&mut pkg_env_vars, any_ca, ships_bundle);

        let home = args.home.as_utf8_path().as_std_path();
        let fs_mappings = match &args.attachments {
            Some((task, attachment)) => mctx::session_attachment_mappings(
                task,
                attachment,
                home,
                args.cwd.as_utf8_path().as_std_path(),
            )
            .map_err(|e| std::io::Error::other(e.to_string()))?,
            None => Vec::new(),
        };
        let config = Config::new(args.name.clone())
            .with_session_dirs_mapped(
                home.to_path_buf(),
                args.cwd.as_utf8_path().as_std_path().to_path_buf(),
                fs_mappings,
            )
            //.with_wd(args.cwd.as_utf8_path(), false, attachment.into())
            .with_rootfs(
                rootfs_dirs
                    .into_iter()
                    .map(|ce| SandboxMapped::Dir(ce.path().to_path_buf())),
            )
            .with_state_dir(args.state_base_dir.as_utf8_path())
            .with_env_vars(pkg_env_vars.into_iter())
            .with_plan(args.network)
            .with_hostname(args.name.clone())
            .with_daemon_id(ctx.daemon_id().unwrap()) // Always set under minimald
            .with_username(args.username.unwrap_or_else(|| "user".to_string()));
        // NET-080: the box's own id, for the fetch records its installs
        // produce — the leaf's name, the same id the tree's rules match,
        // when the host placed it in one; else the session's name. Read
        // before the leaf is moved into the sandbox config below.
        let box_id = args
            .classifier_leaf
            .as_ref()
            .and_then(|leaf| {
                leaf.dir()
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| args.name.clone());
        // NET-079: the leaf the launcher created before this build, so the
        // sandbox keeps the host's cgroup mounts out of a leaf-bearing box and
        // names the leaf it entered on its launch log line. `None` on a host
        // that places no box: the config above is the whole story, exactly as
        // it was before the classifier existed.
        // NET-079: kept on the channel so an in-box task runs in the leaf
        // of its box (see `BoxChannel::task_context`).
        let classifier_leaf = args.classifier_leaf.clone();
        let config = match args.classifier_leaf {
            Some(leaf) => config.with_classifier_leaf(leaf),
            None => config,
        };
        let config = match args.id_slot {
            Some(slot) => config.with_id_slot(slot),
            None => config,
        };

        // Wire up the channel actor and build the sandbox around the bridge.
        let (tx, rx) = mpsc::channel(8);
        let base_dir = ctx.tasks_base_dir();
        let mut sandbox = config
            .build(base_dir, BridgeChannel { tx })
            .await
            .map_err(|e| {
                // A task's attachment entry behind the failure is named as declared.
                match args.attachments.as_ref().and_then(|(task, attachment)| {
                    mctx::session_attachment_error(
                        &e,
                        task,
                        attachment,
                        args.home.as_utf8_path().as_std_path(),
                    )
                }) {
                    Some(error) => std::io::Error::other(error.to_string()),
                    None => sandbox_err_to_io(e),
                }
            })?;

        for want_dir in &state_dirs {
            std::fs::create_dir_all(args.state_base_dir.as_utf8_path().join(want_dir))
                .map_err(std::io::Error::other)?;
        }
        install_min_helpers(&sandbox.rootfs()).map_err(std::io::Error::other)?;
        // BEP-011: the box's CAs go into this box's own trust store, or the
        // box keeps the packages' store unchanged.
        if any_ca {
            let installed =
                crate::trust_store::install_trust_cas(&sandbox.rootfs(), &args.trust_cas)?;
            if installed.bundle {
                tracing::debug!(
                    session_id = ?args.session_id,
                    box_name = %args.name,
                    links = ?installed.links,
                    bundle_variables = ships_bundle,
                    "added the box's CAs to its trust store"
                );
            } else {
                tracing::debug!(
                    session_id = ?args.session_id,
                    box_name = %args.name,
                    links = ?installed.links,
                    bundle_variables = ships_bundle,
                    "added the box's CAs to its trust store; the packages ship no CA \
                     bundle, so the box has no bundle and only NODE_EXTRA_CA_CERTS \
                     names the CAs"
                );
            }
        } else {
            tracing::debug!(
                session_id = ?args.session_id,
                box_name = %args.name,
                "added no CA to the box's trust store"
            );
        }
        sandbox.keep_dir(false);
        let command_cwd = sandbox.command_cwd().map_err(sandbox_err_to_io)?;

        let runtime_env = RuntimeEnv::default();
        let channel = BoxChannel {
            rootfs: DaemonAbsPath::try_new(
                Utf8PathBuf::try_from(sandbox.rootfs().to_path_buf()).unwrap(),
            )
            .unwrap(),
            name: args.name.clone(),
            runtime_env: runtime_env.clone(),
            state_dir: args.state_base_dir.clone(),
            working: args.cwd.clone(),
            home: args.home.clone(),
            has_packages: transitives.keys().copied().collect(),
            box_id,
            classifier_leaf,
            session_id: args.session_id,
            ot: args.ot.clone(),
            session: args.session.clone(),
            ctx,
            graph,
            rx,
        };
        // The actor serves the box's in-session `min` for the env's life, past
        // the launch that built it: a root of its own, linked to the launch.
        let actor = crate::traced::spawn_detached(
            tracing::info_span!(parent: None, "session.env"),
            channel.run(),
        );

        Ok(Self {
            sandbox,
            command_cwd,
            actor: Some(actor),
            runtime_env,
            _temp_dirs: Vec::new(),
        })
    }

    /// Gives ownership of additional temporary directories to this environment,
    /// so they are cleaned up when the environment is dropped (e.g. a temporary
    /// `/state` directory).
    pub fn with_temp_dirs<I: IntoIterator<Item = TempDir>>(mut self, dirs: I) -> Self {
        self._temp_dirs.extend(dirs);
        self
    }

    /// Creates a fresh container in this environment's sandbox.
    pub fn container(&mut self, plan: &sandbox::NetPlan) -> std::io::Result<Container> {
        self.sandbox.new_container(plan).map_err(sandbox_err_to_io)
    }

    /// Plans this environment's box as a launch of the box launcher, as
    /// [`Self::container`] and [`Self::command`] would build it for hakoniwa
    /// (`MINIMALD_BOX_LAUNCHER=boxlaunch`; see `sandbox::launch_plan`), under
    /// `planned`, the launch the caller holds and attaches after the spawn.
    ///
    /// # Errors
    ///
    /// The sandbox's refusal of a box outside the launcher's slice, by name,
    /// or what the plan failed on.
    pub(crate) fn boxlaunch_spec<I, A, E, K, V>(
        &self,
        planned: &sandbox::PlannedLaunch,
        program: &str,
        args: I,
        env: E,
        cwd: Option<&str>,
        streams: sandbox::BoxStreams,
    ) -> Result<sandbox::PlannedBox, sandbox::PlanError>
    where
        I: IntoIterator<Item = A>,
        A: AsRef<str>,
        E: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        self.sandbox
            .boxlaunch_spec_attaching(planned, program, args, env, cwd, streams)
    }

    /// The host-side twin of the report file a leaf-bearing box's pre-exec
    /// closure writes into its `/run`: the same file, through the sandbox's
    /// read-write `/run` bind, named by the leaf. For the launch to read
    /// after the spawn — which cover the box took over its classifier tree,
    /// or the errno that killed the closure before the program ran — so it
    /// is forwarded from the sandbox, which owns the directory the box's
    /// `/run` is bound from and cannot have its path precomputed by a caller
    /// (the base directory is named by [`Env::build`], per launch).
    ///
    /// [`Env::build`]: crate::env::Env::build
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn closure_report_path(
        &self,
        leaf: &sandbox::config::ClassifierLeaf,
    ) -> std::path::PathBuf {
        self.sandbox.closure_report_path(leaf)
    }

    /// Where the init a box's program runs under reports the signal that
    /// ended it (#4174), on the daemon's side.
    pub(crate) fn init_end_report_path(&self) -> std::path::PathBuf {
        self.sandbox.init_end_report_path()
    }

    /// Holds the program of every command `container` spawns at a start gate
    /// until the returned gate is released; see [`sandbox::Sandbox::hold_start`].
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn hold_start(
        &self,
        container: &mut Container,
    ) -> std::io::Result<sandbox::StartGate> {
        self.sandbox
            .hold_start(container)
            .map_err(sandbox_err_to_io)
    }

    /// The assembled session rootfs on the daemon's filesystem.
    ///
    /// Exposed so the launcher can answer "is this shell installed in
    /// this session" before it spawns one
    /// ([`crate::attach_shell::resolve`]) — the same question
    /// [`install_min_helpers`] answers about directories it writes into.
    /// Only meaningful once [`Env::build`] has returned: the rootfs is
    /// what that assembles.
    ///
    /// Read only by the real `SandboxLauncher` (`cfg(not(test))`), which
    /// the mock launcher stands in for under test.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn rootfs(&self) -> std::path::PathBuf {
        self.sandbox.rootfs()
    }

    /// Builds a command to run `program` inside the given container.
    pub fn command<I, S>(
        &mut self,
        container: &Container,
        program: &str,
        args: I,
    ) -> std::io::Result<hakoniwa::Command>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.sandbox
            .command(container, program, args, [("", ""); 0])
            .map_err(sandbox_err_to_io)
    }

    /// The working directory and environment a command should run with in this
    /// session **as it stands now** — `/workbench`, the composed session
    /// variables, and anything `min add` has installed since launch.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn command_environment(&self) -> crate::box_runtime::BoxEnvironment {
        let mut vars = self.sandbox.command_env();
        vars.extend(self.runtime_env.snapshot());
        crate::box_runtime::BoxEnvironment {
            cwd: self.command_cwd.clone(),
            vars,
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // Abort the actor first: any in-flight handler is cancelled and the
        // owned context/graph dropped, so nothing keeps reading from the sandbox
        // files that the sandbox's own `Drop` (run when `sandbox` is dropped
        // after this) is about to remove.
        if let Some(actor) = self.actor.take() {
            actor.abort();
        }
    }
}

/// Converts an [`mctx::Error`] into an [`std::io::Error`], preserving its
/// (richly-formatted) `Display` message.
fn err_to_io(e: Error) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// Converts a [`sandbox::Error`] into an [`std::io::Error`].
fn sandbox_err_to_io(e: sandbox::Error) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// Installs the `min` helper script and the `etc` directory into a rootfs,
/// along with the per-attach environment hooks ([`install_attach_env_hooks`]).
fn install_min_helpers(rootfs: &Path) -> std::io::Result<()> {
    let usr_bin = rootfs.join("usr").join("bin");
    std::fs::create_dir_all(&usr_bin)?;
    std::fs::write(usr_bin.join("min"), MIN_SCRIPT)?;
    std::fs::set_permissions(usr_bin.join("min"), Permissions::from_mode(0o0755))?;
    std::fs::create_dir_all(rootfs.join("etc"))?;
    install_attach_env_hooks(rootfs)?;
    Ok(())
}

/// Installs the shell hooks that re-read the per-attach environment (`TERM`)
/// into a rootfs.
///
/// These live in the *rootfs*, at each shell's own vendor/system integration
/// point, for two reasons. They are outside the session home, which is where
/// loadout attachments land — so nothing a loadout does can collide with them or
/// remove them. And they are installed by the daemon for every session, so no
/// loadout or project author has to know the mechanism exists, which a
/// composed `PROMPT_COMMAND` recipe would have required.
///
/// One file per shell because there is no shell-agnostic hook: each names its
/// own events. Each installs *two* — one at the prompt and one before a
/// command runs — because they answer different questions. The prompt hook
/// keeps a shell that is sitting idle current; the pre-execution hook is what
/// makes the very first command typed at a prompt drawn *before* the attach
/// see the new terminal, rather than the value that was in force when that
/// prompt was drawn. bash needs only the `DEBUG` trap, which already fires
/// before every command.
///
/// bash's file is the odd one: this build has no `/etc/bash.bashrc`, so there
/// is no integration point bash reads by itself and the session shell is
/// pointed at [`ATTACH_ENV_BASH_RC`] with `--rcfile` instead. That makes it
/// the only startup file a session bash reads, so it carries the user's own
/// too ([`ATTACH_ENV_BASH_USER_RC`]) — the file the *shell's* rc would have
/// sourced, had bash been reading one.
///
/// Every hook hard-codes the file path rather than reading
/// `$MINIMAL_ATTACH_ENV`: the variable is a convenience for anyone scripting
/// against this, and a session whose composition happened to set it must not
/// be able to break the refresh.
fn install_attach_env_hooks(rootfs: &Path) -> std::io::Result<()> {
    // (integration dir, file name, contents)
    let hooks: [(&Path, &str, &str); 5] = [
        (
            Path::new(ATTACH_ENV_BASH_RC_DIR),
            ATTACH_ENV_BASH_RC_NAME,
            ATTACH_ENV_BASH_RC_BODY,
        ),
        (
            Path::new(ATTACH_ENV_BASH_RC_DIR),
            ATTACH_ENV_POSIX_NAME,
            ATTACH_ENV_HOOK_POSIX,
        ),
        (Path::new("etc/zsh"), "zshrc", ATTACH_ENV_HOOK_ZSH),
        (
            Path::new("usr/share/fish/vendor_conf.d"),
            "00-minimal-attach-env.fish",
            ATTACH_ENV_HOOK_FISH,
        ),
        (
            Path::new("usr/share/nushell/vendor/autoload"),
            "00-minimal-attach-env.nu",
            ATTACH_ENV_HOOK_NU,
        ),
    ];

    for (dir, name, body) in hooks {
        let dir = rootfs.join(dir);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(name);
        // zsh's global rc is a file its own package may ship, so append rather
        // than overwrite; the others are namespaced files nothing else owns.
        // Appending is safe on a fresh rootfs and idempotent per launch, since
        // each session composes its rootfs anew.
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        if existing.contains(ATTACH_ENV_HOOK_MARKER) {
            continue;
        }
        std::fs::write(&path, format!("{existing}{body}"))?;
    }
    Ok(())
}

/// A request forwarded from the synchronous listener to the async actor.
struct ChannelRequest {
    /// The single request line read by the listener (`method%data`).
    line: String,
    /// The line as the box sent it, when it was not valid UTF-8 and `line`
    /// is its lossy decode. `None` for a valid line.
    raw: Option<Vec<u8>>,
    /// An owned clone of the client connection, written to by the handler.
    stream: UnixStream,
}

/// The synchronous [`sandbox::Channel`] that bridges the listener thread to the
/// async [`BoxChannel`] actor. It does no work itself beyond handing each
/// request off; the connection clone stays open in the actor until the handler
/// finishes, at which point dropping it closes the connection and the client's
/// `socat` sees EOF.
struct BridgeChannel {
    tx: mpsc::Sender<ChannelRequest>,
}

impl sandbox::Channel for BridgeChannel {
    fn handle(&mut self, stream: &mut UnixStream, line: &str, _rootfs: &Path) {
        self.forward(stream, line, None);
    }

    fn handle_lossy(&mut self, stream: &mut UnixStream, line: &str, raw: &[u8], _rootfs: &Path) {
        self.forward(stream, line, Some(raw.to_vec()));
    }
}

impl BridgeChannel {
    fn forward(&mut self, stream: &mut UnixStream, line: &str, raw: Option<Vec<u8>>) {
        let stream = match stream.try_clone() {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(stream, "error: internal: cloning connection failed: {e}");
                return;
            }
        };
        // `blocking_send` is correct here: the listener runs on its own OS
        // thread, not a runtime worker. It only blocks if the actor is many
        // commands behind, which doesn't happen for interactive `min` use.
        if let Err(e) = self.tx.blocking_send(ChannelRequest {
            line: line.to_string(),
            raw,
            stream,
        }) {
            let mut stream = e.0.stream;
            let _ = writeln!(stream, "error: session command handler unavailable");
        }
    }
}

/// The async command-channel actor.
///
/// Owns the session's [`Context`] and [`Graph`] and processes one request at a
/// time, so all of its handlers can be plain `async fn`s.
struct BoxChannel {
    ctx: Context,
    graph: Graph,
    /// The box's name, as the environment was built with it — the one fact
    /// about the box that outlives its record, so the paths the record read
    /// fails on can still say whose request they were in the one line every
    /// expose request owes the log.
    name: String,
    /// The sandbox rootfs, into which freshly-installed packages are hardlinked.
    rootfs: DaemonAbsPath,
    /// The host directory backing `/state`.
    state_dir: DaemonAbsPath,
    /// The host directory backing `/workbench`.
    working: DaemonAbsPath,
    /// The host directory backing `/home`.
    home: DaemonAbsPath,

    /// Packages already materialized into the rootfs.
    has_packages: HashSet<BuildSpecRef>,
    /// NET-080: the box this channel's installs are made for, named the way
    /// the classifier tree names it — the box's leaf when the host placed it
    /// in one, else the session's name — so the daemon's own fetches are
    /// recorded with the box that asked for them.
    box_id: String,
    /// The box's classifier leaf (NET-079): an in-box task runs in it, so
    /// the box's egress verdict decides the task's connections. `None` on a
    /// host that places no box. Package builds take their build box from
    /// the context's build boxes instead.
    classifier_leaf: Option<ClassifierLeaf>,
    /// The owning session's id ([`EnvArgs::with_session_id`]); `None` for
    /// an env built without one (tests).
    session_id: Option<boxes::SessionId>,
    ot: Option<OpTracker>,
    /// Weak handle to the owning session actor, used by session-scoped commands
    /// (e.g. `min build`) to drive side-ops.
    session: crate::box_actor::WeakBoxHandle,
    /// Accumulates env vars of newly-installed packages, shared with the owning [`Env`].
    runtime_env: RuntimeEnv,
    rx: mpsc::Receiver<ChannelRequest>,
}

/// What a helper request's trace hands a task the request runs (TEL-023,
/// TEL-045), as [`channel_request_span`] decides it from the request's
/// prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TaskTrace {
    /// The helper opted out (the `otel%off%` prefix): the request's span is
    /// recorded nowhere, and the task gets `MINIMAL_OTEL=off` and no
    /// `TRACEPARENT`.
    OptedOut,
    /// The `TRACEPARENT` the task may be given: the request span's own
    /// context, only when the helper sent a context for the span to join and
    /// the span is recorded ([`crate::exec::box_traceparent`], TEL-024).
    Parent(Option<String>),
}

/// The prefix name of a request whose helper opted out of telemetry:
/// `otel%off%<method>%<data>`. Its one meaningful value is
/// [`minimald_rpc::trace::OTEL_OFF`]; any other is ignored, as
/// [`minimald_rpc::trace::opted_out`] ignores it.
const OTEL_PREFIX: &str = "otel";

/// The span one helper request is handled in, the request with its prefix
/// removed, and what the request's trace hands a task it runs
/// ([`TaskTrace`]).
///
/// The helper (`env_min_helper.sh`, `__min_rpc`) sends
/// `otel%off%<method>%<data>` when the box has `MINIMAL_OTEL=off` (the
/// marker [`crate::exec`] hands the box of a request that opted out,
/// TEL-045), else `traceparent%<w3c traceparent>%<method>%<data>` when the
/// box has a `TRACEPARENT` — the exec span's context, handed to the box by
/// [`crate::exec`] — and the bare `<method>%<data>` otherwise. The actor runs
/// for the env's life under its own `session.env` root, so without this a
/// request's mailbox messages (`StartMaterialize`, `ExposeDynamic`) and the
/// spans they open were children of that root, in a trace of their own
/// (scenarios 717b and 770). Here the request gets a root of its own that
/// adopts the forwarded context ([`crate::exec::adopt_trace`] records the
/// ids and `remember`s them for [`crate::traced::caller_context`]), so the
/// messages sent while handling it join the exec that ran the helper. An
/// opted-out request's root is made non-recording instead
/// ([`crate::exec::adopt_opt_out`]): it parents nothing, is exported and
/// spooled nowhere, and neither is anything under it.
///
/// A task gets a `TRACEPARENT` only from a request that carried one: a bare
/// request (an older helper's, or one from a box handed no `TRACEPARENT`)
/// mints a root for the daemon's own work, and handing a task that root
/// would start a trace the caller never asked for.
///
/// `box_id` and `session_id` are the host's own knowledge of who is asking
/// (the channel was built for that box, by that session): they go on the
/// span as `box.id` and `session.id`, and nothing the box sends can set
/// them. The box-supplied part of the line (the prefix) only parents or
/// opts out the span, and the method is recorded as one of
/// [`CHANNEL_METHODS`] or `other` ([`channel_method`]), never as the text
/// the box sent.
fn channel_request_span<'a>(
    line: &'a str,
    box_id: &str,
    session_id: Option<boxes::SessionId>,
) -> (tracing::Span, &'a str, TaskTrace) {
    let (traceparent, opted_out, request) = match line.split_once('%') {
        Some(("traceparent", rest)) => match rest.split_once('%') {
            Some((tp, request)) => (Some(tp), false, request),
            None => (None, false, rest),
        },
        Some((OTEL_PREFIX, rest)) => match rest.split_once('%') {
            Some((value, request)) => (None, value == minimald_rpc::trace::OTEL_OFF, request),
            None => (None, false, rest),
        },
        _ => (None, false, line),
    };
    let method = channel_method(request);
    let span = tracing::info_span!(
        parent: None,
        "session.channel",
        method,
        box.id = box_id,
        session.id = session_id.as_ref().map(tracing::field::display),
        telemetry = tracing::field::Empty,
        trace_id = tracing::field::Empty,
        span_id = tracing::field::Empty,
        parent_span_id = tracing::field::Empty,
    );
    if opted_out {
        crate::exec::adopt_opt_out(&span);
        return (span, request, TaskTrace::OptedOut);
    }
    let client_ctx = traceparent.and_then(minimald_rpc::trace::TraceContext::parse_traceparent);
    let sent = client_ctx.is_some();
    let adopted = crate::exec::adopt_trace(&span, client_ctx);
    let traceparent = task_traceparent(sent, crate::exec::box_traceparent(&adopted));
    (span, request, TaskTrace::Parent(traceparent))
}

/// The `TRACEPARENT` the task of a request that did not opt out is given:
/// the request span's context when that span is recorded (`recorded`), and
/// only when the helper `sent` a context for the span to join. A bare
/// request's span is a root the daemon minted for its own work; the box
/// that sent it was handed no `TRACEPARENT` (TEL-024), or its helper
/// predates the prefix, and its task gets none either.
fn task_traceparent(sent: bool, recorded: Option<String>) -> Option<String> {
    recorded.filter(|_| sent)
}

/// The methods [`BoxChannel::handle`] dispatches: the only values the
/// `session.channel` span's `method` takes besides `other`. Keep it in step
/// with the arms of `handle`.
const CHANNEL_METHODS: &[&str] = &[
    "add-transient",
    "add-build",
    "add-runtime",
    "add-session",
    "search",
    "check",
    "patched-pkg",
    "run",
    "build",
    "materialize",
    "net-expose",
    "net-expose-public",
];

/// The `method` a helper request is recorded under: the text before its
/// first `%` when that is a method [`BoxChannel::handle`] dispatches,
/// else `other` (a line with no `%` is never dispatched, so it is `other`
/// too). The line comes from inside the box and the span is exported and
/// spooled, so no box-chosen text, of any length, reaches the host's
/// telemetry through this field.
fn channel_method(request: &str) -> &'static str {
    request
        .split_once('%')
        .and_then(|(method, _)| CHANNEL_METHODS.iter().find(|known| **known == method))
        .copied()
        .unwrap_or("other")
}

/// A request line safe to log: a `run` request carries the caller's
/// exported environment, secrets included, as its last group, so that group
/// is cut.
fn loggable_request(line: &str) -> std::borrow::Cow<'_, str> {
    match line.match_indices(RUN_GROUP_SEP).nth(1) {
        Some((at, _)) => format!("{}<environment redacted>", &line[..=at]).into(),
        None => line.into(),
    }
}

impl BoxChannel {
    /// Drives the actor until the bridge (and thus all senders) is dropped.
    async fn run(mut self) {
        while let Some(ChannelRequest {
            line,
            raw,
            mut stream,
        }) = self.rx.recv().await
        {
            let (span, request, trace) = channel_request_span(&line, &self.box_id, self.session_id);
            // An opted-out request keeps its command line out of the records
            // (TEL-045), the file log's included.
            if trace != TaskTrace::OptedOut {
                tracing::trace!("session channel handling: {}", loggable_request(&line));
            }
            // Boxed: the handler's future is large (every subcommand's state in
            // one `async fn`) and it is awaited once per request, not per byte.
            let handled = self.handle_raw(request, raw.as_deref(), trace, &mut stream);
            tracing::Instrument::instrument(Box::pin(handled), span).await;
            // `stream` is dropped here, closing the connection so the client's
            // `socat` reads EOF and the `min` helper's read loop terminates.
        }
    }

    /// Dispatches a single valid `method%data` request line.
    #[cfg(test)]
    async fn handle(&mut self, line: &str, stream: &mut UnixStream) {
        self.handle_raw(line, None, TaskTrace::Parent(None), stream)
            .await;
    }

    /// Dispatches a single `method%data` request line. `raw` is the line as
    /// the box sent it when `line` is its lossy decode. `trace` is what the
    /// request's trace hands a task the request runs
    /// ([`channel_request_span`]).
    async fn handle_raw(
        &mut self,
        line: &str,
        raw: Option<&[u8]>,
        trace: TaskTrace,
        stream: &mut UnixStream,
    ) {
        let add_dep = match line.split_once('%') {
            Some(("add-transient", pkgs)) => match self.parse_pkgs_line(pkgs) {
                Err(n) => {
                    let _ = writeln!(stream, "error: no such package '{n}'");
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream).await;
                    None
                }
            },
            Some(("add-build", pkgs)) => match self.parse_pkgs_line(pkgs) {
                Err(n) => {
                    let _ = writeln!(stream, "error: no such package '{n}'");
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream).await;
                    Some((AddDepMode::BuildPackages, pkgs))
                }
            },
            Some(("add-runtime", pkgs)) => match self.parse_pkgs_line(pkgs) {
                Err(n) => {
                    let _ = writeln!(stream, "error: no such package '{n}'");
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream).await;
                    Some((AddDepMode::RuntimePackages, pkgs))
                }
            },
            Some(("add-session", pkgs)) => match self.parse_pkgs_line(pkgs) {
                Err(n) => {
                    let _ = writeln!(stream, "error: no such package '{n}'");
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream).await;
                    Some((AddDepMode::SessionPackages, pkgs))
                }
            },
            Some(("search", term)) => {
                self.search(term, stream);
                None
            }
            Some(("check", args)) => {
                self.run_check(stream, args).await;
                None
            }
            Some(("patched-pkg", name)) => {
                self.run_patched_pkg(stream, name).await;
                None
            }
            Some(("run", request)) => {
                let mut request = TaskRunRequest::parse(request);
                if let Some(data) = raw.and_then(run_data_bytes) {
                    request.mark_invalid_bytes(data);
                }
                self.run_task(stream, request, trace).await;
                None
            }
            Some(("build", args)) => {
                self.run_build(stream, args).await;
                None
            }
            // `<cwd>%<args>`: the helper's sandbox working directory, so a
            // relative `--output` resolves where the user typed it.
            Some(("materialize", request)) => {
                self.run_materialize(stream, request).await;
                None
            }
            // `<port>`: the box's own `min net expose <port>` (NET-043) — the
            // port a process inside the box asks to publish, decided and
            // published by the session that owns it.
            Some(("net-expose", port)) => {
                self.expose_port(stream, port).await;
                None
            }
            // `<port>` or nothing: the box's own `min net expose --public
            // [<port>]` (NET-145). No public surface exists on this host, so
            // the request is refused and nothing is published.
            Some(("net-expose-public", port)) => {
                self.refuse_public_expose(stream, port);
                None
            }
            // A new arm above also goes in `CHANNEL_METHODS`, or its span
            // records `other`.
            _ => {
                let _ = writeln!(stream, "error: unhandled input '{line}'");
                None
            }
        };

        if let Some((mode, pkgs)) = add_dep {
            let bsrs: Vec<BuildSpecRef> = pkgs.into_iter().map(|(_n, bsr)| bsr).collect();
            if let Err(e) = self.ctx.add_deps(&self.graph, bsrs, mode) {
                let _ = writeln!(stream, "error: {e}");
            }
        }
    }

    /// Record and transmit a newly-acquired variable to the session shell.
    ///
    /// The name is passed through to the shell helper verbatim, where bash
    /// evaluates a `declare`d name for array subscripts — a crafted one runs
    /// commands in the user's live shell. Invalid names are refused here
    /// rather than recorded or sent. A value opening with `(` is refused
    /// too: the helpers refuse it, so recording it would leave the daemon
    /// holding a variable the shell never exported.
    fn announce_env(&self, stream: &mut UnixStream, key: &str, value: &str) {
        if !graph::is_valid_env_var_name(key) {
            let _ = writeln!(
                stream,
                "msg:min: refusing to export environment variable with an invalid name: {}",
                one_line(key)
            );
            return;
        }
        if value.starts_with('(') {
            let _ = writeln!(
                stream,
                "msg:min: refusing to export {key}: a value starting with ( would be read as an array"
            );
            return;
        }
        self.runtime_env.record(key, value);
        let _ = writeln!(stream, "set_env:{key}:{value}");
    }

    /// Resolves a space-separated list of package names to `(name, ref)` pairs,
    /// returning the first unknown name as `Err`.
    fn parse_pkgs_line<'a>(&self, pkgs: &'a str) -> Result<Vec<(&'a str, BuildSpecRef)>, &'a str> {
        pkgs.split(' ')
            .map(|n| match self.graph.by_name(n) {
                None => Err(n),
                Some(bsr) => Ok((n, *bsr)),
            })
            .collect()
    }

    /// Installs packages into the running environment, building them if needed
    /// and hardlinking their files into the live rootfs.
    async fn install(&mut self, pkgs: &[(&str, BuildSpecRef)], stream: &mut UnixStream) {
        if pkgs
            .iter()
            .all(|(_n, bsr)| self.graph.top_levels.contains(bsr))
        {
            // Already installed. Say so rather than returning silently: this
            // path is indistinguishable from a successful injection on the
            // wire, so a stale `top_levels` would otherwise read as success.
            let _ = writeln!(
                stream,
                "msg:Already installed: {}",
                pkgs.iter().map(|t| t.0).collect::<Vec<_>>().join(", ")
            );
            return;
        }

        let mut new_graph = self.graph.clone();
        for (_n, bsr) in pkgs {
            if !new_graph.top_levels.contains(bsr) {
                new_graph.top_levels.push(*bsr);
            }
        }
        // Stream build progress back to the client while the graph builds: a
        // first-time `min add` fetches and extracts its packages right here.
        // `msg:` lines (`fetching go`, `building go`) name what started. The
        // byte meter those fetches already track is painted as `bar:` lines
        // on the next row; the in-sandbox helper redraws each one in place. A
        // fully-cached add emits neither and stays quiet.
        //
        // Built before the two futures: `build` needs `&mut self.ctx` and
        // `render` must not borrow it as well. NET-080: the scope is the
        // record's as much as the meter's — every package this install may
        // fetch is recorded as the daemon's own node-plane fetch, made for
        // the box that asked — so the one walk feeds both.
        let scope = install_scope(&new_graph, pkgs);
        let progress = crate::sandbox_progress::SandboxProgress::new(
            self.ctx.op_tracker(),
            Some(scope.clone()),
        )
        .with_fetch_record(self.fetch_record(&new_graph, &scope));
        let (log_tx, log_rx) = futures::channel::mpsc::unbounded();
        let build = async {
            // Reduce the `!Send` error (`mctx::Error` holds nickel `Rc`s) to a
            // string in the same poll it appears, so `join!` never buffers it
            // across the render side's awaits — this future runs on the
            // spawned (`Send`) channel actor.
            match self.ctx.build_graph(&new_graph, false, Some(log_tx)).await {
                Ok(()) => None,
                Err(e) => Some(e.to_string()),
            }
        };
        let mut renderer = orchestrator::BuildRenderer::new(false);
        let render =
            crate::sandbox_progress::relay(stream, progress, log_rx, |event, progress, stream| {
                if let Some(line) = renderer.render(event) {
                    progress.message(stream, &line.text);
                }
            });
        let (build_err, ()) = tokio::join!(build, render);
        if let Some(e) = build_err {
            let e = unreachable_source(&e, &self.name).unwrap_or(e);
            let _ = writeln!(stream, "error: {e}");
            return;
        }

        let transitives = Transitives::for_toplevels(
            &new_graph,
            pkgs.iter().map(|(_n, bsr)| *bsr).collect(),
            false,
        );
        match SetupForPackages::build(
            &new_graph,
            transitives
                .keys()
                .filter(|bsr| !self.has_packages.contains(bsr)),
        ) {
            Ok(setup) => {
                for want_dir in setup.state_dirs {
                    if let Err(e) =
                        std::fs::create_dir_all(self.state_dir.as_utf8_path().join(want_dir))
                    {
                        let _ = writeln!(stream, "error: {e}");
                        return;
                    }
                }
                for (k, v) in &setup.env_vars {
                    self.announce_env(stream, k, v);
                }
            }
            Err(e) => {
                let _ = writeln!(stream, "error: {e}");
                return;
            }
        }

        let cache = self.ctx.local_cache();

        // Resolve the newly-needed packages to their cache directories,
        // then hardlink them in within a blocking thread.
        let mut pkg_dirs = Vec::new();
        for bsr in transitives.keys() {
            if self.has_packages.insert(*bsr) {
                match cache.read_dir(&new_graph.spec_hash(bsr)) {
                    Ok(entry) => pkg_dirs.push(entry.path().to_path_buf()),
                    Err(e) => {
                        let _ = writeln!(stream, "error: {e}");
                        return;
                    }
                }
            }
        }
        let rootfs = self.rootfs.as_utf8_path().as_std_path().to_path_buf();
        let hardlink = spawn_blocking(move || {
            pkg_dirs
                .iter()
                .try_for_each(|src| common::hardlink_dir_contents(src, &rootfs))
        })
        .await;
        match hardlink {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = writeln!(stream, "error: hardlinking: {e}");
                return;
            }
            Err(e) => {
                let _ = writeln!(stream, "error: spawn: {e}");
                return;
            }
        }

        let _ = writeln!(
            stream,
            "msg:Installed {}",
            pkgs.iter().map(|t| t.0).collect::<Vec<_>>().join(", ")
        );
        self.graph = new_graph;
    }

    /// NET-080: the context this install's fetches are recorded under — the
    /// box the install was made for, the leaf this daemon's own fetches
    /// leave from (where it stands in one), the host the daemon fetches the
    /// configured remote cache from, and each package in the install's scope
    /// spelled the way `min search` spells it, with its upstream version
    /// when the graph knows one. A source a package declares is a package
    /// build's traffic (NET-155), never the node plane's, so the record
    /// does not list it.
    fn fetch_record(
        &self,
        graph: &Graph,
        scope: &HashSet<String>,
    ) -> crate::sandbox_progress::FetchRecord {
        let objects = scope
            .iter()
            .map(|name| {
                let spelled = graph
                    .by_name(name)
                    .and_then(|bsr| graph.get(bsr))
                    .and_then(|build| build.upstream_version())
                    .map_or_else(
                        || name.clone(),
                        |version| format!("{name} (version {version})"),
                    );
                (name.clone(), spelled)
            })
            .collect();
        crate::sandbox_progress::FetchRecord {
            box_id: self.box_id.clone(),
            leaf: crate::net::classifier::daemon_fetch_leaf(Path::new(
                sandbox::classifier::TREE_ROOT,
            )),
            cache_host: crate::net::classifier::cache_host(
                &self.ctx.daemon_context().config().remote_cache_url(),
            ),
            objects,
        }
    }

    /// Implements `min search <term>`.
    fn search(&self, term: &str, stream: &mut UnixStream) {
        for (bsr, m) in self.graph.fuzzy_name_search(term, 8).iter() {
            let b = self.graph.get(bsr).unwrap();
            let name = &b.name;
            if name.ends_with(" (prebuilt)") {
                continue;
            }

            let _ = write!(stream, "msg: * {name}");
            if let Some(v) = b.upstream_version() {
                let _ = write!(stream, " (version {v})");
            }
            if !m.outputs.is_empty() {
                let _ = write!(
                    stream,
                    " [provides {}]",
                    m.outputs.keys().cloned().collect::<Vec<_>>().join(",")
                );
            }
            let _ = writeln!(stream);
        }
    }

    /// Implements `min check [--packages] [--stacks] [--profiles] [--fix] [names...]`:
    /// kicks off a session side-op check run and streams each object's results
    /// back to the client until the run completes.
    async fn run_check(&mut self, stream: &mut UnixStream, args: &str) {
        use crate::box_ops::{CheckOpts, CheckOutcome, CheckUpdate};

        let Some(session) = self.session.upgrade() else {
            let _ = writeln!(stream, "error: session is gone");
            return;
        };

        let opts = match CheckOpts::from_args(args) {
            Ok(opts) => opts,
            Err(msg) => {
                let _ = writeln!(stream, "error: {msg}");
                return;
            }
        };

        let mut updates = match session.start_check(opts).await {
            Ok(rx) => rx,
            Err(e) => {
                let _ = writeln!(stream, "error: {e}");
                return;
            }
        };

        let mut outcome = None;
        while let Some(update) = updates.recv().await {
            if let CheckUpdate::Finished(o) = &update {
                outcome = Some(o.clone());
            }
            for line in update.render() {
                let _ = writeln!(stream, "msg:{line}");
            }
        }

        // Report the propagated outcome; only a clean run claims success.
        let (status, message) = CheckOutcome::summarize(outcome.as_ref());
        if status == 0 {
            let _ = writeln!(stream, "msg:{message}");
        } else {
            let _ = writeln!(stream, "error: {message}");
        }
    }

    /// Implements `min patched-pkg <pkgname>`.
    async fn run_patched_pkg(&mut self, stream: &mut UnixStream, pkg_name: &str) {
        let (ctx, graph, new_has_packages) = if let Ok(v) = self.refresh(stream).await {
            v
        } else {
            return;
        };

        let bsr = match graph.by_name(pkg_name) {
            None => {
                Self::write_error(
                    &Error::Graph(Box::new(graph::Error::NoSuchPkg {
                        name: pkg_name.to_string(),
                    })),
                    stream,
                );
                return;
            }
            Some(bsr) => *bsr,
        };

        // Scope the build to the requested package on a throwaway clone. The
        // session graph's own `top_levels` is its record of what is installed;
        // narrowing that to `[bsr]` would make the next `min add <pkg>` take
        // `install`'s already-installed path and silently inject nothing.
        let mut build_graph = graph.clone();
        build_graph.top_levels = vec![bsr];

        // NET-155: a patched build's spec is one the box can change, so it
        // runs in a build box on the box's own rules and looks up nothing
        // (NET-169). It lists while it runs (NET-171), and the run ends it on
        // every way out of the build.
        let spec_hash = graph.spec_hash(&bsr);
        let build_box = ctx.build_boxes().map(|boxes| {
            boxes.build_box(
                pkg_name,
                op::build_box::declared_packages(&graph, &bsr),
                &spec_hash,
                false,
            )
        });
        let run = op::BuildBoxRun::start(
            ctx.build_boxes().cloned(),
            build_box.clone(),
            pkg_name,
            spec_hash,
        );
        let result: std::io::Result<()> = async {
            let remote_storage = ctx.remote_storage().await.map_err(err_to_io)?;
            let remote_cache = if ctx.use_remote_cache() {
                // No flag to name: the daemon's context never sets no_fetch
                // and the in-sandbox `min` helper takes no flags. `{:#}`
                // keeps the cause.
                Some(ctx.remote_cache(false, false).await.map_err(|e| {
                    std::io::Error::other(format!("{:#}", mctx::remote_cache_setup_error(e, None)))
                })?)
            } else {
                None
            };
            let output_base = ctx.builds_base_dir();
            let _ = std::fs::create_dir_all(&output_base);

            let cache = ctx.local_cache();
            let (stdout_writer, stderr_writer) = StreamWriter::pair(stream)?;
            let res = op::PatchedBuild {
                spec: &bsr,
                remote_fetcher: &remote_storage,
                stdout_writer: Some(Box::new(stdout_writer)),
                stderr_writer: Some(Box::new(stderr_writer)),
                remote_cache: remote_cache.as_ref(),
                build_box,
            }
            .run(&op::Options {
                cache,
                graph: &build_graph,
                exec_base: output_base,
                ot: self.ot.clone(),
                daemon_id: ctx.daemon_id(),
            })
            .await
            .map_err(std::io::Error::other)?;

            res.outputs
                .finalize(res.meta)
                .map_err(std::io::Error::other)?;
            Ok(())
        }
        .await;
        run.end().await;

        if let Err(e) = result {
            // NET-155: a build the box's rules refused names the source's
            // host and the next step before the build's own error.
            let refusal = e
                .to_string()
                .strip_prefix("other: ")
                .and_then(|text| source_failure(pkg_name, &self.name, text));
            if let Some(refusal) = refusal {
                let _ = writeln!(stream, "error: {refusal}");
            }
            let _ = writeln!(stream, "error: {e}");
            return;
        }
        let _ = writeln!(
            stream,
            "msg:Written to cache with hash {}",
            graph.spec_hash(&bsr).patched_slot().0
        );

        self.ctx = ctx;
        self.graph = graph;
        self.has_packages = new_has_packages;
    }

    /// Implements the in-box `min task run <task> [args...]`: runs the task
    /// in a sandbox of its own and, for a helper that sends its argv, relays
    /// the task's exit code as `exit:<n>` so the helper exits with it.
    /// `trace` is what the request's trace hands the task
    /// ([`run_task_trace`]).
    async fn run_task(
        &mut self,
        stream: &mut UnixStream,
        request: TaskRunRequest,
        trace: TaskTrace,
    ) {
        let task_name = request.task.as_str();
        let relays = request.relays_exit();
        // BCLI-010 (T62): a relaying helper prints `err:` lines on stderr,
        // and an older one prints only `msg:` lines.
        let note_tag = if relays { "err" } else { "msg" };
        let (ctx, graph, _) = match self.refresh_tagged(stream, note_tag).await {
            Ok(v) => v,
            Err(e) => {
                return relay_refusal_exit(stream, relays, task_name, refusal_exit_code(&e));
            }
        };
        let mut ctx = self.task_context(ctx, task_name);
        // Under the switch the run's boxes, one after another, are in a
        // slot of their own beside the session's.
        if crate::box_runtime::chosen_box_launcher()
            == crate::box_runtime::BoxLauncherChoice::Boxlaunch
            && let Some(slot) = crate::box_runtime::take_id_slot()
        {
            ctx = ctx.with_id_slot(slot);
        }

        let (mut task, mut graph) = match ctx.task(graph, task_name) {
            Err(e) => {
                Self::write_error_tagged(&e, stream, note_tag);
                return relay_refusal_exit(stream, relays, task_name, refusal_exit_code(&e));
            }
            Ok(None) => {
                let _ = writeln!(stream, "error: no such task '{}'", one_line(task_name));
                return relay_refusal_exit(stream, relays, task_name, EXIT_NOT_FOUND);
            }
            Ok(Some(v)) => v,
        };

        // inbox#602: the task comes from the box's own minimal.toml, which
        // anything in the box can edit, and no policy judged its attachments. Only
        // entries under `~/`, the session's home, are mounted.
        if let Err(refusal) =
            crate::task_attachments::refuse_attachments_outside_home(task_name, &task.attachment)
        {
            let _ = writeln!(stream, "error: {refusal}");
            return relay_refusal_exit(stream, relays, task_name, EXIT_CONFIG);
        }

        // BCLI-010 (T62): the laptop refuses an argument that is not valid
        // UTF-8 before the task runs, so the in-box run does as well.
        if relays && request.invalid_arg {
            let _ = writeln!(stream, "{}", invalid_arg_refusal(task_name));
            return relay_refusal_exit(stream, relays, task_name, EXIT_USAGE);
        }

        let parsed_args = if !task.args.is_empty() {
            let parsed = match &request.args {
                TaskRunArgs::Line(line) => task.args.parse(line),
                TaskRunArgs::Argv(argv) => task
                    .args
                    .parse_argv_named(&format!("min task run {task_name}"), argv.iter()),
            };
            match parsed {
                Err(e) => {
                    for line in format!("{}", e.render().ansi()).lines() {
                        let _ = writeln!(stream, "{note_tag}:{line}");
                    }
                    let _ = writeln!(stream, "error: failed parsing arguments for task");
                    return relay_refusal_exit(stream, relays, task_name, EXIT_USAGE);
                }
                Ok(args) => Some(args),
            }
        } else {
            None
        };

        // The caller's own values for the task's `inherit` variables, after
        // the names the client's `[vars] ignore` matched are gone. The
        // daemon's environment is not the caller's, so it never fills one.
        // A variable the caller does not set, or sets to a value that is not
        // valid UTF-8, refuses the run with the text the laptop's `min task
        // run` prints for both.
        if let Err(name) = run_task_vars(&mut task.vars, relays, &request) {
            let _ = writeln!(stream, "{}", inherit_refusal(task_name, &name));
            return relay_refusal_exit(stream, relays, task_name, EXIT_USAGE);
        }
        run_task_trace(&mut task.vars, mlog::otel::exporting(), trace, &request.env);
        let start_dir = match start_dir_in_box(
            task.inherit_cwd,
            request.cwd.as_deref(),
            self.working.as_utf8_path().as_std_path(),
        ) {
            Ok(dir) => dir,
            Err(notice) => {
                let _ = writeln!(stream, "{note_tag}:{notice}");
                None
            }
        };

        let Some(session) = self.session.upgrade() else {
            let _ = writeln!(stream, "error: session is gone");
            return relay_refusal_exit(stream, relays, task_name, EXIT_MIN_FAILURE);
        };

        // T123: a helper whose stdin is a pipe or a file forwards it. The
        // task's first invocation gets it on its stdin pipe.
        let forward_stdin = relays && request.stdin;
        tracing::info!(
            task = %task_name,
            stdin_forwarded = forward_stdin,
            "in-box task run starts",
        );
        let mut forwarded: Option<crate::exec::ForwardedStdin> = None;
        // BOX-013: held until the run's exit is sent, so a stop of the box
        // waits for that before it signals the in-box helper.
        let task_run = self.session_id.map(crate::box_runtime::begin_task_run);

        // `Ok(false)`: the run was refused and the refusal, with its exit
        // code for a relaying helper, is already sent.
        let result: Result<bool, Error> = async {
            // A task started from inside the session is a PTask of that
            // session's mode too (017-005).
            let gone = |e: std::io::Error| Error::IO("reading the session", Default::default(), e);
            // Two statements: `mctx::Error` is not `Send`, and one expression
            // would hold it across the second await in a spawned future.
            let record = session.record().await.map_err(gone)?;
            let switch = session.net_switch().await.map_err(gone)?;
            let opt_out = session.deny_all_opt_out().await.map_err(gone)?;
            // NET-079: a host-address task runs in the leaf of its box, so
            // its plan follows the verdict of that leaf.
            let network = crate::exec::task_network_in_box_leaf(
                &record,
                &switch,
                boxes::EGRESS_DEFAULT_PHASE,
                opt_out,
                ctx.classifier_leaf(),
            );
            let mut env = ctx
                .make_env_with_network(
                    task_name,
                    &mut graph,
                    // The session layout ignores this. `start_dir` places
                    // an `inherit_cwd` task.
                    None,
                    task.state_key.as_ref(),
                    Some(&task.attachment),
                    Some(&task.vars),
                    task.packages.clone(),
                    network,
                    // The session's own home, not the daemon's. `minimald` is
                    // pid 1 with `HOME=/` inside the guest, so the ambient
                    // home would expand a package's `~/.claude.json` onto the
                    // read-only rootfs (#1204); the session has a real,
                    // writable home and this channel already holds it.
                    mctx::AttachmentHome::Session(self.home.clone()),
                    mctx::WdLayout::Session {
                        home: self.home.as_utf8_path().to_path_buf().into(),
                        working: self.working.as_utf8_path().to_path_buf().into(),
                    },
                )
                .await?;

            let (interactive, invocations) =
                env.task_invocations(&task, parsed_args.as_ref()).await?;
            if interactive {
                let _ = writeln!(
                    stream,
                    "error: cannot run interactive tasks from within an environment"
                );
                relay_refusal_exit(stream, relays, task_name, EXIT_USAGE);
                return Ok(false);
            }

            // Under the switch, each invocation's box is the box launcher's,
            // for every task: the same lines, exit and stdin as the run path
            // below, and the same record against the task run.
            if crate::box_runtime::chosen_box_launcher()
                == crate::box_runtime::BoxLauncherChoice::Boxlaunch
            {
                relay_task_boxes(
                    invocations.len(),
                    PlannedTaskBoxes {
                        env: &mut env,
                        invocations: &invocations,
                        dir: start_dir.as_deref(),
                        task_run: task_run.as_ref().map(crate::box_runtime::TaskRun::id),
                    },
                    stream,
                    note_tag,
                    task_name,
                    forward_stdin.then_some(&mut forwarded),
                    HELPER_HANGUP_GRACE,
                )
                .await
            } else {
                run_invocations_relayed(
                    &mut env,
                    stream,
                    note_tag,
                    task_name,
                    invocations,
                    start_dir.clone(),
                    forward_stdin,
                    &mut forwarded,
                    task_run.as_ref().map(crate::box_runtime::TaskRun::id),
                    HELPER_HANGUP_GRACE,
                )
                .await
            }
        }
        .await;

        Self::end_task_run(
            stream,
            relays,
            note_tag,
            task_name,
            result,
            forwarded.as_mut(),
        );
        drop(task_run);
        if let Some(forwarded) = forwarded {
            let _ = spawn_blocking(move || forwarded.finish(FORWARDED_STDIN_CLOSE_WAIT)).await;
        }
    }

    /// The context an in-box task run uses: `ctx` kept in the classifier
    /// leaf of this box, when the host placed the box in one (NET-079). The
    /// task env the context makes then joins that leaf, so the box's egress
    /// verdict decides the task's connections, the same as for a process the
    /// box itself starts. Logs the leaf the task runs in.
    fn task_context(&self, ctx: Context, task_name: &str) -> Context {
        let ctx = match self.classifier_leaf.clone() {
            Some(leaf) => ctx.with_classifier_leaf(leaf),
            None => ctx,
        };
        match ctx.classifier_leaf() {
            Some(leaf) => tracing::info!(
                box_name = %self.name,
                task = %task_name,
                leaf = %leaf.dir().display(),
                "running an in-box task in the box's classifier leaf",
            ),
            None => tracing::info!(
                box_name = %self.name,
                task = %task_name,
                leaf = "none",
                "running an in-box task with no classifier leaf, because the box has none",
            ),
        }
        ctx
    }

    /// Sends the end of a task run: its exit code for a relaying helper,
    /// or the error that ended it. `Ok(false)` is a run whose refusal is
    /// already sent.
    fn end_task_run(
        stream: &mut UnixStream,
        relays: bool,
        note_tag: &str,
        task_name: &str,
        result: Result<bool, Error>,
        forwarded: Option<&mut crate::exec::ForwardedStdin>,
    ) {
        if matches!(result, Ok(false)) {
            return;
        }
        let mut result = result.map(|_| ());
        // A stdin that stopped before its end, while the task read it, fails
        // a run that passed: the task did not get all of its input. A run
        // that failed keeps its own error, so the task's exit code stays.
        if let Some(error) = forwarded.and_then(|f| f.failure()) {
            tracing::warn!(task = %task_name, %error, "the forwarded stdin stopped before its end");
            if result.is_ok() {
                result = Err(forwarded_stdin_error(&error));
            }
        }
        if relays && let Some(code) = relayed_exit_code(&result) {
            // BCLI-010 (T62): the helper exits with this code, so a task
            // box's entrypoint ends with the task's own status.
            tracing::info!(
                task = %task_name,
                exit_code = code,
                "relaying a task's exit code to the in-box min helper",
            );
            let _ = writeln!(stream, "exit:{code}");
            return;
        }
        if let Err(e) = result {
            Self::write_error_tagged(&e, stream, note_tag);
            relay_refusal_exit(stream, relays, task_name, refusal_exit_code(&e));
        }
    }

    /// Implements `min build [--verbose] [--rebuild] pkgs...`: kicks off
    /// a session side-op build and streams its progress back to the client
    /// until the build completes.
    async fn run_build(&mut self, stream: &mut UnixStream, args: &str) {
        let mut flag_verbose = false;
        let mut flag_rebuild = false;
        let mut pkgs: Vec<String> = Vec::new();

        for token in args.split_whitespace() {
            match token {
                "--verbose" => flag_verbose = true,
                "--rebuild" => flag_rebuild = true,
                _ => pkgs.push(token.to_string()),
            }
        }

        let Some(session) = self.session.upgrade() else {
            let _ = writeln!(stream, "error: session is gone");
            return;
        };

        let mut events = match session.start_build(flag_rebuild, pkgs).await {
            Ok(rx) => rx,
            Err(e) => {
                let _ = writeln!(stream, "error: {e}");
                return;
            }
        };

        use crate::box_ops::{BuildOutcome, BuildUpdate};
        let mut renderer = orchestrator::BuildRenderer::new(flag_verbose);
        let mut outcome = None;
        // The same meter as `min add`. Unscoped: this build runs on the
        // session's own side-op, so every package row on the tree is its.
        let progress = crate::sandbox_progress::SandboxProgress::new(self.ctx.op_tracker(), None);
        let updates = futures::stream::poll_fn(|cx| events.poll_recv(cx));
        crate::sandbox_progress::relay(stream, progress, updates, |update, progress, stream| {
            match update {
                BuildUpdate::Event(event) => {
                    if let Some(line) = renderer.render(event) {
                        progress.message(stream, &line.text);
                    }
                }
                BuildUpdate::Finished(o) => outcome = Some(o),
            }
        })
        .await;

        // Report the propagated outcome; only success claims completion.
        match outcome {
            Some(BuildOutcome::Success) => {
                let _ = writeln!(stream, "msg:build finished");
            }
            Some(BuildOutcome::Failed(e)) => {
                let _ = writeln!(stream, "error: build failed: {e}");
            }
            Some(BuildOutcome::Cancelled) => {
                let _ = writeln!(stream, "error: build cancelled");
            }
            // The channel closed without a terminal update — the side-op died
            // before reporting (e.g. the actor was torn down mid-build).
            None => {
                let _ = writeln!(stream, "error: build ended without reporting an outcome");
            }
        }
    }

    /// Implements `min materialize --output <path> [--arch <arch>] <name>`.
    ///
    /// The side-op streams the artifact's bytes rather than writing a file, so
    /// landing it is this transport's job. `request` carries the helper's
    /// sandbox working directory ahead of the arguments, so `--output` resolves
    /// where the user typed it and lands under `/workbench` or `/home` — the
    /// two directories the daemon and the sandbox share ([`create_artifact`]).
    async fn run_materialize(&mut self, stream: &mut UnixStream, request: &str) {
        use crate::box_ops::{MaterializeOutcome, MaterializeUpdate};
        use tokio::io::AsyncWriteExt as _;

        let prepared: Result<_, String> = async {
            let MaterializeArgs { opts, output } = MaterializeArgs::from_request(request)?;
            let session = self.session.upgrade().ok_or("session is gone")?;
            let file = create_artifact(&self.working, &self.home, &output)
                .await
                .map_err(|e| format!("creating {output}: {e}"))?;
            let updates = session
                .start_materialize(opts)
                .await
                .map_err(|e| e.to_string())?;
            Ok((output, file, updates))
        }
        .await;
        let (output, mut file, mut updates) = match prepared {
            Ok(prepared) => prepared,
            Err(msg) => {
                let _ = writeln!(stream, "error: {msg}");
                return;
            }
        };

        let mut outcome = None;
        let mut write_err = None;
        while let Some(update) = updates.recv().await {
            match &update {
                MaterializeUpdate::Chunk(bytes) => {
                    if let Err(e) = file.write_all(bytes).await {
                        // Returning drops the receiver, which poisons the
                        // assembly's writer — no point building the rest of an
                        // artifact that has nowhere to land.
                        write_err = Some(e.to_string());
                        break;
                    }
                }
                MaterializeUpdate::Finished(o) => outcome = Some(o.clone()),
                MaterializeUpdate::Event(_) => {}
            }
            for line in update.render() {
                let _ = writeln!(stream, "msg:{line}");
            }
        }

        if let Some(msg) = write_err {
            let _ = writeln!(stream, "error: writing {output}: {msg}");
            return;
        }
        let (status, message) = MaterializeOutcome::summarize(outcome.as_ref());
        if status != 0 {
            let _ = writeln!(stream, "error: {message}");
            return;
        }

        // A `tokio::fs::File` completes its writes in the background; dropping
        // one unflushed truncates the artifact silently.
        if let Err(e) = file.flush().await {
            let _ = writeln!(stream, "error: writing {output}: {e}");
            return;
        }
        // The byte stream carries no mode, so a raw-file output needs the
        // source's back or an extracted binary arrives without its executable
        // bit. On the fd, so it cannot land on a path swapped underneath us.
        if let Some(MaterializeOutcome::Completed {
            mode: Some(mode), ..
        }) = outcome
            && let Err(e) = file
                .set_permissions(Permissions::from_mode(mode & 0o777))
                .await
        {
            let _ = writeln!(stream, "error: setting mode on {output}: {e}");
            return;
        }

        let _ = writeln!(stream, "msg:{message} to {output}");
    }

    /// Handles the box's own `min net expose <port>` (NET-043): the request a
    /// process inside the box sends to publish one of its ports. The session
    /// that owns this channel decides it against the box's `dynamic_ingress`
    /// setting and publishes when it allows (NET-044); the reply carries the
    /// address the port was published on and, said honestly, whether a
    /// connection to it is answered by the box yet — bound on the host, but
    /// a port the box did not declare waits for its relay gate to admit it,
    /// and until then the relay answers, not the box — or the typed
    /// refusal's own reason.
    ///
    /// A box decided `ask` makes this wait (NET-045): the session routes the
    /// ask to whoever is attached — this peer's own terminal, when it is the
    /// client the human answered from — and the reply that lands here is the
    /// applied answer: the mapping the human allowed, or the typed refusal
    /// for a deny and for nobody being attached to answer.
    ///
    /// One info line per request on every path (NET-044's observability): the
    /// actor logs each request it sees, and this channel logs the ones no
    /// actor can — a port that is not a number, a session that is gone, an
    /// actor that dropped a request's reply channel before answering, and
    /// the record the actor could not read, whose line the actor cannot
    /// write because the box's name lives in that record and this channel
    /// holds its own copy. Every line names the box, the port as given, and
    /// the outcome.
    async fn expose_port(&self, stream: &mut UnixStream, port: &str) {
        let port_number = match port.parse::<u16>() {
            Ok(number) => number,
            Err(_) => {
                tracing::info!(
                    name = %self.name,
                    port = %port,
                    outcome = "refused",
                    reason = %format_args!("'{port}' is not a port number"),
                    "dynamic ingress expose"
                );
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the reply channel is best-effort: a peer that sent no port \
                              number may be gone before the reply lands, and there is \
                              nowhere to report that to"
                )]
                let _ = writeln!(stream, "error: '{port}' is not a port number");
                return;
            }
        };
        let session = match self.session.upgrade() {
            Some(session) => session,
            None => {
                tracing::info!(
                    name = %self.name,
                    port = %port,
                    outcome = "refused",
                    // `%format_args!` keeps the reason unquoted, the shape the
                    // other expose lines print.
                    reason = %format_args!("the session is gone"),
                    "dynamic ingress expose"
                );
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the reply channel is best-effort: a peer may be gone before \
                              the reply lands, and there is nowhere to report that to"
                )]
                let _ = writeln!(stream, "error: session is gone");
                return;
            }
        };
        match session.expose_dynamic(port_number).await {
            Ok(mapping) => {
                // The publish admitted the port at the box's relay gate
                // before it answered (NET-044), so the port is reachable
                // now; nothing listening on it yet is answered by the box's
                // own kernel, not by the gate.
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the reply channel is best-effort: a peer may be gone before \
                              the reply lands, and there is nowhere to report that to"
                )]
                let _ = writeln!(
                    stream,
                    "msg:published port {} at {}",
                    mapping.internal_port, mapping.local
                );
            }
            Err(failure) => {
                // The failures no actor could name, so this channel writes
                // their lines itself: the record-read failure reached the
                // actor but its line cannot be written there — the box's
                // name lives in the record it could not read — and the
                // dead-actor failure never reached one at all. Every other
                // failure already left its line in the actor, which saw the
                // record; logging here too would make two lines for one
                // request.
                let line = match &failure {
                    crate::net::policy::ExposeFailure::RecordUnreadable { .. }
                    | crate::net::policy::ExposeFailure::ActorGone { .. } => {
                        tracing::info!(
                            name = %self.name,
                            port = %port,
                            outcome = "refused",
                            reason = %failure,
                            "dynamic ingress expose"
                        );
                        format!("error: {failure}")
                    }
                    // A refusal names its way forward with the box's name
                    // and the port asked for. The name is the record's, read
                    // now: this channel's own copy is the creation-time one,
                    // and `min session rename` has moved on from it by the
                    // time a later request lands. The record's network mode
                    // decides which way forward is open. A host-address
                    // box's port needs no exposing at all, and a port the
                    // box's own listening process has published already is
                    // published: each is the goal met rather than an error,
                    // so it is a plain message and the helper exits 0.
                    crate::net::policy::ExposeFailure::Refused(refusal) => {
                        let (box_name, network) = match session.record().await {
                            Ok(record) => (
                                record.name.unwrap_or_else(|| self.name.clone()),
                                record.network,
                            ),
                            Err(_) => (self.name.clone(), boxes::NetworkMode::OwnIp),
                        };
                        let text = refusal.for_caller(&box_name, network, port_number);
                        if matches!(
                            refusal,
                            crate::net::policy::ExposeRefusal::NeedsNoExposing { .. }
                                | crate::net::policy::ExposeRefusal::ListenPublished { .. }
                        ) {
                            format!("msg:{text}")
                        } else {
                            format!("error: {text}")
                        }
                    }
                    crate::net::policy::ExposeFailure::Publish { .. } => {
                        format!("error: {failure}")
                    }
                };
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the reply channel is best-effort: a peer may be gone before \
                              the reply lands, and there is nowhere to report that to"
                )]
                let _ = writeln!(stream, "{line}");
            }
        }
    }

    /// Refuses the box's `min net expose --public [<port>]` (NET-145): this
    /// host has no public surface, so nothing is published, neither locally
    /// nor publicly. The request is never handed to the session, so no
    /// mapping can result from it. One info line names the box, the port as
    /// given (empty when none was given), the outcome and the reason.
    fn refuse_public_expose(&self, stream: &mut UnixStream, port: &str) {
        tracing::info!(
            name = %self.name,
            port = %port,
            outcome = "refused: public exposure",
            reason = %format_args!("public exposure is not available on this host"),
            "dynamic ingress expose"
        );
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the reply channel is best-effort: a peer may be gone before the reply \
                      lands, and there is nowhere to report that to"
        )]
        let _ = writeln!(
            stream,
            "error: public exposure is not available on this host. Nothing was published."
        );
    }

    /// Writes an [`mctx::Error`] to the client as `msg:` lines (preserving its
    /// multi-line, richly-formatted report) followed by an `error:` terminator.
    fn write_error(e: &Error, stream: &mut UnixStream) {
        Self::write_error_tagged(e, stream, "msg");
    }

    /// [`Self::write_error`] with its report lines sent under `tag`: `err:`
    /// for a helper that prints them on stderr.
    fn write_error_tagged(e: &Error, stream: &mut UnixStream, tag: &str) {
        for line in e.to_string().split('\n') {
            let _ = writeln!(stream, "{tag}:{line}");
        }
        let _ = writeln!(stream, "error: sandbox command failed.");
    }

    /// Refreshes and returns internals by re-reading the minimal.toml.
    ///
    /// The returned graph carries the session's own top-levels, not the ones a
    /// fresh parse hands out: [`Self::install`] reads `top_levels` as the set
    /// of packages already injected into the live rootfs, so a refresh that
    /// reset it would either re-inject everything or (worse) claim packages are
    /// present that never were.
    async fn refresh(
        &mut self,
        stream: &mut UnixStream,
    ) -> Result<(Context, Graph, HashSet<BuildSpecRef>), ()> {
        self.refresh_tagged(stream, "msg").await.map_err(|_| ())
    }

    /// [`Self::refresh`] with a failure's report lines sent under `tag`. A
    /// failure comes back as the `Error` it reported.
    async fn refresh_tagged(
        &mut self,
        stream: &mut UnixStream,
        tag: &str,
    ) -> Result<(Context, Graph, HashSet<BuildSpecRef>), Error> {
        let error = |e: Error, stream: &mut UnixStream| {
            Self::write_error_tagged(&e, stream, tag);
            Err(e)
        };

        let mut ctx = match self.ctx.cloned_reinit() {
            Err(e) => return error(e, stream),
            Ok(ctx) => ctx,
        };
        let mut graph = match ctx.graph_from_all_packages() {
            Err(e) => return error(e, stream),
            Ok(g) => g,
        };

        // Recompute BuildSpecRefs for the new graph.
        let no_such = |name: String| Error::Graph(Box::new(graph::Error::NoSuchPkg { name }));
        let new_top_levels: Vec<BuildSpecRef> =
            match Self::remap_refs(&self.graph, &graph, &self.graph.top_levels) {
                Err(name) => return error(no_such(name), stream),
                Ok(v) => v,
            };
        let new_has_packages: HashSet<BuildSpecRef> =
            match Self::remap_refs(&self.graph, &graph, &self.has_packages) {
                Err(name) => return error(no_such(name), stream),
                Ok(v) => v,
            };
        graph.top_levels = new_top_levels;

        Ok((ctx, graph, new_has_packages))
    }

    /// Re-resolves refs taken against `from` into refs against `to`. Refs are
    /// graph-local, so the only identity that survives a re-parse is the
    /// package name; a name `to` no longer declares comes back as `Err`.
    fn remap_refs<'a, C: FromIterator<BuildSpecRef>>(
        from: &Graph,
        to: &Graph,
        bsrs: impl IntoIterator<Item = &'a BuildSpecRef>,
    ) -> Result<C, String> {
        bsrs.into_iter()
            .map(|bsr| {
                let name = &from.get(bsr).expect("bsrs always exist").name;
                to.by_name(name).copied().ok_or_else(|| name.clone())
            })
            .collect()
    }
}

/// Names of `pkgs` and of everything building or running them needs: the
/// packages an install's progress meter reports on.
fn install_scope(graph: &Graph, pkgs: &[(&str, BuildSpecRef)]) -> HashSet<String> {
    let top_levels: Vec<BuildSpecRef> = pkgs.iter().map(|(_n, bsr)| *bsr).collect();
    let deps = Transitives::for_toplevels(graph, top_levels.clone(), true);
    top_levels
        .iter()
        .chain(deps.keys())
        .filter_map(|bsr| graph.get(bsr).map(|b| b.name.clone()))
        .collect()
}

/// A parsed `min materialize` invocation: what to materialize, plus where in
/// the session to put it.
#[derive(Debug, PartialEq)]
struct MaterializeArgs {
    opts: crate::box_ops::MaterializeOpts,
    /// Where the artifact lands, as an absolute path in the *sandbox* —
    /// resolved against the sandbox cwd, and not yet tied to a daemon
    /// directory. [`sandbox_to_daemon`] decides which one it names.
    output: SandboxAbsPath,
}

impl MaterializeArgs {
    /// Parses a `materialize%<cwd>%<args>` request line. The cwd is its own
    /// field rather than a flag so no user argument can be mistaken for it.
    fn from_request(request: &str) -> Result<Self, String> {
        let Some((cwd, args)) = request.split_once('%') else {
            return Err("malformed materialize request: no working directory".to_string());
        };
        Self::from_args(Utf8Path::new(cwd), args)
    }

    /// Mirrors the clap interface of `mip materialize`: a required
    /// `-o`/`--output <PATH>`, an optional `--arch <ARCH>`, and exactly one
    /// bare `<OUTPUT_NAME>`, with both `--flag value` and `--flag=value`
    /// accepted. `--output` departs from `mip`'s: it resolves against `cwd`
    /// ([`resolve_output`]) and must land under `/workbench` or `/home`
    /// ([`create_artifact`]).
    fn from_args(cwd: &Utf8Path, args: &str) -> Result<Self, String> {
        let mut output: Option<String> = None;
        let mut arch: Option<String> = None;
        let mut names: Vec<String> = Vec::new();

        let mut tokens = args.split_whitespace();
        while let Some(token) = tokens.next() {
            let (flag, inline) = match token.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (token, None),
            };
            // Takes the flag's value from `=` when it was attached, otherwise
            // from the next token.
            let mut value = |flag: &str| match inline {
                Some(v) => Ok(v.to_string()),
                None => tokens
                    .next()
                    .map(str::to_string)
                    .ok_or_else(|| format!("`{flag}` requires a value")),
            };

            match flag {
                "-o" | "--output" => output = Some(value(flag)?),
                "--arch" => arch = Some(value(flag)?),
                // Any leading dash, as `min check` does. A typo falling
                // through to the positional would read as a second output
                // name, and the error has to name the typo, not the count.
                flag if flag.starts_with('-') => {
                    return Err(format!(
                        "unknown flag `{flag}` (expected --output or --arch)"
                    ));
                }
                _ => names.push(token.to_string()),
            }
        }

        let output = output.ok_or("`min materialize` requires --output <PATH>")?;
        let output = resolve_output(cwd, Utf8Path::new(output.as_str()))?;

        let output_name = match names.len() {
            1 => names.remove(0),
            0 => return Err("`min materialize` requires the name of an output".to_string()),
            _ => {
                return Err(format!(
                    "expected one output name, got {}",
                    names.join(", ")
                ));
            }
        };

        Ok(Self {
            opts: crate::box_ops::MaterializeOpts { output_name, arch },
            output,
        })
    }
}

/// Resolves a `--output` path typed inside the sandbox — absolute, or relative
/// to `cwd`, the directory the user typed it in — to an absolute path in the
/// sandbox's mount namespace.
///
/// Which daemon directory it lands in is [`sandbox_to_daemon`]'s decision, so
/// nothing is stripped here.
fn resolve_output(cwd: &Utf8Path, output: &Utf8Path) -> Result<SandboxAbsPath, String> {
    let absolute = if output.is_absolute() {
        output.to_path_buf()
    } else {
        if output.as_str().is_empty() {
            return Err("`--output` is empty".to_string());
        }
        if !cwd.is_absolute() {
            return Err(format!(
                "cannot resolve `--output {output}`: \
                 the working directory `{cwd}` is not an absolute path"
            ));
        }
        cwd.join(output)
    };
    // Normalize here so `sandbox_to_daemon`'s prefix match is sound:
    // `/workbench/../etc/passwd` must not pass on its first component.
    // Lexical, not `canonicalize` — this is a sandbox path, and the artifact
    // does not exist yet. `create_under` makes the on-disk check.
    SandboxAbsPath::try_new(normalize_absolute(&absolute))
        .map_err(|e| format!("`--output` is not a usable path: {e}"))
}

/// Resolves `.` and `..` textually. A `..` at the root stays there, so an
/// escape can only show up as a path failing the workspace prefix check.
pub(crate) fn normalize_absolute(path: &Utf8Path) -> Utf8PathBuf {
    let mut out = Utf8PathBuf::new();
    for component in path.components() {
        match component {
            camino::Utf8Component::CurDir => {}
            camino::Utf8Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_str()),
        }
    }
    out
}

/// Creates the file an artifact named by `path` should be written to.
///
/// Picks the session directory `path` falls under — [`WORKSPACE_ROOT`] maps to
/// `working`, [`HOME_ROOT`] to `home` — and creates the directories leading to
/// the destination. These two are the only directories a sandbox path and the
/// daemon share, so anything else is refused rather than redirected:
/// `/tmp/x.tar` names a file in the *sandbox*, which the daemon cannot write.
///
/// This is the one realm crossing a destination makes, and it is where the
/// result is checked to really be inside the directory it named.
/// [`resolve_output`] rules out escapes spelled with `..`, but it reasons about
/// the sandbox's namespace and cannot see symlinks: the parent is canonicalized
/// and checked, and the file opened `O_NOFOLLOW` so a link at the destination
/// itself is refused at open time. The daemon is not confined to the sandbox,
/// so either would otherwise have it writing wherever the link leads.
///
/// The bytes are written straight into the returned file: it is the artifact,
/// not a staging copy, so a run that fails partway leaves a partial file.
async fn create_artifact(
    working: &DaemonAbsPath,
    home: &DaemonAbsPath,
    path: &SandboxAbsPath,
) -> std::io::Result<tokio::fs::File> {
    let invalid = |msg: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg);

    let (base, rel) = [(WORKSPACE_ROOT, working), (HOME_ROOT, home)]
        .into_iter()
        .find_map(|(root, base)| Some((base, path.as_utf8_path().strip_prefix(root).ok()?)))
        .ok_or_else(|| {
            invalid(format!(
                "`{path}` is outside the session's {WORKSPACE_ROOT} and {HOME_ROOT}"
            ))
        })?;
    // Stripping a root off itself leaves nothing to name a file with.
    if rel.as_str().is_empty() {
        return Err(invalid(format!(
            "`{path}` is a session directory, not a file"
        )));
    }
    // The typed join keeps the destination anchored: `DaemonAbsPath::join`
    // takes a `DaemonRelPath`, where joining a raw string could replace the
    // root outright. `try_new` re-checks that the remainder is relative and
    // `..`-free — `resolve_output` normalized it, and this is the proof.
    let rel = DaemonRelPath::try_new(rel)
        .map_err(|e| invalid(format!("`{path}` cannot be resolved on the daemon: {e}")))?;
    let dest = base.join(&rel);

    let (parent, file_name) = match (
        dest.as_utf8_path().parent(),
        dest.as_utf8_path().file_name(),
    ) {
        (Some(parent), Some(file_name)) => (parent, file_name),
        _ => return Err(invalid(format!("`{path}` does not name a file"))),
    };
    // `base` is canonicalized too: it may itself be reached through a symlink
    // (`/var` -> `/private/var`), which would fail a textual comparison.
    let real_base = canonicalize_utf8(base.as_utf8_path())?;
    let contained = |dir: &Utf8Path| -> std::io::Result<Utf8PathBuf> {
        let real = canonicalize_utf8(dir)?;
        if !real.starts_with(&real_base) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("`{path}` resolves to `{real}`, outside `{base}`"),
            ));
        }
        Ok(real)
    };

    // Check the deepest directory that already exists *before* creating
    // anything: `create_dir_all` through a symlinked parent would otherwise
    // materialize directories outside the session before the check refused.
    let existing = parent
        .ancestors()
        .find(|dir| dir.exists())
        .ok_or_else(|| invalid(format!("`{path}` has no existing parent directory")))?;
    contained(existing)?;

    tokio::fs::create_dir_all(parent).await?;
    // Re-checked after creating: `create_dir_all` only makes real directories,
    // but the check above and this are not one atomic step.
    let real_parent = contained(parent)?;

    tokio::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(real_parent.join(file_name))
        .await
}

/// [`std::fs::canonicalize`] keeping the path UTF-8.
fn canonicalize_utf8(path: &Utf8Path) -> std::io::Result<Utf8PathBuf> {
    let canonical = std::fs::canonicalize(path.as_std_path())?;
    Utf8PathBuf::from_path_buf(canonical)
        .map_err(|p| std::io::Error::other(format!("path is not utf-8: {}", p.display())))
}

/// Separates the groups of a `run` request: the caller's directory, the
/// task with its argv, and the caller's environment. `env_min_helper.sh`
/// (`__min_run_request`) writes it.
const RUN_GROUP_SEP: char = '\u{1e}';
/// Separates the items inside one group of a `run` request.
const RUN_ITEM_SEP: char = '\u{1f}';
/// The flag in a `run` request's fourth group that says the helper
/// forwards its stdin to the task (T123).
const RUN_STDIN_FLAG: &str = "stdin";
/// How long a run that forwarded its stdin waits, after its last line,
/// for the helper to close the connection. The channel answers one request
/// at a time, so a helper that never closes must not hold it.
const FORWARDED_STDIN_CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The task arguments of a `run` request.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TaskRunArgs {
    /// A helper from before the argv form: the rest of the line after the
    /// task name, split by shell rules. Such a helper reads no `exit:` line.
    Line(String),
    /// The caller's argv after the task name, one item per argument.
    Argv(Vec<String>),
}

/// What the in-box `min task run` asks of the channel.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TaskRunRequest {
    task: String,
    args: TaskRunArgs,
    /// The caller's `$PWD` inside the box. `None` from an older helper.
    cwd: Option<String>,
    /// The caller's exported environment.
    env: BTreeMap<String, String>,
    /// The names in `env` whose value held a byte that is not valid UTF-8.
    invalid_env: BTreeSet<String>,
    /// Whether an argument after the task name held such a byte.
    invalid_arg: bool,
    /// Whether the helper forwards its stdin to the task: a fourth group
    /// that names `stdin` (T123). It sends that stdin on the connection
    /// after the channel's `stdin:` line, up to its EOF.
    stdin: bool,
}

impl TaskRunRequest {
    /// Parses the data after `run%`. A request with no group separator is
    /// the older `<task> <args>` form.
    fn parse(request: &str) -> Self {
        let Some((cwd, rest)) = request.split_once(RUN_GROUP_SEP) else {
            let (task, args) = request.split_once(' ').unwrap_or((request, ""));
            return Self {
                task: task.to_string(),
                args: TaskRunArgs::Line(args.to_string()),
                cwd: None,
                env: BTreeMap::new(),
                invalid_env: BTreeSet::new(),
                invalid_arg: false,
                stdin: false,
            };
        };
        let (argv, env) = rest.split_once(RUN_GROUP_SEP).unwrap_or((rest, ""));
        let (env, flags) = env.split_once(RUN_GROUP_SEP).unwrap_or((env, ""));
        let stdin = flags.split(RUN_ITEM_SEP).any(|flag| flag == RUN_STDIN_FLAG);
        let mut argv = argv.split(RUN_ITEM_SEP).map(unescape_run_item);
        let task = argv.next().unwrap_or_default();
        let env = env
            .split(RUN_ITEM_SEP)
            .filter(|item| !item.is_empty())
            .filter_map(|item| {
                let item = unescape_run_item(item);
                let (name, value) = item.split_once('=')?;
                Some((name.to_string(), value.to_string()))
            })
            .collect();
        Self {
            task,
            args: TaskRunArgs::Argv(argv.collect()),
            cwd: Some(unescape_run_item(cwd)),
            env,
            invalid_env: BTreeSet::new(),
            invalid_arg: false,
            stdin,
        }
    }

    /// Records which args and env values held a byte that is not valid
    /// UTF-8. `data` is the raw form of the data [`TaskRunRequest::parse`]
    /// read. The separators and escapes are ASCII, so an item is invalid
    /// exactly when its raw bytes are.
    fn mark_invalid_bytes(&mut self, data: &[u8]) {
        if !self.relays_exit() {
            return;
        }
        let group_sep = RUN_GROUP_SEP as u8;
        let item_sep = RUN_ITEM_SEP as u8;
        let mut groups = data.splitn(4, |b| *b == group_sep);
        let _cwd = groups.next();
        let argv = groups.next().unwrap_or_default();
        let env = groups.next().unwrap_or_default();
        self.invalid_arg = argv
            .split(|b| *b == item_sep)
            .skip(1)
            .any(|item| std::str::from_utf8(item).is_err());
        for item in env.split(|b| *b == item_sep) {
            if std::str::from_utf8(item).is_ok() {
                continue;
            }
            let item = unescape_run_item(&String::from_utf8_lossy(item));
            if let Some((name, _)) = item.split_once('=') {
                self.invalid_env.insert(name.to_string());
            }
        }
    }

    /// Whether the helper that sent this reads an `exit:` line.
    fn relays_exit(&self) -> bool {
        matches!(self.args, TaskRunArgs::Argv(_))
    }
}

/// The data after `run%` in a raw request line, past an optional
/// `traceparent%<id>%` or `otel%<value>%` prefix ([`channel_request_span`]).
/// `None` when the line is not a `run` request.
fn run_data_bytes(raw: &[u8]) -> Option<&[u8]> {
    fn split_pct(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
        let at = bytes.iter().position(|b| *b == b'%')?;
        Some((&bytes[..at], &bytes[at + 1..]))
    }
    let (mut method, mut rest) = split_pct(raw)?;
    if method == b"traceparent" || method == OTEL_PREFIX.as_bytes() {
        (_, rest) = split_pct(rest)?;
        (method, rest) = split_pct(rest)?;
    }
    (method == b"run").then_some(rest)
}

/// The refusal for an `inherit` variable the caller does not set, or sets
/// to a value that is not valid UTF-8. The laptop's `min task run` prints
/// the same text for both (`crates/minimal/src/task.rs`).
fn inherit_refusal(task: &str, name: &str) -> String {
    let task = one_line(task);
    let name = one_line(name);
    format!(
        "error: task '{task}' declares `env_vars.{name} = {{ inherit = true }}`, \
         but {name} is not set in this shell; export it before running the task"
    )
}

/// The refusal for an argument that is not valid UTF-8.
fn invalid_arg_refusal(task: &str) -> String {
    format!(
        "error: an argument for task '{}' is not valid UTF-8, so the task did not run",
        one_line(task)
    )
}

/// Reverses the helper's escapes: `\\`, `\n` (newline), `\c` (carriage
/// return), `\u` and `\r` (the two separators).
fn unescape_run_item(item: &str) -> String {
    let mut out = String::with_capacity(item.len());
    let mut chars = item.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('c') => out.push('\r'),
            Some('u') => out.push(RUN_ITEM_SEP),
            Some('r') => out.push(RUN_GROUP_SEP),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// `text` with each control character escaped (`\n`, `\r`, `\u{1b}`), for
/// a name or a path that the channel echoes. A newline in it would start a
/// protocol line of its own, such as `exit:0`.
pub(crate) fn one_line(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return text.into();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out.into()
}

/// Settles an in-box run's task variables: a relaying helper's caller fills
/// the `inherit` ones ([`inherit_from_caller`]).
fn run_task_vars(
    vars: &mut BTreeMap<String, EnvVarValue>,
    relays: bool,
    request: &TaskRunRequest,
) -> Result<(), String> {
    if relays {
        inherit_from_caller(vars, &request.env, &request.invalid_env)?;
    }
    Ok(())
}

/// Adds the trace variables to an in-box run's task variables (TEL-023).
/// The helper hands the exec's `TRACEPARENT` on as the request's trace
/// prefix, but the task runs in a sandbox of its own whose variables are
/// the task's alone. Without this the task got no `TRACEPARENT`, and a
/// `min` it ran started a trace of its own.
///
/// `trace` is what the request's trace hands the task
/// ([`channel_request_span`]): the request span's context, so the task's
/// work is a child of the span that served it, or the opt-out. A helper
/// that opted out (`MINIMAL_OTEL=off`, TEL-045) sends the opt-out on the
/// request itself, so its task gets the marker and no `TRACEPARENT`.
/// `caller` is the helper's exported environment; its marker opts the task
/// out too. With `telemetry_on` false nothing but the marker is added, as
/// [`minimald_rpc::taskenv::trace_env`] decides on the exec path.
fn run_task_trace(
    vars: &mut BTreeMap<String, EnvVarValue>,
    telemetry_on: bool,
    trace: TaskTrace,
    caller: &BTreeMap<String, String>,
) {
    let (traceparent, opted_out) = match trace {
        TaskTrace::OptedOut => (None, true),
        TaskTrace::Parent(traceparent) => (traceparent, minimald_rpc::trace::opted_out(caller)),
    };
    let trace = minimald_rpc::taskenv::trace_env(telemetry_on, traceparent, opted_out);
    for (name, value) in trace {
        vars.insert(name, EnvVarValue::Value(value));
    }
}

/// Gives each `inherit` variable of a task the caller's value. The daemon's
/// own environment never fills one (#585). `Err(name)` names the first
/// `inherit` variable the caller does not set, or sets to a value in
/// `invalid` (one that held a byte that is not valid UTF-8), as the laptop
/// refuses both. A name in `invalid` that the task does not declare is
/// ignored.
fn inherit_from_caller(
    vars: &mut BTreeMap<String, EnvVarValue>,
    caller: &BTreeMap<String, String>,
    invalid: &BTreeSet<String>,
) -> Result<(), String> {
    for (name, value) in vars.iter_mut() {
        if !matches!(value, EnvVarValue::Inherit) {
            continue;
        }
        match caller.get(name) {
            Some(caller_value) if !invalid.contains(name) => {
                *value = EnvVarValue::Value(caller_value.clone());
            }
            _ => return Err(name.clone()),
        }
    }
    Ok(())
}

/// Where an `inherit_cwd` task starts in its sandbox: the caller's `$PWD`
/// when it is a directory under `/workbench` in the session's tree at
/// `working`.
///
/// `Ok(None)` keeps the default `/workbench`. `Err(notice)` also keeps it,
/// with a line for the caller that says why.
fn start_dir_in_box(
    inherit_cwd: bool,
    cwd: Option<&str>,
    working: &Path,
) -> Result<Option<String>, String> {
    let root = format!("/{}", sandbox::SESSION_DEFAULT_WD);
    let Some(cwd) = cwd.filter(|_| inherit_cwd) else {
        return Ok(None);
    };
    let cwd_trimmed = cwd.trim_end_matches('/');
    if cwd_trimmed == root {
        return Ok(None);
    }
    let notice = || {
        format!(
            "{} is not a directory under {root}, so the task runs in {root}.",
            one_line(cwd)
        )
    };
    let Some(rel) = cwd_trimmed.strip_prefix(&format!("{root}/")) else {
        return Err(notice());
    };
    let rel_path = Path::new(rel);
    let plain = rel_path
        .components()
        .all(|c| matches!(c, std::path::Component::Normal(_)));
    if !plain {
        return Err(notice());
    }
    // A symlink the box made can point out of its tree, so resolve it and
    // accept only a directory under the resolved tree.
    let inside = match (
        working.canonicalize(),
        working.join(rel_path).canonicalize(),
    ) {
        (Ok(root_dir), Ok(dir)) => dir.starts_with(&root_dir) && dir.is_dir(),
        _ => false,
    };
    if !inside {
        return Err(notice());
    }
    Ok(Some(format!("{root}/{rel}")))
}

/// The code `min task run` exits with when the task does not exist.
pub(crate) const EXIT_NOT_FOUND: u8 = 4;
/// The code `min task run` exits with when it refuses the task's arguments
/// or an interactive task.
pub(crate) const EXIT_USAGE: u8 = 2;
/// The code `min task run` exits with when `min` itself fails, before or
/// around the task.
const EXIT_MIN_FAILURE: u8 = 125;
/// The code `min task run` exits with when the project configuration
/// (`minimal.toml` or a package file) is not valid.
pub(crate) const EXIT_CONFIG: u8 = 3;

/// The code a refused run exits with for the error that refused it: a
/// configuration error (a package layer included) is [`EXIT_CONFIG`], a
/// missing package, profile or stack is [`EXIT_NOT_FOUND`], and any other
/// error is a failure of `min` itself.
pub(crate) fn refusal_exit_code(e: &Error) -> u8 {
    match e {
        Error::Config(_) | Error::Format(_) | Error::MFile(_) => EXIT_CONFIG,
        Error::Graph(g) => match **g {
            graph::Error::Decode(_)
            | graph::Error::ConflictingPackage { .. }
            | graph::Error::ConflictingProfile { .. }
            | graph::Error::ConflictingStack { .. }
            | graph::Error::ConflictingContainer { .. }
            | graph::Error::UpstreamNotPinned { .. }
            | graph::Error::LinkRefused { .. }
            | graph::Error::NoSuchOutput { .. } => EXIT_CONFIG,
            graph::Error::NoSuchPkg { .. }
            | graph::Error::NoSuchProfile { .. }
            | graph::Error::NoSuchStack { .. } => EXIT_NOT_FOUND,
            graph::Error::Fetch(_) => EXIT_MIN_FAILURE,
        },
        _ => EXIT_MIN_FAILURE,
    }
}

/// Ends a refused run with `exit:<code>` for a helper that relays exit
/// codes. An older helper stops at the `error:` line and gets nothing more.
fn relay_refusal_exit(stream: &mut UnixStream, relays: bool, task: &str, code: u8) {
    if relays {
        tracing::info!(
            task = %task,
            exit_code = code,
            "relaying a refused task run's exit code to the in-box min helper",
        );
        let _ = writeln!(stream, "exit:{code}");
    }
}

/// The code `min task run` exits with for a run's result: 0 for a run that
/// passed, and the failing invocation's code for one that failed. A code
/// outside 1 to 255 becomes 1. `None` for an error that is not the task's
/// own exit, which the channel reports as an error.
fn relayed_exit_code(result: &Result<(), Error>) -> Option<u8> {
    match result {
        Ok(()) => Some(0),
        Err(Error::Execution { code, .. }) => {
            Some(u8::try_from(*code).ok().filter(|c| *c != 0).unwrap_or(1))
        }
        Err(_) => None,
    }
}

/// Runs a task's invocations. [`mctx::Env`] runs them in the box's sandbox.
/// A test gives a runner of its own, so the relay around a run is checked on
/// a host that cannot start a sandbox.
trait InvocationRunner {
    fn run_invocations(
        &mut self,
        invocations: Vec<sandbox::config::Invocation>,
        stdout: &mut StreamWriter,
        stderr: &mut StreamWriter,
        options: sandbox::RunOptions,
    ) -> impl Future<Output = Result<(), Error>> + Send;
}

impl InvocationRunner for mctx::Env<'_> {
    async fn run_invocations(
        &mut self,
        invocations: Vec<sandbox::config::Invocation>,
        stdout: &mut StreamWriter,
        stderr: &mut StreamWriter,
        options: sandbox::RunOptions,
    ) -> Result<(), Error> {
        self.run_with_options(invocations, Some(stdout), Some(stderr), options)
            .await
    }
}

/// Runs a task's invocations through the one run path, with its output
/// relayed to `stream` as `msg:` and `<note_tag>:` lines. `start_dir` and
/// `forward_stdin` set the run options. A forwarded stdin that started is
/// left in `forwarded`. `Ok(true)` is a run that passed. The caller sends
/// the exit line with [`BoxChannel::end_task_run`]. With `task_run`, each
/// invocation's container is recorded against that run of its box while it
/// runs ([`task_container_hook`]), so `min box stop` ends it with the box.
///
/// #4284: a helper that hangs up before the run ends, as an interrupted
/// `min task run` does, stops the task: its containers get SIGTERM, then
/// SIGKILL to what still runs after `hangup_grace`, and the run starts no
/// later invocation. The run then ends, so the box's channel, which serves
/// one request at a time, serves the next one.
#[expect(
    clippy::too_many_arguments,
    reason = "one call site in run_task, which hands over each fact of the run"
)]
async fn run_invocations_relayed<R: InvocationRunner>(
    runner: &mut R,
    stream: &mut UnixStream,
    note_tag: &'static str,
    task_name: &str,
    invocations: Vec<sandbox::config::Invocation>,
    start_dir: Option<String>,
    forward_stdin: bool,
    forwarded: &mut Option<crate::exec::ForwardedStdin>,
    task_run: Option<crate::box_runtime::TaskRunId>,
    hangup_grace: std::time::Duration,
) -> Result<bool, Error> {
    // One run path for every task: an `inherit_cwd` task, a task
    // whose helper forwards its stdin, and a default task differ
    // only in the run options.
    tracing::debug!(
        task = %task_name,
        start_dir = start_dir.as_deref().unwrap_or("<the box's working directory>"),
        stdin_forwarded = forward_stdin,
        "in-box task run uses the sandbox run path",
    );
    // A helper that hung up before the run starts, as one interrupted
    // while the task's packages were prepared, gets no task: nobody would
    // read the task's output or its exit. A helper that only ended its
    // forwarded stdin is still there.
    if helper_hung_up(stream, std::time::Duration::ZERO) {
        tracing::info!(
            task = %task_name,
            "the in-box min task run hung up before its task started; the task does not start",
        );
        return Ok(false);
    }
    let started: StartedStdin = Arc::new(Mutex::new(None));
    let cancel = tokio_util::sync::CancellationToken::new();
    let hangup_stop = HangupStop::default();
    let options = sandbox::RunOptions {
        cancel: cancel.clone(),
        current_dir: start_dir,
        stdin: if forward_stdin {
            Some(forwarded_stdin_slot(stream, started.clone())?)
        } else {
            None
        },
        on_spawn: Some(hangup_stop.hook(task_run.map(task_container_hook))),
    };
    let (mut stdout_writer, mut stderr_writer) = StreamWriter::pair_tagged(stream, note_tag)
        .map_err(|e| Error::IO("creating writers", Default::default(), e))?;
    let watched = stream
        .try_clone()
        .map_err(|e| Error::IO("creating writers", Default::default(), e))?;
    // A thread of its own, not a future beside the run: once the task
    // closes its output, the sandbox waits for it with a blocking
    // `waitpid` inside the run's poll, and no future on that thread, or on
    // a runtime with one worker, would run again until the task ends.
    // Dropped before the exit line is sent, so its copy of the connection
    // is closed by then and the helper reads EOF right after that line.
    let watch = HangupWatch::start(
        watched,
        hangup_stop,
        cancel,
        task_name.to_string(),
        hangup_grace,
    )
    .map_err(|e| Error::IO("watching the in-box min task run", Default::default(), e))?;
    let ran = runner
        .run_invocations(invocations, &mut stdout_writer, &mut stderr_writer, options)
        .await;
    drop(watch);
    // A last line without a newline still reaches the helper. No
    // await here: `mctx::Error` is not `Send`, and `ran` holds one.
    stdout_writer.finish_line();
    stderr_writer.finish_line();
    let started = started
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    match started {
        Some(Ok(stdin)) => {
            // The task ended, so a read of the forwarded stdin that
            // fails now does not fail the run.
            stdin.task_ended();
            *forwarded = Some(stdin);
        }
        Some(Err(e)) => return Err(forwarded_stdin_error(&e)),
        None => {}
    }
    ran?;
    Ok(true)
}

/// How long a task whose helper hung up has to end after its SIGTERM,
/// before it gets SIGKILL (#4284): the grace a stop of the box gives.
const HELPER_HANGUP_GRACE: std::time::Duration = minimald_rpc::STOP_GRACE;

/// Whether the in-box helper on the other end of `stream` closed its end
/// (#4284), waiting up to `wait` for it. The kernel reports `POLLHUP` on a
/// Unix stream socket only once both directions are shut. The helper shuts
/// only its sending side when a forwarded stdin ends, and the daemon shuts
/// nothing while a run is under way, so `POLLHUP` here means the helper's
/// socat closed the connection. Blocks for up to `wait`.
fn helper_hung_up(stream: &UnixStream, wait: std::time::Duration) -> bool {
    matches!(
        wait_for_hangup(Some(stream), None, Some(wait)),
        WatchWake::HungUp
    )
}

/// What ended a wait of the hang-up watch ([`wait_for_hangup`]).
#[derive(Debug, PartialEq, Eq)]
enum WatchWake {
    /// The helper closed its end of the connection.
    HungUp,
    /// The run ended, and the watch with it.
    Stopped,
    /// The wait ran out.
    TimedOut,
}

/// Waits, up to `wait` or without end for `None`, until the helper on
/// `helper` hangs up ([`helper_hung_up`]) or the other end of `stop` is
/// dropped. Either may be left out. `POLLHUP` is reported without being
/// asked for, so no event is requested.
fn wait_for_hangup(
    helper: Option<&UnixStream>,
    stop: Option<&UnixStream>,
    wait: Option<std::time::Duration>,
) -> WatchWake {
    use std::os::fd::AsRawFd;
    let fd = |stream: Option<&UnixStream>| libc::pollfd {
        fd: stream.map_or(-1, AsRawFd::as_raw_fd),
        events: 0,
        revents: 0,
    };
    let mut fds = [fd(helper), fd(stop)];
    let timeout = wait.map_or(-1, |wait| {
        libc::c_int::try_from(wait.as_millis()).unwrap_or(libc::c_int::MAX)
    });
    loop {
        // SAFETY: two valid `pollfd`s on descriptors the caller keeps open,
        // or -1, which poll(2) skips. The call writes only their `revents`.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, timeout) };
        if ready < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        // An error on a descriptor reads as its end: a wait on it would
        // only return at once again.
        let ended = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;
        if fds[1].revents & ended != 0 {
            return WatchWake::Stopped;
        }
        if fds[0].revents & ended != 0 {
            return WatchWake::HungUp;
        }
        if ready <= 0 || wait.is_some() {
            return WatchWake::TimedOut;
        }
    }
}

/// The watch of an in-box task run's helper (#4284), on a thread of its
/// own: once the helper hangs up, it sends the run's containers SIGTERM,
/// then SIGKILL after the grace period, and cancels the run. Dropping it
/// wakes the thread and waits for it, which takes no longer than a signal,
/// so its copy of the connection is closed once the drop returns.
struct HangupWatch {
    /// Dropping it wakes the thread.
    stop: Option<UnixStream>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HangupWatch {
    fn start(
        watched: UnixStream,
        stop: HangupStop,
        cancel: tokio_util::sync::CancellationToken,
        task_name: String,
        grace: std::time::Duration,
    ) -> std::io::Result<Self> {
        let (stop_tx, stop_rx) = UnixStream::pair()?;
        let span = tracing::Span::current();
        let thread = std::thread::Builder::new()
            .name("task-hangup".to_string())
            .spawn(move || {
                let _entered = span.enter();
                if wait_for_hangup(Some(&watched), Some(&stop_rx), None) != WatchWake::HungUp {
                    return;
                }
                drop(watched);
                tracing::info!(
                    task = %task_name,
                    grace_secs = grace.as_secs_f64(),
                    "the in-box min task run hung up before its task ended; stopping the task",
                );
                stop.signal(&task_name, libc::SIGTERM);
                if wait_for_hangup(None, Some(&stop_rx), Some(grace)) == WatchWake::Stopped {
                    return;
                }
                stop.signal(&task_name, libc::SIGKILL);
                cancel.cancel();
            })?;
        Ok(Self {
            stop: Some(stop_tx),
            thread: Some(thread),
        })
    }
}

impl Drop for HangupWatch {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// What an in-box task run stops when its helper hangs up (#4284): the
/// containers the run spawned, pinned as it spawns them. Once the helper
/// hung up, the run spawns no container again.
#[derive(Default, Clone)]
struct HangupStop {
    state: Arc<Mutex<HangupState>>,
}

#[derive(Default)]
struct HangupState {
    hung_up: bool,
    /// The run's containers were sent SIGKILL, and one was reached.
    killed: bool,
    next: u64,
    /// The containers of the run's live invocations, each under the key
    /// its spawn guard removes it by.
    containers: Vec<(u64, crate::box_runtime::TaskContainer)>,
}

/// Holds one invocation's container in its run's [`HangupStop`] while the
/// invocation runs. The sandbox drops it once it reaped the invocation, and
/// that releases the container's pidfd, so a run of many invocations does
/// not keep one per finished invocation.
struct HangupPin {
    state: Arc<Mutex<HangupState>>,
    key: u64,
}

impl Drop for HangupPin {
    fn drop(&mut self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.containers.retain(|(key, _)| *key != self.key);
    }
}

impl HangupStop {
    fn state(&self) -> std::sync::MutexGuard<'_, HangupState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The run's spawn hook: `inner`'s record, when it has one, and the
    /// container pinned here ([`Self::pin`]). A refused pin has the sandbox
    /// kill that container and start no later invocation.
    fn hook(&self, mut inner: Option<sandbox::SpawnHook>) -> sandbox::SpawnHook {
        let stop = self.clone();
        Box::new(move |supervisor| {
            let record = match inner.as_mut() {
                Some(hook) => Some(hook(supervisor)?),
                None => None,
            };
            let pin = stop.pin(supervisor)?;
            Ok(Box::new((record, pin)) as Box<dyn std::any::Any + Send>)
        })
    }

    /// Refused once the helper hung up.
    fn still_there(&self) -> std::io::Result<()> {
        Self::refuse_hung_up(&self.state())
    }

    fn refuse_hung_up(state: &HangupState) -> std::io::Result<()> {
        if state.hung_up {
            return Err(std::io::Error::other(
                "the in-box min task run ended before its task",
            ));
        }
        Ok(())
    }

    /// Pins the container `supervisor`, which the run spawned and has not
    /// reaped, until the pin is dropped. Refused once the helper hung up,
    /// or when the container cannot be pinned.
    fn pin(&self, supervisor: u32) -> std::io::Result<HangupPin> {
        let mut state = self.state();
        Self::refuse_hung_up(&state)?;
        // A container that cannot be pinned could not be signalled
        // safely once its helper hangs up, so it is refused, as a stop
        // of the box refuses it (BOX-013), with the same words.
        let container = crate::box_runtime::pin_task_container(supervisor).map_err(|e| {
            std::io::Error::other(crate::box_runtime::TaskContainerRefused::Unpinned(e))
        })?;
        let key = state.next;
        state.next += 1;
        state.containers.push((key, container));
        Ok(HangupPin {
            state: self.state.clone(),
            key,
        })
    }

    /// Whether the hang-up's SIGKILL reached a container of the run.
    fn killed(&self) -> bool {
        self.state().killed
    }

    /// Marks the helper as gone and sends `signal` to the run's containers.
    fn signal(&self, task_name: &str, signal: i32) {
        let mut state = self.state();
        state.hung_up = true;
        let reached: usize = state.containers.iter().map(|(_, c)| c.signal(signal)).sum();
        if signal == libc::SIGKILL && reached > 0 {
            state.killed = true;
        }
        tracing::info!(
            task = %task_name,
            signal_number = signal,
            processes = reached,
            "signalled the task of an in-box min task run that hung up",
        );
    }
}

/// The spawn hook that records each task container of task run `run`
/// (BOX-013) for as long as the run holds it. While a stop of the box is
/// under way, or when the container cannot be pinned, the record is
/// refused, so the sandbox kills that container and the run starts no later
/// invocation.
fn task_container_hook(run: crate::box_runtime::TaskRunId) -> sandbox::SpawnHook {
    Box::new(move |supervisor| {
        crate::box_runtime::record_task_container(run, supervisor)
            .map(|record| Box::new(record) as Box<dyn std::any::Any + Send>)
            .map_err(std::io::Error::other)
    })
}

/// Where the stdin slot of a run leaves the forwarded stdin it started, or
/// the error that stopped it.
type StartedStdin = Arc<Mutex<Option<std::io::Result<crate::exec::ForwardedStdin>>>>;

/// The stdin slot of a run whose helper forwards its stdin (T123). The slot
/// gets the first invocation's stdin pipe, starts the copy of the forwarded
/// stdin to it, and sends the helper `stdin:`. The helper sends its stdin
/// only after this line, so the request line the listener read is all it
/// read. The later invocations of a multi-invocation task get no stdin.
/// https://github.com/gominimal/minimal/issues/3094 tracks this gap.
fn forwarded_stdin_slot(
    stream: &UnixStream,
    started: StartedStdin,
) -> Result<sandbox::StdinSlot, Error> {
    let connection = stream
        .try_clone()
        .map_err(|e| Error::IO("creating writers", Default::default(), e))?;
    Ok(Box::new(move |pipe: std::fs::File| {
        let result = crate::exec::ForwardedStdin::start(&connection, pipe);
        let failure = result.as_ref().err().map(|e| e.to_string());
        if result.is_ok() {
            // The sandbox reads no output of the task before the slot
            // returns, so no output line comes before this one.
            let _ = writeln!(&connection, "stdin:");
        }
        *started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
        match failure {
            Some(e) => Err(std::io::Error::other(e)),
            None => Ok(()),
        }
    }))
}

/// One invocation's box of a task run under the box launcher, driven to its
/// program, with the daemon's ends of its pipes.
struct TaskBox {
    /// The plan's sources and staging directory, held until the box is
    /// reaped.
    planned_box: Option<sandbox::PlannedBox>,
    launching: boxlaunch::Launching,
    /// What the status pipe said once the launch was driven.
    reading: boxplan::status::Launch,
    telemetry: boxlaunch::telemetry::Telemetry,
    net_guard: Option<Box<dyn sandbox::NetGuard>>,
    /// The box's record against its task run, held until the box is reaped.
    task_record: Option<crate::box_runtime::TaskContainerRecord>,
    ends: boxlaunch::PipeEnds,
    /// The program's name, for the account of the box's end.
    program: String,
}

impl TaskBox {
    /// Ends a box whose run goes no further, and reaps it.
    async fn end(mut self) {
        let _ = self.launching.end(&mut self.telemetry);
        let _ = self.launching.wait();
        drop(self.task_record);
        if let Some(guard) = self.net_guard {
            guard.teardown().await;
        }
    }
}

/// What makes each invocation's box for [`relay_task_boxes`]. A test gives
/// boxes of its own, so the relay is checked without a task's packages.
trait TaskBoxes {
    fn start(&mut self, idx: usize) -> impl Future<Output = Result<TaskBox, Error>> + Send;
}

/// A task run's boxes under the box launcher
/// (`MINIMALD_BOX_LAUNCHER=boxlaunch`): one plan, launch and attach per
/// invocation. With `task_run`, each invocation's box is held at its gate
/// until it is recorded against that run of its box, and stays recorded
/// until it is reaped (BOX-013), so `min box stop` ends it with the box. A
/// box whose record is refused never runs its program, and the run starts
/// no later invocation, as on the hakoniwa path ([`task_container_hook`]).
struct PlannedTaskBoxes<'a, 'e> {
    env: &'a mut mctx::Env<'e>,
    invocations: &'a [sandbox::config::Invocation],
    dir: Option<&'a str>,
    task_run: Option<crate::box_runtime::TaskRunId>,
}

impl TaskBoxes for PlannedTaskBoxes<'_, '_> {
    async fn start(&mut self, idx: usize) -> Result<TaskBox, Error> {
        let io =
            |what: &'static str| move |e: std::io::Error| Error::IO(what, Default::default(), e);
        let invocation = &self.invocations[idx];
        let planned = self.env.plan_launch().await?;
        let mut planned_box = self
            .env
            .boxlaunch_spec(&planned, invocation, self.dir, sandbox::BoxStreams::Pipes)
            .map_err(crate::box_runtime::plan_error)
            .map_err(io("planning the task's box"))?;
        let program = planned_box
            .argv()
            .first()
            .cloned()
            .unwrap_or_else(|| invocation.executable.clone());
        let ends = planned_box.take_pipe_ends().ok_or_else(|| {
            Error::Other(anyhow::anyhow!("the task's box was planned with no pipes"))
        })?;
        // The gate is held only for the record.
        let planned_box = if self.task_run.is_some() {
            planned_box.with_held_gate()
        } else {
            planned_box
        };
        let crate::box_runtime::Started {
            planned_box,
            launching,
            reading,
            telemetry,
            net_guard,
            task_record,
        } = crate::box_runtime::start_box(
            planned_box,
            planned,
            None,
            self.task_run,
            crate::box_runtime::Program::Started,
        )
        .await
        .map_err(|e| match refused_task_box(&e) {
            // In the words the hakoniwa path gives a refused container.
            Some(refused) => Error::Other(anyhow::anyhow!("{refused}")),
            None => io("launching the task's box")(e),
        })?;
        Ok(TaskBox {
            planned_box: Some(planned_box),
            launching,
            reading,
            telemetry,
            net_guard,
            task_record,
            ends,
            program,
        })
    }
}

/// Runs `count` invocations, each in the box `boxes` starts for it, one after
/// the other: a box's stdout as `msg:` lines and its stderr as `err_tag`
/// lines, the forwarded stdin to the first invocation only, and the first
/// invocation that fails ends the run with its exit as the hakoniwa path
/// reports it. An invocation given no stdin reads an empty one. `Ok(true)`
/// is a run that passed.
///
/// #4284, as on the hakoniwa path ([`run_invocations_relayed`]): a helper
/// that hung up before the run starts gets no task, and `Ok(false)`. One
/// that hangs up before the run ends stops the task: its box gets SIGTERM,
/// then SIGKILL to what still runs after `hangup_grace`, and the run starts
/// no later invocation.
async fn relay_task_boxes<B: TaskBoxes>(
    count: usize,
    mut boxes: B,
    stream: &UnixStream,
    err_tag: &'static str,
    task_name: &str,
    mut stdin: Option<&mut Option<crate::exec::ForwardedStdin>>,
    hangup_grace: std::time::Duration,
) -> Result<bool, Error> {
    let io = |what: &'static str| move |e: std::io::Error| Error::IO(what, Default::default(), e);
    if helper_hung_up(stream, std::time::Duration::ZERO) {
        tracing::info!(
            task = %task_name,
            "the in-box min task run hung up before its task started; the task does not start",
        );
        return Ok(false);
    }
    let shared = Arc::new(Mutex::new(
        stream.try_clone().map_err(io("creating writers"))?,
    ));
    let hangup_stop = HangupStop::default();
    // Dropped when the run returns, before the exit line is sent, so its
    // copy of the connection is closed by then. The watch cancels nothing
    // here: a box that got SIGKILL has no process left to hold its pipes.
    let _watch = HangupWatch::start(
        stream.try_clone().map_err(io("creating writers"))?,
        hangup_stop.clone(),
        tokio_util::sync::CancellationToken::new(),
        task_name.to_string(),
        hangup_grace,
    )
    .map_err(io("watching the in-box min task run"))?;
    for idx in 0..count {
        let ended_before = |e: std::io::Error| Error::Other(anyhow::anyhow!("{e}"));
        hangup_stop.still_there().map_err(ended_before)?;
        let task_box = boxes.start(idx).await?;
        // Pinned until it is reaped, so the watch can stop it.
        let pin = match hangup_stop.pin(task_box.launching.pid().cast_unsigned()) {
            Ok(pin) => pin,
            Err(e) => {
                task_box.end().await;
                return Err(ended_before(e));
            }
        };
        let TaskBox {
            planned_box: _held_for_the_box,
            mut launching,
            reading,
            mut telemetry,
            net_guard,
            task_record,
            ends:
                boxlaunch::PipeEnds {
                    input,
                    output,
                    error,
                },
            program,
        } = task_box;
        let mut stdin = stdin.as_deref_mut().filter(|_| idx == 0);
        if let Some(slot) = stdin.as_deref_mut() {
            match crate::exec::ForwardedStdin::start(stream, std::fs::File::from(input)) {
                Ok(forwarded) => {
                    *slot = Some(forwarded);
                    // The helper sends its stdin only after this line, so
                    // the request line the listener read is all it read.
                    let mut stream = shared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let _ = writeln!(stream, "stdin:");
                }
                Err(e) => {
                    let _ = launching.end(&mut telemetry);
                    let _ = launching.wait();
                    drop(task_record);
                    if let Some(guard) = net_guard {
                        guard.teardown().await;
                    }
                    return Err(forwarded_stdin_error(&e));
                }
            }
        } else {
            // No stdin: the box reads its end.
            drop(input);
        }
        let (out, err) = (shared.clone(), shared.clone());
        let ended = crate::traced::spawn_blocking(move || {
            let out =
                std::thread::spawn(move || forward_lines(std::fs::File::from(output), &out, "msg"));
            let err = std::thread::spawn(move || {
                forward_lines(std::fs::File::from(error), &err, err_tag)
            });
            let _ = out.join();
            let _ = err.join();
            let status = launching.wait();
            // Reaped: a stop has nothing of this box left to signal.
            drop(task_record);
            drop(pin);
            (launching, telemetry, status)
        })
        .await;
        // The task ended, so a read of the forwarded stdin that fails now
        // does not fail the run.
        if let Some(Some(forwarded)) = stdin.as_deref() {
            forwarded.task_ended();
        }
        if let Some(guard) = net_guard {
            guard.teardown().await;
        }
        let waiting = |e: &dyn std::fmt::Display| {
            Error::Other(anyhow::anyhow!("waiting for the task failed: {e}"))
        };
        let (launching, telemetry, status) = ended.map_err(|e| waiting(&e))?;
        let status = status.map_err(|e| waiting(&e))?;
        telemetry.supervisor_exit(status, reading == boxplan::status::Launch::Started);
        // A box the hang-up's SIGKILL ended is accounted for as the kill it
        // was, whichever of its processes the signal reached first.
        let exit = if hangup_stop.killed() {
            crate::box_runtime::ExitReason {
                code: sandbox::launch_run::LAUNCH_FAILURE_CODE,
                exit_code: None,
                reason: "container received signal SIGKILL".to_owned(),
            }
        } else {
            crate::box_runtime::boxlaunch_exit(status, reading, launching.first_exit(), &program)
        };
        if exit.code != 0 {
            return Err(Error::Execution {
                idx,
                code: exit.code,
                reason: exit.reason,
                stderr: String::new(),
                stdout: String::new(),
            });
        }
    }
    Ok(true)
}

/// The refusal inside a [`crate::box_runtime::start_box`] error, when the
/// box was not recorded against its task run.
fn refused_task_box(e: &std::io::Error) -> Option<&crate::box_runtime::TaskContainerRefused> {
    e.get_ref()?
        .downcast_ref::<crate::box_runtime::TaskContainerRefused>()
}

/// The failure of a run whose stdin could not reach its task.
fn forwarded_stdin_error(e: &std::io::Error) -> Error {
    Error::Other(anyhow::anyhow!(
        "min task run could not pass its stdin to the task: {e}"
    ))
}

/// Copies `pipe` to `stream` as one `<tag>:` line per line, until EOF.
fn forward_lines(pipe: impl std::io::Read, stream: &Mutex<UnixStream>, tag: &str) {
    use std::io::BufRead as _;
    let mut reader = std::io::BufReader::new(pipe);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let text = String::from_utf8_lossy(&line);
                let text = text.strip_suffix('\n').unwrap_or(&text);
                let mut stream = stream
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = writeln!(stream, "{tag}:{text}");
            }
        }
    }
}

/// An [`tokio::io::AsyncWrite`] that frames whatever is written to it into
/// newline-delimited `<tag>:` lines on a shared [`UnixStream`], `msg:` by
/// default.
///
/// Used to stream a sandboxed build's stdout/stderr back to the `min` client.
/// Two writers can share one connection (via `Arc<Mutex<_>>`) so stdout and
/// stderr don't interleave mid-line.
struct StreamWriter {
    stream: Arc<Mutex<UnixStream>>,
    buf: Vec<u8>,
    tag: &'static str,
}

impl StreamWriter {
    fn pair(stream: &UnixStream) -> Result<(Self, Self), std::io::Error> {
        Self::pair_tagged(stream, "msg")
    }

    /// A stdout writer that emits `msg:` and a stderr writer that emits
    /// `err_tag`.
    fn pair_tagged(
        stream: &UnixStream,
        err_tag: &'static str,
    ) -> Result<(Self, Self), std::io::Error> {
        let shared = Arc::new(Mutex::new(stream.try_clone()?));
        Ok((
            Self {
                stream: shared.clone(),
                buf: Vec::new(),
                tag: "msg",
            },
            Self {
                stream: shared,
                buf: Vec::new(),
                tag: err_tag,
            },
        ))
    }

    /// Sends the text after the last newline as a line of its own.
    fn finish_line(&mut self) {
        if !self.buf.is_empty() {
            self.buf.push(b'\n');
            self.emit_lines();
        }
    }

    fn emit_lines(&mut self) {
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&self.buf[..pos]);
            let _ = writeln!(self.stream.lock().unwrap(), "{}:{line}", self.tag);
            self.buf.drain(..=pos);
        }
    }
}

impl tokio::io::AsyncWrite for StreamWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        self.buf.extend_from_slice(buf);
        self.emit_lines();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Poll::Ready(Ok(()))
    }

    /// Sends the text after the last newline as a line of its own, so a
    /// task's last line reaches the helper without a newline too.
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        self.finish_line();
        Poll::Ready(Ok(()))
    }
}

/// What the error of a web-source fetch says when the download could not
/// open a connection to the source. `common`'s download writes it,
/// followed by the host and the port.
const WEB_SOURCE_CONNECT_FAILURE: &str = "could not connect to ";

/// The error line for a package build of the box `box_name` that could not
/// connect to a source, or that needs a network the box does not have
/// (NET-155), or `None` for any other failure. `failure` is the build's own
/// error: its package, then the download's text, whose reason the line keeps.
pub(crate) fn unreachable_source(failure: &str, box_name: &str) -> Option<String> {
    let (head, rest) = failure.split_once("` failed to build: ")?;
    let (_, package) = head.rsplit_once('`')?;
    source_failure(package, box_name, rest.strip_prefix("other: ")?)
}

/// [`unreachable_source`], for a package already named. `text` is the error
/// of the build, after its kind. A refusal by the box's rules, or by its
/// having no network, gives the next step. Any other reason is the
/// download's own.
pub(crate) fn source_failure(package: &str, box_name: &str, text: &str) -> Option<String> {
    match text.lines().next() {
        Some(op::NEEDS_NETWORK) => {
            return Some(format!(
                "the build of {package} needs the network, and box {box_name} has none. \
                 To build it, activate a new session with --network host_ip"
            ));
        }
        Some(op::NEEDS_NETWORK_RULES) => {
            return Some(format!(
                "the build of {package} needs the network, and the egress rules of box \
                 {box_name} allow no host. To allow one, activate a new session with \
                 --network own_ip --allow-dns-hosts <host>. \
                 Or add <host> to network.egress.allow_dns_hosts under [defaults] in minimal.toml, \
                 then activate a new session with --network own_ip"
            ));
        }
        _ => {}
    }
    let connect = text.strip_prefix(WEB_SOURCE_CONNECT_FAILURE)?;
    let host = connect_host(connect)?;
    let (_, why) = connect.lines().next()?.split_once(": ")?;
    let why = match why {
        common::RULES_REFUSE => egress_rules_refuse(box_name, Some(&host)),
        common::NO_NETWORK => match egress_remedy(&host) {
            Some(remedy) => format!("box {box_name} has no network. {remedy}"),
            None => format!("box {box_name} has no network"),
        },
        why => why.to_string(),
    };
    Some(format!(
        "the build of {package} could not reach {host}: {why}"
    ))
}

/// The host in the `<host>:<port>: <error>` text that follows
/// [`WEB_SOURCE_CONNECT_FAILURE`], without the port. `None` when the text
/// names no host and port.
fn connect_host(rest: &str) -> Option<String> {
    let addr = rest.split_once(": ").map_or(rest, |(a, _)| a);
    let addr = addr.split_whitespace().next()?;
    let (host, port) = addr.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty() && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
        .then(|| host.to_ascii_lowercase())
}

/// The next step that lets a box's builds reach `host`, or `None` when `host`
/// is no name `--allow-dns-hosts` can admit. The step names `--network
/// own_ip` because a box on the default network refuses that flag at create
/// (`classifier::unenforceable_rules`). It also names the `minimal.toml` key
/// that does what the flag does: `min` reads `network.egress` under
/// `[defaults]` into a new session's rules (NET-060). The file sets no
/// network mode, so that step still names `--network own_ip`.
fn egress_remedy(host: &str) -> Option<String> {
    (boxes::is_valid_dns_host(host) && host.parse::<std::net::Ipv4Addr>().is_err()).then(|| {
        format!(
            "To allow it, activate a new session with --network own_ip --allow-dns-hosts {host}. \
             Or add {host} to network.egress.allow_dns_hosts under [defaults] in minimal.toml, \
             then activate a new session with --network own_ip"
        )
    })
}

/// A launch whose packages did not build. It prints as the launch always
/// printed such a failure; [`Self::package`] names the package when the
/// build's error names one.
#[derive(Debug)]
pub(crate) struct PackageNotBuilt {
    package: Option<(String, String)>,
    text: String,
}

impl PackageNotBuilt {
    /// From the build's error `failure`, printed as `text`.
    fn from_failure(failure: &str, text: String) -> Self {
        let package = failure
            .split_once("` failed to build: ")
            .and_then(|(head, reason)| {
                let (_, package) = head.rsplit_once('`')?;
                Some((package.to_string(), reason.to_string()))
            });
        Self { package, text }
    }

    /// The package that did not build and the build's own reason, when the
    /// build's error names one.
    pub(crate) fn package(&self) -> Option<(&str, &str)> {
        self.package
            .as_ref()
            .map(|(package, reason)| (package.as_str(), reason.as_str()))
    }

    /// A `PackageNotBuilt` from the build's error `failure`, printed as it.
    #[cfg(test)]
    pub(crate) fn for_test(failure: &str) -> Self {
        Self::from_failure(failure, failure.to_string())
    }

    /// The `PackageNotBuilt` that `err` carries, if any.
    pub(crate) fn of(err: &std::io::Error) -> Option<&Self> {
        err.get_ref()?.downcast_ref::<Self>()
    }
}

impl std::fmt::Display for PackageNotBuilt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for PackageNotBuilt {}

/// Why a box's egress rules refused a build, with the next step when `host`
/// has one.
fn egress_rules_refuse(box_name: &str, host: Option<&str>) -> String {
    let refused = format!("the egress rules of box {box_name} do not allow it");
    match host.and_then(egress_remedy) {
        Some(remedy) => format!("{refused}. {remedy}"),
        None => refused,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NET-155: a build whose source download could not connect reports the
    /// package, the host and the reason, in the words of the user-facing
    /// line. Any other failure is left as the build reported it.
    #[test]
    fn unreachable_source_names_the_package_and_the_host() {
        assert_eq!(
            unreachable_source(
                "session spawn: `claude-code` failed to build: other: could not connect to \
                     storage.googleapis.com:443: no answer after 15s",
                "x"
            )
            .as_deref(),
            Some(
                "the build of claude-code could not reach storage.googleapis.com: no answer after 15s"
            )
        );
        assert_eq!(
            unreachable_source(
                "`zsh` failed to build: other: could not connect to objects.example.net:443: \
                     Connection refused (os error 111)\nsecond line",
                "x"
            )
            .as_deref(),
            Some(
                "the build of zsh could not reach objects.example.net: \
                     Connection refused (os error 111)"
            )
        );
        assert_eq!(
            unreachable_source(
                "`foo` failed to build: other: could not connect to sources.example.com:443: \
                     the egress rules do not allow this host",
                "x"
            )
            .as_deref(),
            Some(
                "the build of foo could not reach sources.example.com: \
                     the egress rules of box x do not allow it. \
                     To allow it, activate a new session with \
                     --network own_ip --allow-dns-hosts sources.example.com. \
                     Or add sources.example.com to network.egress.allow_dns_hosts under [defaults] in minimal.toml, \
                     then activate a new session with --network own_ip"
            )
        );
        assert_eq!(
            unreachable_source(
                "`foo` failed to build: other: could not connect to sources.example.com:443: \
                     the box has no network",
                "x"
            )
            .as_deref(),
            Some(
                "the build of foo could not reach sources.example.com: \
                     box x has no network. \
                     To allow it, activate a new session with \
                     --network own_ip --allow-dns-hosts sources.example.com. \
                     Or add sources.example.com to network.egress.allow_dns_hosts under [defaults] in minimal.toml, \
                     then activate a new session with --network own_ip"
            )
        );
        assert_eq!(
            unreachable_source(
                "`foo` failed to build: other: the build needs the network and the box has none",
                "x"
            )
            .as_deref(),
            Some(
                "the build of foo needs the network, and box x has none. \
                     To build it, activate a new session with --network host_ip"
            )
        );
        assert_eq!(
            unreachable_source(
                &format!("`foo` failed to build: other: {}", op::NEEDS_NETWORK_RULES),
                "x"
            )
            .as_deref(),
            Some(
                "the build of foo needs the network, and the egress rules of box x allow no \
                     host. To allow one, activate a new session with \
                     --network own_ip --allow-dns-hosts <host>. \
                     Or add <host> to network.egress.allow_dns_hosts under [defaults] in minimal.toml, \
                     then activate a new session with --network own_ip"
            )
        );
        // A literal address is no value for `--allow-dns-hosts`, so a source
        // at one gets no step.
        assert_eq!(
            unreachable_source(
                &format!(
                    "`foo` failed to build: other: could not connect to 192.0.2.1:443: {}",
                    common::RULES_REFUSE
                ),
                "x"
            )
            .as_deref(),
            Some(
                "the build of foo could not reach 192.0.2.1: the egress rules of box x do not allow it"
            )
        );
        for other in [
            "`foo` failed to build: other: hash mismatch",
            "`foo` failed to build: exit status 1: could not connect to a.example:443: no",
            "could not connect to a.example:443: no",
        ] {
            assert_eq!(unreachable_source(other, "x"), None, "{other}");
        }
    }

    /// A helper request arrives as `traceparent%<tp>%<method>%<data>` when
    /// the box has a `TRACEPARENT`, and bare otherwise; the prefix is taken
    /// off before dispatch and the request's span is named for the method.
    /// Without a subscriber the adopted ids are not observable here; the
    /// shape of the request is.
    #[test]
    fn channel_request_span_strips_the_traceparent_prefix() {
        let tp = "00-af79b928d8ae574b659f1fbf40208758-ed105930ec67df47-01";
        let expose = format!("traceparent%{tp}%net-expose%8770");
        let (_, request, _) = super::channel_request_span(&expose, "b", None);
        assert_eq!(request, "net-expose%8770");
        let materialize = format!("traceparent%{tp}%materialize%/workbench%--output o o717b");
        let (_, request, _) = super::channel_request_span(&materialize, "b", None);
        assert_eq!(request, "materialize%/workbench%--output o o717b");
        let (_, request, _) = super::channel_request_span("net-expose%8770", "b", None);
        assert_eq!(request, "net-expose%8770");
        // A prefix with no request after it is handed on as-is, to be refused
        // by the dispatcher as unhandled input rather than guessed at.
        let (_, request, _) = super::channel_request_span("traceparent%garbage", "b", None);
        assert_eq!(request, "garbage");
    }

    /// A request from inside a box is served in a span that
    /// names the box and the session it belongs to, as the host knows them
    /// (the channel was built for that box by that session), whatever the
    /// line says: the box-supplied traceparent parents the span and sets
    /// nothing else.
    #[test]
    fn a_box_request_span_carries_the_host_side_box_identity() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let log = crate::test_harness::SpanLog::default();
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
        let session_id =
            boxes::SessionId::parse_str("7b3e1f2a-9c4d-4e5f-8a6b-1c2d3e4f5a6b").unwrap();
        let tp = "00-af79b928d8ae574b659f1fbf40208758-ed105930ec67df47-01";
        let line = format!("traceparent%{tp}%net-expose%8770");
        let (span, request, _) = super::channel_request_span(&line, "leaf-7", Some(session_id));
        assert_eq!(request, "net-expose%8770");
        drop(span);
        let served = log.one("session.channel", "method", "net-expose");
        assert_eq!(served.field("box.id"), Some("leaf-7"), "{served:?}");
        assert_eq!(
            served.field("session.id"),
            Some(session_id.to_string().as_str()),
            "{served:?}"
        );
        assert_eq!(
            served.field("trace_id"),
            Some("af79b928d8ae574b659f1fbf40208758"),
            "the line's traceparent parents the span"
        );

        // Without a session id the field is simply absent; the box id stays.
        let (span, _, _) = super::channel_request_span("net-expose%8770", "solo", None);
        drop(span);
        let bare = log.find("session.channel", "box.id", "solo");
        assert_eq!(bare.len(), 1);
        assert_eq!(bare[0].field("session.id"), None);
    }

    /// The span's `method` is one of the methods the channel
    /// dispatches, or `other`: a line with no `%`, an unknown method, or a
    /// long one never puts box-chosen text on the host's span.
    #[test]
    fn a_box_request_span_names_only_a_dispatched_method() {
        use tracing_subscriber::layer::SubscriberExt as _;
        let log = crate::test_harness::SpanLog::default();
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
        let long = "x".repeat(64 * 1024);
        let tp = "00-af79b928d8ae574b659f1fbf40208758-ed105930ec67df47-01";
        for (line, method) in [
            ("net-expose%8770".to_string(), "net-expose"),
            (format!("traceparent%{tp}%materialize%/w%o"), "materialize"),
            ("add-session%jq".to_string(), "add-session"),
            ("net-expose".to_string(), "other"),
            ("no percent sign at all".to_string(), "other"),
            ("rm-rf%/".to_string(), "other"),
            (format!("{long}%x"), "other"),
            (long.clone(), "other"),
            (format!("traceparent%{tp}%{long}"), "other"),
        ] {
            let (span, _, _) = super::channel_request_span(&line, "m", None);
            drop(span);
            let served = log.find("session.channel", "box.id", "m");
            let last = served.last().expect("a session.channel span");
            assert_eq!(last.field("method"), Some(method), "{:.40}", line);
        }
        for method in super::CHANNEL_METHODS {
            assert_eq!(super::channel_method(&format!("{method}%")), *method);
        }
    }

    /// TEL-025: a `min` inside a box (the shipped helper, `__min_rpc`)
    /// hands the box's inherited `TRACEPARENT` to the daemon as the request
    /// line's `traceparent%` prefix, and the daemon serves the request in a
    /// span that adopts it, so the daemon's work for it joins the outer
    /// trace. The inner `min` is a shell function: it has no exporter and
    /// exports nothing. The helper runs under bash with a `socat` stand-in
    /// that records the line it would send; the span is the one the channel
    /// actor serves that line in. A value that is not the 55-character W3C
    /// form is not forwarded at all, so a `%` in it cannot shift the split.
    /// A box handed the opt-out (`MINIMAL_OTEL=off`, TEL-045) sends the
    /// `otel%off%` prefix instead, and never its `TRACEPARENT`.
    #[cfg(unix)]
    #[test]
    fn a_min_in_a_box_joins_the_outer_trace_through_the_helper_prefix() {
        use std::os::unix::fs::PermissionsExt as _;
        use tracing_subscriber::layer::SubscriberExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let helper = tmp.path().join("min_helper.sh");
        std::fs::write(&helper, MIN_SCRIPT).unwrap();
        let sent_line = tmp.path().join("line");
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let socat = bin.join("socat");
        std::fs::write(
            &socat,
            format!("#!/bin/sh\ncat > '{}'\necho done:\n", sent_line.display()),
        )
        .unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let send_with = |traceparent: Option<&str>, otel: Option<&str>| -> String {
            let mut cmd = std::process::Command::new("bash");
            cmd.arg("-c")
                .arg(format!(
                    ". '{}'; __min_rpc net-expose 8770",
                    helper.display()
                ))
                .env("PATH", &path)
                .env_remove("TRACEPARENT")
                .env_remove(minimald_rpc::trace::OTEL_ENV);
            if let Some(tp) = traceparent {
                cmd.env("TRACEPARENT", tp);
            }
            if let Some(otel) = otel {
                cmd.env(minimald_rpc::trace::OTEL_ENV, otel);
            }
            let out = cmd.output().expect("run bash");
            assert!(out.status.success(), "{out:?}");
            std::fs::read_to_string(&sent_line)
                .unwrap()
                .trim_end_matches('\n')
                .to_string()
        };
        let send = |traceparent: Option<&str>| send_with(traceparent, None);

        let tp = "00-af79b928d8ae574b659f1fbf40208758-ed105930ec67df47-01";
        let line = send(Some(tp));
        assert_eq!(line, format!("traceparent%{tp}%net-expose%8770"));

        let log = crate::test_harness::SpanLog::default();
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
        let (span, request, _) = super::channel_request_span(&line, "inner", None);
        assert_eq!(request, "net-expose%8770");
        drop(span);
        let served = log.one("session.channel", "box.id", "inner");
        assert_eq!(
            served.field("trace_id"),
            Some("af79b928d8ae574b659f1fbf40208758"),
            "the daemon's span joins the outer trace: {served:?}"
        );
        assert_eq!(
            served.field("parent_span_id"),
            Some("ed105930ec67df47"),
            "{served:?}"
        );

        // Not the W3C form: the request goes bare, and the daemon mints.
        for bad in [
            "",
            "garbage",
            "00-af79b928d8ae574b659f1fbf40208758-ed105930ec67df47-0",
            "00-af79b928d8ae574b659f1fbf40208758%ed105930ec67df4-01",
            "00-AF79B928D8AE574B659F1FBF40208758-ED105930EC67DF47-01",
            "00-af79b928d8ae574b659f1fbf40208758-ed105930ec67df47-01%x",
            "00-af79b928d8ae574b659f1fbf40208758-ed105930ec67df47-01 x",
        ] {
            assert_eq!(send(Some(bad)), "net-expose%8770", "{bad:?}");
        }
        assert_eq!(send(None), "net-expose%8770");

        // TEL-045: a box handed the opt-out sends it, and never its
        // TRACEPARENT; only `off` opts out, as the daemon reads the marker.
        let off = minimald_rpc::trace::OTEL_OFF;
        assert_eq!(send_with(Some(tp), Some(off)), "otel%off%net-expose%8770");
        assert_eq!(send_with(None, Some(off)), "otel%off%net-expose%8770");
        assert_eq!(
            send_with(Some(tp), Some("on")),
            format!("traceparent%{tp}%net-expose%8770")
        );
    }

    /// A `set_env:` line hands the helper a variable name that began as
    /// package metadata. Bash evaluates the name of a `declare`d variable
    /// for array subscripts, so a crafted one — `X[$(touch /tmp/pwned)]` —
    /// runs the command in the user's live shell. The helper must refuse
    /// such a name without evaluating it, while still exporting the valid
    /// names around it. Regression guard for the env_state_wiring path.
    #[cfg(unix)]
    #[test]
    fn a_set_env_line_with_a_crafted_name_is_refused_not_evaluated() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let helper = tmp.path().join("min_helper.sh");
        std::fs::write(&helper, MIN_SCRIPT).unwrap();

        // The payload's marker: the crafted name would `touch` it if bash
        // evaluated the subscript. It must not exist after the helper runs.
        let marker = tmp.path().join("pwned");

        // A socat stand-in that answers a request with three `set_env:`
        // lines — a crafted name, a valid one after it, then `done:`.
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let socat = bin.join("socat");
        std::fs::write(
            &socat,
            format!(
                "#!/bin/sh\nprintf 'set_env:X[$(touch {})]:/state/gocache\\n'\nprintf 'set_env:GOCACHE:/state/gocache\\n'\nprintf 'done:\\n'\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!(
                ". '{}'; __min_rpc status; rc=$?; echo \"GOCACHE=$GOCACHE\"; exit $rc",
                helper.display()
            ))
            .env("PATH", &path)
            .env_remove("GOCACHE")
            .output();
        let Ok(out) = out else {
            eprintln!("no bash to run the min helper with — skipping");
            return;
        };

        assert!(!marker.exists(), "the crafted name ran its payload");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("min: refusing to export environment variable with an invalid name"),
            "the refusal must say so in plain words, got: {stderr}"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("GOCACHE=/state/gocache"),
            "a valid name alongside must still export, got: {stdout}"
        );
        assert!(
            !stdout.contains("pwned"),
            "the crafted name must not join the export summary, got: {stdout}"
        );
    }

    /// A valid name can still match a local of `__min_rpc` or of its
    /// caller, and an assignment by name writes that local, not the shell's
    /// variable. The helper must write and export the global whatever the
    /// name. And since `declare` reads a value opening with `(` as an array
    /// list when the global is an array, such a value is refused, not run.
    /// The protocol reader's own `line` is one such local: were it the
    /// global, the next read would overwrite a `set_env:line:` assignment.
    /// The mctx helper has the same test.
    #[cfg(unix)]
    #[test]
    fn a_set_env_line_writes_the_global_even_when_a_local_shares_its_name() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let helper = tmp.path().join("min_helper.sh");
        std::fs::write(&helper, MIN_SCRIPT).unwrap();

        // Created only if the parenthesised value were expanded.
        let marker = tmp.path().join("ran");

        // A socat stand-in that answers with a name the helper also uses
        // for a local, a parenthesised value for an array global, then
        // `done:`.
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let socat = bin.join("socat");
        std::fs::write(
            &socat,
            format!(
                "#!/bin/sh\nprintf 'set_env:varname:/state/varname\\n'\nprintf 'set_env:LIST:($(touch {}))\\n'\nprintf 'set_env:line:/state/line\\n'\nprintf 'done:\\n'\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!(
                "LIST=(one); . '{}'; __min_rpc status; rc=$?; \
                 echo \"global=$varname exported=$(printenv varname) list=$LIST line=$line exported_line=$(printenv line)\"; exit $rc",
                helper.display()
            ))
            .env("PATH", &path)
            .env_remove("varname")
            .env_remove("line")
            .output();
        let Ok(out) = out else {
            eprintln!("no bash to run the min helper with — skipping");
            return;
        };

        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("global=/state/varname exported=/state/varname"),
            "a name shared with a local must still set and export the global, got: {stdout}"
        );
        assert!(!marker.exists(), "a parenthesised value was expanded");
        assert!(
            stdout.contains("list=one"),
            "a refused value must leave the global as it was, got: {stdout}"
        );
        assert!(
            stdout.contains("line=/state/line exported_line=/state/line"),
            "the reader's own `line` must not take or overwrite the shell's, got: {stdout}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("would be read as an array"),
            "the refusal must say so, got: {stderr}"
        );
    }

    /// Every session rootfs carries the per-attach environment hook for every
    /// shell we support, at that shell's own vendor/system integration point
    /// — installed by the daemon, so no loadout or project author has to know
    /// the mechanism exists, and outside the session home, so no loadout
    /// attachment can collide with one.
    #[test]
    fn every_session_rootfs_carries_the_attach_env_hooks() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        // (path in the rootfs, a fragment only that shell's hook contains)
        // Two hooks per shell, and the pre-execution one is the load-bearing
        // half: the first command typed at a prompt drawn *before* the attach
        // must already see the new terminal, which a prompt-only hook cannot
        // do (that prompt already fired). bash's `DEBUG` trap covers both.
        let expected = [
            (
                "usr/share/minimal/attach-env.bash",
                "trap '__minimal_attach_env' DEBUG",
            ),
            ("etc/zsh/zshrc", "add-zsh-hook precmd __minimal_attach_env"),
            ("etc/zsh/zshrc", "add-zsh-hook preexec __minimal_attach_env"),
            (
                "usr/share/fish/vendor_conf.d/00-minimal-attach-env.fish",
                "--on-event fish_prompt",
            ),
            (
                "usr/share/fish/vendor_conf.d/00-minimal-attach-env.fish",
                "--on-event fish_preexec",
            ),
            (
                "usr/share/nushell/vendor/autoload/00-minimal-attach-env.nu",
                "$env.config.hooks.pre_prompt",
            ),
            (
                "usr/share/nushell/vendor/autoload/00-minimal-attach-env.nu",
                "$env.config.hooks.pre_execution",
            ),
            // The POSIX tier sources the file outright: `$ENV` fires once, at
            // startup, and POSIX has no hook to refresh from afterwards.
            (
                "usr/share/minimal/attach-env-posix.sh",
                "/home/.local/state/minimal/attach-env.sh",
            ),
        ];
        for (rel, fragment) in expected {
            let body = std::fs::read_to_string(rootfs.join(rel))
                .unwrap_or_else(|e| panic!("{rel} should be installed: {e}"));
            assert!(body.contains(fragment), "{rel} is missing its hook: {body}");
            // Each reads the published file by absolute path rather than
            // through `$MINIMAL_ATTACH_ENV`, so a composed variable of that
            // name cannot redirect or break the refresh.
            assert!(
                body.contains(crate::box_runtime::ATTACH_ENV_SH)
                    || body.contains(crate::box_runtime::ATTACH_ENV_FISH)
                    || body.contains(crate::box_runtime::ATTACH_ENV_JSON),
                "{rel} should hard-code the published path: {body}"
            );
            assert!(
                !body.contains("$MINIMAL_ATTACH_ENV"),
                "{rel} must not depend on a composed variable: {body}"
            );
        }
    }

    /// The bash rc carries both halves, hook first. A session bash reads
    /// nothing else, so if the user's startup file were sourced before the
    /// trap were set, a `~/.bashrc` could see a session without a `TERM`
    /// refresh — the one ordering rule this file has.
    #[test]
    fn the_bash_rc_installs_the_hook_before_the_users_startup_file() {
        let tmp = tempfile::tempdir().unwrap();
        install_min_helpers(tmp.path()).unwrap();

        let body =
            std::fs::read_to_string(tmp.path().join("usr/share/minimal/attach-env.bash")).unwrap();
        let hook = body
            .find("trap '__minimal_attach_env' DEBUG")
            .expect("the rc must install the hook");
        let user_rc = body
            .find("$HOME/.bashrc")
            .expect("the rc must reach the user's startup file");
        assert!(hook < user_rc, "the hook must be installed first: {body}");
    }

    /// Runs a rootfs's bash rc the way an attach does — the argv
    /// `crate::attach_shell`'s table gives bash — with `home` standing in
    /// for the session home, and returns the shell's stdout.
    ///
    /// `None` when the host has no bash to run it with: the caller skips,
    /// matching the repo's self-skip-locally convention
    /// (`crates/common/tests/shell_lint.rs`). The Linux lanes have bash, so
    /// these run for real in CI.
    fn run_session_bash(rootfs: &Path, home: &Path, command: &str) -> Option<String> {
        let rc = rootfs
            .join(ATTACH_ENV_BASH_RC_DIR)
            .join(ATTACH_ENV_BASH_RC_NAME);
        let mut cmd = std::process::Command::new("bash");
        cmd.args(["--noprofile", "--rcfile"])
            .arg(&rc)
            // `-i` is what makes bash read an `--rcfile` at all, and it is
            // what a session bash is started with. Without a tty it warns
            // about job control on stderr, which is why only stdout is read.
            .args(["-i", "-c", command])
            .env("HOME", home)
            // The rc under test is the only startup file that may run: the
            // developer's own environment must not reach it.
            .env_remove("BASH_ENV")
            .env_remove("ENV");
        // `-i` makes bash do job control, and with no tty on stdin it opens
        // the controlling terminal for it. A test run from a terminal sits in
        // a background process group, so bash would stop on SIGTTOU and the
        // test would hang. A new session has no controlling terminal.
        // SAFETY: `setsid` is async-signal-safe and touches no memory.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
                libc::setsid();
                Ok(())
            });
        }
        let out = cmd
            .output()
            .map_err(|e| eprintln!("no bash to run the session rc with — skipping: {e}"))
            .ok()?;
        assert!(
            out.status.success(),
            "the session rc should leave a usable shell: {}",
            String::from_utf8_lossy(&out.stderr),
        );
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// A rootfs plus an empty session home, ready for [`run_session_bash`].
    fn rootfs_and_home() -> (TempDir, std::path::PathBuf, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path().join("rootfs");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        install_min_helpers(&rootfs).unwrap();
        (tmp, rootfs, home)
    }

    /// The point of the whole file: a `~/.bashrc` attached into the session
    /// home runs, and runs *after* the daemon's hook is in place — so the
    /// same `dest = ".bashrc"` attachment that works for `.zshrc` and
    /// `config.fish` works for bash.
    #[test]
    fn an_attached_bashrc_is_sourced_after_the_hook() {
        let (_tmp, rootfs, home) = rootfs_and_home();
        std::fs::write(
            home.join(".bashrc"),
            // `declare -F` asks whether the hook's function is defined yet,
            // which is only true if the first half of the rc has run.
            "echo bashrc-ran\ndeclare -F __minimal_attach_env >/dev/null && echo hook-first\n",
        )
        .unwrap();

        let Some(out) = run_session_bash(&rootfs, &home, "echo prompt-ready") else {
            return;
        };
        assert!(out.contains("bashrc-ran"), "got: {out}");
        assert!(out.contains("hook-first"), "got: {out}");
        assert!(out.contains("prompt-ready"), "got: {out}");
    }

    /// The login chain stays unread, which is what bash does: those files
    /// belong to a *login* shell, and this one is not one. A home carrying
    /// all four gets `~/.bashrc` alone — sourcing a `~/.bash_profile` here
    /// would run once-per-login setup in a shell reporting `login_shell` as
    /// off, which happens nowhere else a bash user has been.
    #[test]
    fn the_login_chain_is_not_sourced() {
        let (_tmp, rootfs, home) = rootfs_and_home();
        std::fs::write(home.join(".bashrc"), "echo bashrc-ran\n").unwrap();
        for file in [".bash_profile", ".bash_login", ".profile"] {
            std::fs::write(home.join(file), format!("echo {file}-ran\n")).unwrap();
        }

        let Some(out) = run_session_bash(&rootfs, &home, "echo prompt-ready") else {
            return;
        };
        assert_eq!(
            out.matches("bashrc-ran").count(),
            1,
            "the rc should be sourced exactly once, got: {out}"
        );
        for file in [".bash_profile", ".bash_login", ".profile"] {
            assert!(
                !out.contains(&format!("{file}-ran")),
                "{file} is a login shell's file and must stay unread, got: {out}"
            );
        }
    }

    /// And a home carrying *only* a login-chain file gets nothing — the same
    /// silence `docker exec -it … bash` or a Linux terminal emulator gives
    /// it. The fix is the attachment's `dest`, which is the user's to name.
    #[test]
    fn a_login_chain_file_alone_is_not_a_bashrc() {
        for file in [".bash_profile", ".bash_login", ".profile"] {
            let (_tmp, rootfs, home) = rootfs_and_home();
            std::fs::write(home.join(file), format!("echo {file}-ran\n")).unwrap();

            let Some(out) = run_session_bash(&rootfs, &home, "echo prompt-ready") else {
                return;
            };
            assert!(
                !out.contains(&format!("{file}-ran")),
                "{file} must not stand in for ~/.bashrc, got: {out}"
            );
            assert!(out.contains("prompt-ready"), "got: {out}");
        }
    }

    /// The common case — a session home with no dotfiles at all — starts a
    /// shell that is quiet and whose first command sees a zero status, not
    /// the failed `-r` test of a file that was never there.
    #[test]
    fn a_home_with_no_startup_file_starts_cleanly() {
        let (_tmp, rootfs, home) = rootfs_and_home();

        let Some(out) = run_session_bash(&rootfs, &home, r"echo status=$?") else {
            return;
        };
        assert_eq!(out.trim(), "status=0", "got: {out}");
    }

    /// A rootfs whose own packages ship a global zsh rc keeps it: the hook is
    /// appended, and appending is idempotent across launches.
    #[test]
    fn installing_hooks_appends_to_a_shipped_zshrc_once() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        std::fs::create_dir_all(rootfs.join("etc/zsh")).unwrap();
        std::fs::write(
            rootfs.join("etc/zsh/zshrc"),
            "# shipped by the zsh package\n",
        )
        .unwrap();

        install_min_helpers(rootfs).unwrap();
        install_min_helpers(rootfs).unwrap();

        let body = std::fs::read_to_string(rootfs.join("etc/zsh/zshrc")).unwrap();
        assert!(body.contains("# shipped by the zsh package"), "{body}");
        assert_eq!(
            body.matches("add-zsh-hook precmd __minimal_attach_env")
                .count(),
            1,
            "the hook should be appended exactly once: {body}"
        );
    }

    /// Runs the installed `min` helper with `__min_rpc` stubbed out, so a
    /// `patched-build` invocation can be checked without a daemon socket.
    /// Returns `None` when the host has no bash, matching the repo's
    /// self-skip-locally convention.
    fn run_min_helper(rootfs: &Path, args: &str) -> Option<(String, String, i32)> {
        let script = rootfs.join("usr/bin/min");
        let out = std::process::Command::new("bash")
            .args([
                "-c",
                r#"
source "$1"
__min_rpc() { echo "RPC-CALLED:$*" >&2; return 1; }
min_patched_pkg $2
rc=$?
echo "rc=$rc"
exit $rc
"#,
                "_",
                script.to_str().unwrap(),
                args,
            ])
            .output()
            .map_err(|e| eprintln!("no bash to run the min helper with — skipping: {e}"))
            .ok()?;
        Some((
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            out.status.code().unwrap_or(-1),
        ))
    }

    /// `min package patched-build --help` prints usage, exits 0, and makes no
    /// RPC — `--help` must not be forwarded to the daemon as a package name.
    #[test]
    fn patched_build_help_prints_usage_without_rpc() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        let Some((stdout, stderr, code)) = run_min_helper(rootfs, "--help") else {
            return;
        };
        assert_eq!(code, 0, "help should exit 0, got: {stdout} {stderr}");
        assert!(
            stdout.contains("Usage: min package patched-build <pkg>"),
            "help should print usage on stdout, got: {stdout}"
        );
        assert!(
            !stderr.contains("RPC-CALLED"),
            "help must not reach the daemon, got: {stderr}"
        );
        assert!(stdout.contains("rc=0"), "got: {stdout}");
    }

    /// A missing name or a `-`-prefixed argument prints usage, exits 1, and
    /// makes no RPC — it is a usage error, not a package name.
    #[test]
    fn patched_build_rejects_missing_or_flag_like_names() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        for args in ["", "--bogus"] {
            let Some((stdout, stderr, code)) = run_min_helper(rootfs, args) else {
                return;
            };
            assert_eq!(code, 1, "`{args}` should exit 1, got: {stdout} {stderr}");
            assert!(
                stderr.contains("Usage: min package patched-build <pkg>"),
                "`{args}` should print usage, got: {stderr}"
            );
            assert!(
                !stderr.contains("RPC-CALLED"),
                "`{args}` must not reach the daemon, got: {stderr}"
            );
        }
    }

    /// Runs the installed `min` helper as a script, with `PATH` prefixed by
    /// a directory holding a `socat` stand-in that announces itself on
    /// stderr — loud RPC detection for the main dispatch path, which runs
    /// only when the file is executed rather than sourced. Returns `None`
    /// when the host has no bash, matching the repo's self-skip-locally
    /// convention.
    fn run_min_command(rootfs: &Path, args: &str) -> Option<(String, String, i32)> {
        use std::os::unix::fs::PermissionsExt as _;

        let bin = rootfs.join("fakebin");
        std::fs::create_dir_all(&bin).unwrap();
        let socat = bin.join("socat");
        // The helper sends socat's stderr to /dev/null, so the fake marks
        // the call in a file, and the marker is added to stderr below.
        let marker = rootfs.join("rpc-called");
        let _ = std::fs::remove_file(&marker);
        std::fs::write(
            &socat,
            format!("#!/bin/sh\necho RPC-CALLED > '{}'\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = rootfs.join("usr/bin/min");
        let out = std::process::Command::new("bash")
            .arg(script.to_str().unwrap())
            .args(args.split_whitespace())
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .map_err(|e| eprintln!("no bash to run the min helper with — skipping: {e}"))
            .ok()?;
        let mut stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        stderr.push_str(&std::fs::read_to_string(&marker).unwrap_or_default());
        Some((
            String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr,
            out.status.code().unwrap_or(-1),
        ))
    }

    /// `-h`, `--help`, and `help` at every dispatch level of the in-session
    /// `min` helper print that level's own usage and exit 0 without
    /// contacting the daemon, as does a help flag after other arguments to
    /// a command that takes no task arguments; a bare `min package`/`min task`/`min net` and an unknown
    /// subcommand print usage on stderr and exit 1.
    #[test]
    fn help_spellings_print_usage_without_rpc() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        for (args, code, stream, usage) in [
            ("--help", 0, "stdout", "Usage: min <command> [args]"),
            ("-h", 0, "stdout", "Usage: min <command> [args]"),
            ("help", 0, "stdout", "Usage: min <command> [args]"),
            (
                "package --help",
                0,
                "stdout",
                "Usage: min package <command> [args]",
            ),
            (
                "package -h",
                0,
                "stdout",
                "Usage: min package <command> [args]",
            ),
            (
                "package help",
                0,
                "stdout",
                "Usage: min package <command> [args]",
            ),
            (
                "pkg --help",
                0,
                "stdout",
                "Usage: min package <command> [args]",
            ),
            (
                "task --help",
                0,
                "stdout",
                "Usage: min task <command> [args]",
            ),
            ("net --help", 0, "stdout", "Usage: min net <command> [args]"),
            (
                "add --help",
                0,
                "stdout",
                "Usage: min add [--box|--build|--runtime] <pkg>...",
            ),
            (
                "add -h",
                0,
                "stdout",
                "Usage: min add [--box|--build|--runtime] <pkg>...",
            ),
            (
                "add --build --help",
                0,
                "stdout",
                "Usage: min add [--box|--build|--runtime] <pkg>...",
            ),
            (
                "add jq --help",
                0,
                "stdout",
                "Usage: min add [--box|--build|--runtime] <pkg>...",
            ),
            (
                "run --help",
                0,
                "stdout",
                "Usage: min task run <task> [args]",
            ),
            (
                "task run --help",
                0,
                "stdout",
                "Usage: min task run <task> [args]",
            ),
            (
                "search --help",
                0,
                "stdout",
                "Usage: min package search <query>",
            ),
            (
                "package search --help",
                0,
                "stdout",
                "Usage: min package search <query>",
            ),
            (
                "package build --help",
                0,
                "stdout",
                "Usage: min package build [--rebuild] [--verbose] <pkg>...",
            ),
            (
                "package build foo --help",
                0,
                "stdout",
                "Usage: min package build [--rebuild] [--verbose] <pkg>...",
            ),
            (
                "package patched-build --help",
                0,
                "stdout",
                "Usage: min package patched-build <pkg>",
            ),
            (
                "check --help",
                0,
                "stdout",
                "Usage: min check [--fix] [--packages] [--stacks] [<name>...]",
            ),
            (
                "check foo --help",
                0,
                "stdout",
                "Usage: min check [--fix] [--packages] [--stacks] [<name>...]",
            ),
            (
                "materialize --help",
                0,
                "stdout",
                "Usage: min materialize -o <path> [--arch <arch>] <output>",
            ),
            (
                "materialize --output x --help",
                0,
                "stdout",
                "Usage: min materialize -o <path> [--arch <arch>] <output>",
            ),
            (
                "materialize --arch x86_64 --help",
                0,
                "stdout",
                "Usage: min materialize -o <path> [--arch <arch>] <output>",
            ),
            (
                "net expose --help",
                0,
                "stdout",
                "Usage: min net expose [--public] <port>",
            ),
            (
                "package",
                1,
                "stderr",
                "Usage: min package <command> [args]",
            ),
            ("task", 1, "stderr", "Usage: min task <command> [args]"),
            ("net", 1, "stderr", "Usage: min net <command> [args]"),
            ("bogus", 1, "stderr", "Usage: min <command> [args]"),
            (
                "package bogus",
                1,
                "stderr",
                "Usage: min package <command> [args]",
            ),
            (
                "task bogus",
                1,
                "stderr",
                "Usage: min task <command> [args]",
            ),
            ("net bogus", 1, "stderr", "Usage: min net <command> [args]"),
        ] {
            let Some((stdout, stderr, exit)) = run_min_command(rootfs, args) else {
                return;
            };
            assert_eq!(
                exit, code,
                "`{args}` should exit {code}, got: {stdout} {stderr}"
            );
            let (out, other) = if stream == "stdout" {
                (&stdout, &stderr)
            } else {
                (&stderr, &stdout)
            };
            assert!(
                out.contains(usage),
                "`{args}` should print `{usage}` on {stream}, got: {stdout} {stderr}"
            );
            assert!(
                other.is_empty(),
                "`{args}` should print only on {stream}, got: {stdout} {stderr}"
            );
            assert!(
                !stdout.contains("RPC-CALLED") && !stderr.contains("RPC-CALLED"),
                "`{args}` must not reach the daemon, got: {stdout} {stderr}"
            );
        }
    }

    /// `min --help` opens with the usage line and groups the commands
    /// under Packages, Project and Network. Each command's own help ends
    /// with an example. None of them contacts the daemon.
    #[test]
    fn help_is_grouped_and_each_command_has_an_example() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        let Some((stdout, stderr, code)) = run_min_command(rootfs, "--help") else {
            return;
        };
        assert_eq!(code, 0, "{stdout} {stderr}");
        assert_eq!(stdout.lines().next(), Some("Usage: min <command> [args]"));
        for heading in ["Packages:", "Project:", "Network:"] {
            assert!(
                stdout.lines().any(|l| l == heading),
                "no `{heading}` heading in: {stdout}"
            );
        }
        assert!(
            stdout.contains("min pkg, min run and min search are short forms."),
            "got: {stdout}"
        );

        for args in [
            "add --help",
            "package --help",
            "package search --help",
            "package build --help",
            "package patched-build --help",
            "task --help",
            "task run --help",
            "check --help",
            "materialize --help",
            "net --help",
            "net expose --help",
        ] {
            let Some((stdout, stderr, code)) = run_min_command(rootfs, args) else {
                return;
            };
            assert_eq!(code, 0, "`{args}`: {stdout} {stderr}");
            assert!(
                stdout.starts_with("Usage: min "),
                "`{args}` should open with its usage line, got: {stdout}"
            );
            assert!(
                stdout.contains("\nExample:\n  min "),
                "`{args}` should give an example, got: {stdout}"
            );
            assert!(
                !stderr.contains("RPC-CALLED"),
                "`{args}` must not reach the daemon, got: {stderr}"
            );
        }
    }

    /// `min materialize --help` and the command list say where an output may
    /// be written: under either directory a sandbox path and the daemon share,
    /// as [`create_artifact`] accepts, not only the workspace.
    #[test]
    fn materialize_help_names_both_directories_an_output_may_land_in() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        let roots = format!("under {WORKSPACE_ROOT} or {HOME_ROOT}");
        for args in ["materialize --help", "--help"] {
            let Some((stdout, stderr, code)) = run_min_command(rootfs, args) else {
                return;
            };
            assert_eq!(code, 0, "`{args}`: {stdout} {stderr}");
            assert!(
                stdout.contains(&roots),
                "`{args}` should say {roots:?}, got: {stdout}"
            );
            assert!(
                !stdout.contains("into the workspace") && !stdout.contains("must be in the"),
                "`{args}` should not limit the path to the workspace, got: {stdout}"
            );
        }
    }

    /// `min add --box`, a bare `min add` and `min package add --box` send
    /// the `add-session` request, which records the packages in
    /// `[defaults.session]`. None of them prints a hint.
    #[test]
    fn min_add_box_sends_add_session() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        for args in [
            &["add", "--box", "jq", "ripgrep"][..],
            &["add", "jq", "ripgrep"][..],
            &["package", "add", "--box", "jq", "ripgrep"][..],
        ] {
            let Some((stdout, stderr, code, request)) =
                run_min_against(rootfs, rootfs, args, &[], "done:\n")
            else {
                return;
            };
            assert_eq!(code, 0, "{args:?}: {stdout} {stderr}");
            assert_eq!(request, "add-session%jq ripgrep\n", "{args:?}");
            assert!(stderr.is_empty(), "{args:?} printed: {stderr}");
        }
    }

    /// `min add --session` is the 0.8 spelling of `--box`: it sends the
    /// same request and prints one line on stderr that names the new
    /// spelling with the packages filled in.
    #[test]
    fn min_add_session_still_works_and_prints_hint() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        let Some((stdout, stderr, code, request)) = run_min_against(
            rootfs,
            rootfs,
            &["add", "--session", "jq", "ripgrep"],
            &[],
            "done:\n",
        ) else {
            return;
        };
        assert_eq!(code, 0, "{stdout} {stderr}");
        assert_eq!(request, "add-session%jq ripgrep\n");
        assert_eq!(
            stderr,
            "min add --session is now --box. min add --box jq ripgrep does the same. \
             0.9 removes --session.\n"
        );
    }

    /// An unknown `min add` flag names the three flags and makes no
    /// request.
    #[test]
    fn min_add_unknown_flag_names_box_build_runtime() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        let Some((stdout, stderr, code, request)) =
            run_min_against(rootfs, rootfs, &["add", "--bogus", "jq"], &[], "done:\n")
        else {
            return;
        };
        assert_eq!(code, 1, "{stdout} {stderr}");
        assert_eq!(
            stderr,
            "error: unknown flag '--bogus'. Expected --box, --build or --runtime.\n"
        );
        assert!(request.is_empty(), "sent: {request}");
    }

    /// Runs the installed `min` helper as a script in `cwd`, with a `socat`
    /// stand-in that saves the request it reads to a file and answers with
    /// `reply`. Returns stdout, stderr, the exit code and the saved request,
    /// or `None` when the host has no bash.
    fn run_min_against(
        rootfs: &Path,
        cwd: &Path,
        args: &[&str],
        envs: &[(&str, &str)],
        reply: &str,
    ) -> Option<(String, String, i32, String)> {
        use std::os::unix::fs::PermissionsExt as _;

        let bin = rootfs.join("replybin");
        std::fs::create_dir_all(&bin).unwrap();
        let socat = bin.join("socat");
        let capture = rootfs.join("request");
        std::fs::write(
            &socat,
            format!(
                // One line: a `run` helper keeps its side open until the
                // channel answers, as the channel answers before EOF.
                "#!/bin/sh\nIFS= read -r line\nprintf '%s\\n' \"$line\" > '{}'\nprintf '%s' '{reply}'\n",
                capture.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let script = rootfs.join("usr/bin/min");
        let out = std::process::Command::new("bash")
            .arg(script.to_str().unwrap())
            .args(args)
            .current_dir(cwd)
            .env_remove("TRACEPARENT")
            .env_remove(minimald_rpc::trace::OTEL_ENV)
            .env("PWD", cwd)
            .envs(envs.iter().copied())
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .map_err(|e| eprintln!("no bash to run the min helper with — skipping: {e}"))
            .ok()?;
        Some((
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            out.status.code().unwrap_or(-1),
            std::fs::read_to_string(&capture).unwrap_or_default(),
        ))
    }

    // T48, BCLI-010, BCLI-014: a run whose socat SIGINT or SIGTERM ends,
    // as Ctrl-C does, prints neither socat's warning nor the broken-stream line, and
    // exits with 128 + signal.
    #[test]
    fn min_helper_run_ended_by_signal_prints_no_connection_line() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        let bin = rootfs.join("signalbin");
        std::fs::create_dir_all(&bin).unwrap();
        let socat = bin.join("socat");
        std::fs::write(
            &socat,
            "#!/bin/sh\nIFS= read -r line\nprintf 'msg:task output\\n'\n\
             echo 'socat[1] W exiting on signal 15' >&2\nkill -TERM $$\n",
        )
        .unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let run = |stdin: std::process::Stdio| {
            std::process::Command::new("bash")
                .arg(rootfs.join("usr/bin/min"))
                .args(["task", "run", "lint"])
                .current_dir(rootfs)
                .env_remove("TRACEPARENT")
                .env_remove(minimald_rpc::trace::OTEL_ENV)
                .env("PWD", rootfs)
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        bin.display(),
                        std::env::var("PATH").unwrap_or_default()
                    ),
                )
                .stdin(stdin)
                .output()
        };
        let check = |what: &str, out: std::process::Output| {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(143), "{what}: {stderr}");
            assert!(stdout.contains("task output"), "{what}: {stdout}");
            assert!(!stderr.contains("exiting on signal"), "{what}: {stderr}");
            assert!(
                !stderr.contains("the connection closed"),
                "{what}: {stderr}"
            );
        };

        // A stdin that is not a terminal: the helper forwards it to the task.
        let Ok(out) = run(std::process::Stdio::null()) else {
            eprintln!("no bash to run the min helper with — skipping");
            return;
        };
        check("forwarded stdin", out);

        // A terminal on stdin: the helper keeps it and sends only the request.
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: valid out-pointers for both descriptors, and NULL for the
        // optional name, termios and window size.
        let ret = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(ret, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: `openpty` succeeded, so both descriptors are open and ours.
        let (_master, slave) = unsafe {
            use std::os::fd::FromRawFd as _;
            (
                std::os::fd::OwnedFd::from_raw_fd(master),
                std::os::fd::OwnedFd::from_raw_fd(slave),
            )
        };
        check("terminal stdin", run(slave.into()).unwrap());

        // A signal that neither Ctrl-C nor a stop sends, as SIGKILL, is a
        // broken stream: it prints the line and exits 125.
        std::fs::write(
            &socat,
            "#!/bin/sh\nIFS= read -r line\nprintf 'msg:task output\\n'\nkill -KILL $$\n",
        )
        .unwrap();
        let out = run(std::process::Stdio::null()).unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(125), "SIGKILL: {stderr}");
        assert!(
            stderr.contains("the connection closed before the task reported its exit status"),
            "SIGKILL: {stderr}"
        );

        // The same stream with no signal still prints the line.
        let Some((_, stderr, got, _)) = run_min_against(
            rootfs,
            rootfs,
            &["task", "run", "lint"],
            &[],
            "msg:task output\n",
        ) else {
            return;
        };
        assert_eq!(got, 125, "{stderr}");
        assert!(
            stderr.contains("the connection closed before the task reported its exit status"),
            "{stderr}"
        );
    }

    // #4284: a SIGINT or SIGTERM sent to the in-box `min task run` alone,
    // and not to its socat, ends socat too, so the connection to the daemon
    // closes and the daemon stops the task. The command exits with 128 +
    // signal and prints no broken-stream line. Both stdin modes: a stdin
    // that is not a terminal is forwarded over a coprocess, and a terminal
    // stays with the shell while socat runs in a process substitution.
    #[test]
    fn min_helper_run_interrupted_alone_ends_its_socat() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        let bin = rootfs.join("hangbin");
        std::fs::create_dir_all(&bin).unwrap();
        let pidfile = rootfs.join("socat.pid");
        // A socat stand-in that reads the request and then waits, as the
        // real one does while the task runs. `exec` keeps its pid.
        std::fs::write(
            bin.join("socat"),
            format!(
                "#!/bin/sh\necho $$ > '{}'\nIFS= read -r line\nexec sleep 600\n",
                pidfile.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(bin.join("socat"), std::fs::Permissions::from_mode(0o755))
            .unwrap();

        let terminal = || {
            let mut master: libc::c_int = -1;
            let mut slave: libc::c_int = -1;
            // SAFETY: valid out-pointers for both descriptors, and NULL for
            // the optional name, termios and window size.
            let ret = unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            assert_eq!(ret, 0, "openpty: {}", std::io::Error::last_os_error());
            // SAFETY: `openpty` succeeded, so both descriptors are open and
            // ours.
            unsafe {
                use std::os::fd::FromRawFd as _;
                (
                    std::os::fd::OwnedFd::from_raw_fd(master),
                    std::os::fd::OwnedFd::from_raw_fd(slave),
                )
            }
        };

        for (signal, code) in [
            (libc::SIGTERM, 143),
            (libc::SIGINT, 130),
            (libc::SIGHUP, 129),
        ] {
            for on_terminal in [false, true] {
                let what = format!("signal {signal}, terminal {on_terminal}");
                let _ = std::fs::remove_file(&pidfile);
                // A file, not a pipe: a socat the helper leaves behind would
                // hold a pipe open and keep the test waiting.
                let stderr_path = rootfs.join("helper.err");
                let mut held = None;
                let stdin: std::process::Stdio = if on_terminal {
                    let (master, slave) = terminal();
                    held = Some(master);
                    slave.into()
                } else {
                    std::process::Stdio::null()
                };
                let Ok(mut child) = std::process::Command::new("bash")
                    .arg(rootfs.join("usr/bin/min"))
                    .args(["task", "run", "slow"])
                    .current_dir(rootfs)
                    .env_remove("TRACEPARENT")
                    .env_remove(minimald_rpc::trace::OTEL_ENV)
                    .env("PWD", rootfs)
                    .env(
                        "PATH",
                        format!(
                            "{}:{}",
                            bin.display(),
                            std::env::var("PATH").unwrap_or_default()
                        ),
                    )
                    .stdin(stdin)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::fs::File::create(&stderr_path).unwrap())
                    .spawn()
                else {
                    eprintln!("no bash to run the min helper with — skipping");
                    return;
                };
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let socat: u32 = loop {
                    if let Some(pid) = std::fs::read_to_string(&pidfile)
                        .ok()
                        .and_then(|s| s.trim().parse().ok())
                    {
                        break pid;
                    }
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("{what}: no socat");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                };
                // Ends the fixture's processes, so a failure leaves none.
                let end_fixture = |child: &mut std::process::Child| {
                    let _ = child.kill();
                    let _ = child.wait();
                    // SAFETY: kill(2) with SIGKILL on the stand-in this
                    // test started.
                    unsafe { libc::kill(libc::pid_t::try_from(socat).unwrap(), libc::SIGKILL) };
                };
                // Let the helper reach its read of the daemon's answer.
                std::thread::sleep(std::time::Duration::from_millis(300));
                // SAFETY: kill(2) on the helper this test spawned and has
                // not reaped.
                let pid = libc::pid_t::try_from(child.id()).unwrap();
                assert_eq!(unsafe { libc::kill(pid, signal) }, 0, "{what}");
                let status = wait_within(&mut child, std::time::Duration::from_secs(10));
                drop(held);
                let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
                let Some(status) = status else {
                    end_fixture(&mut child);
                    panic!("{what}: the helper did not exit: {stderr}");
                };
                if status.code() != Some(code) {
                    end_fixture(&mut child);
                }
                assert_eq!(status.code(), Some(code), "{what}: {stderr}");
                assert!(
                    !stderr.contains("the connection closed"),
                    "{what}: {stderr}"
                );
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while process_runs(socat) && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                if process_runs(socat) {
                    // SAFETY: kill(2) with SIGKILL on the stand-in, so the
                    // test leaves no process behind.
                    unsafe { libc::kill(libc::pid_t::try_from(socat).unwrap(), libc::SIGKILL) };
                    panic!("{what}: socat still runs, so the connection stays open");
                }
            }
        }
    }

    // #4284: a signal that reaches a `run` after it started socat and
    // before it recorded socat's pid is held back, and acted on once the
    // pid is known: socat is ended, and the command exits with 128 +
    // signal. That window is in the shell, between a fork and an
    // assignment, and no stand-in can hold it open, so this drives the
    // two steps the helper takes around it, with the signal sent inside.
    #[test]
    fn min_helper_run_acts_on_a_signal_held_back_while_socat_starts() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        let pidfile = rootfs.join("socat.pid");
        for (name, code) in [("INT", 130), ("TERM", 143), ("HUP", 129)] {
            let _ = std::fs::remove_file(&pidfile);
            let Ok(mut child) = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!(
                    ". '{}'; f() {{ local __min_pending='' sock_pid=''; __min_defer_signals; \
                     kill -{name} $$; sleep 600 & sock_pid=$!; echo \"$sock_pid\" > '{}'; \
                     __min_arm_signals; echo NOT-ENDED; }}; f",
                    rootfs.join("usr/bin/min").display(),
                    pidfile.display()
                ))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            else {
                eprintln!("no bash to run the min helper with — skipping");
                return;
            };
            let status = wait_within(&mut child, std::time::Duration::from_secs(10));
            let socat: Option<u32> = std::fs::read_to_string(&pidfile)
                .ok()
                .and_then(|s| s.trim().parse().ok());
            let end_fixture = |child: &mut std::process::Child| {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(pid) = socat {
                    // SAFETY: kill(2) with SIGKILL on the stand-in this
                    // test started.
                    unsafe { libc::kill(libc::pid_t::try_from(pid).unwrap(), libc::SIGKILL) };
                }
            };
            let Some(pid) = socat else {
                end_fixture(&mut child);
                panic!("SIG{name}: the stand-in never started");
            };
            if status.and_then(|s| s.code()) != Some(code) {
                end_fixture(&mut child);
                panic!("SIG{name}: the helper ended with {status:?}, not {code}");
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while process_runs(pid) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if process_runs(pid) {
                end_fixture(&mut child);
                panic!("SIG{name}: the held-back signal left socat running");
            }
        }
    }

    // T48: only a run hides socat's stderr. A call that prints no line of
    // its own, as `min net expose` does, keeps socat's connect error.
    #[test]
    fn min_helper_expose_keeps_socat_connect_error() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        let bin = rootfs.join("refusedbin");
        std::fs::create_dir_all(&bin).unwrap();
        let socat = bin.join("socat");
        // What socat prints when /run/minenv_sock is not there.
        std::fs::write(
            &socat,
            "#!/bin/sh\necho 'socat[1] E connect(5, AF=1 \"/run/minenv_sock\", 18): \
             No such file or directory' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let Ok(out) = std::process::Command::new("bash")
            .arg(rootfs.join("usr/bin/min"))
            .args(["net", "expose", "8080"])
            .current_dir(rootfs)
            .env_remove("TRACEPARENT")
            .env_remove(minimald_rpc::trace::OTEL_ENV)
            .env("PWD", rootfs)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .stdin(std::process::Stdio::null())
            .output()
        else {
            eprintln!("no bash to run the min helper with — skipping");
            return;
        };
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("No such file or directory"),
            "socat's connect error must reach stderr: {stderr}"
        );
    }

    /// The real `socat` on this host's `PATH`, or `None` when it has none.
    fn host_socat() -> Option<PathBuf> {
        std::env::var_os("PATH")
            .into_iter()
            .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
            .map(|dir| dir.join("socat"))
            .find(|candidate| candidate.is_file())
    }

    /// How long one helper run against the test channel can take before
    /// the watchdog kills it. A healthy run takes well under a second.
    const MIN_HELPER_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

    /// Runs the installed `min` helper with `args` and `stdin` on its
    /// stdin, through the host's real `socat`, against a socket that
    /// `serve` answers in place of `/run/minenv_sock`. The listener reads
    /// the request line as the session listener does, with a buffered read
    /// that it then drops. Returns stdout, stderr and the exit code, or
    /// `None` when the host has no bash or no socat. A run that does not
    /// end within `MIN_HELPER_DEADLINE` panics with the stderr it printed.
    fn run_min_against_channel(
        rootfs: &Path,
        args: &[&str],
        stdin: Vec<u8>,
        serve: impl FnOnce(UnixStream, String) + Send + 'static,
    ) -> Option<(String, String, i32)> {
        run_min_against_channel_within(rootfs, args, stdin, true, MIN_HELPER_DEADLINE, serve)
    }

    /// `run_min_against_channel`, with the deadline given, and a stdin that
    /// stays open after `stdin` when `close_stdin` is false. The helper
    /// runs in its own process group. A watchdog thread kills that group,
    /// bash and socat with it, when the run outlives `deadline`. The
    /// channel side's reads time out before that, so a channel that waits
    /// for an EOF that never comes fails too.
    fn run_min_against_channel_within(
        rootfs: &Path,
        args: &[&str],
        stdin: Vec<u8>,
        close_stdin: bool,
        deadline: std::time::Duration,
        serve: impl FnOnce(UnixStream, String) + Send + 'static,
    ) -> Option<(String, String, i32)> {
        use std::io::{BufRead as _, BufReader, Read as _};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::process::CommandExt as _;
        use std::sync::{Arc, Mutex, mpsc};

        let Some(socat) = host_socat() else {
            eprintln!("no socat to run the min helper with — skipping");
            return None;
        };
        let sock = rootfs.join("minenv_sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let bin = rootfs.join("channelbin");
        std::fs::create_dir_all(&bin).unwrap();
        let wrapper = bin.join("socat");
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/bash\nargs=()\nfor a in \"$@\"; do args+=(\"${{a/UNIX-CONNECT:\\/run\\/minenv_sock/UNIX-CONNECT:{}}}\"); done\nexec '{}' \"${{args[@]}}\"\n",
                sock.display(),
                socat.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();

        // The channel side's reads give up before the watchdog fires, so a
        // read that waits for an EOF that never comes fails with its own
        // message.
        let read_timeout = deadline * 2 / 3;
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(read_timeout)).unwrap();
            // Bytes that arrive before the channel asks for them would sit
            // in the kernel buffer now, and the buffered read below would
            // take them with the line.
            std::thread::sleep(std::time::Duration::from_millis(200));
            let mut raw = Vec::new();
            BufReader::new(&stream).read_until(b'\n', &mut raw).unwrap();
            let line = String::from_utf8(raw).unwrap();
            serve(stream, line.trim_end_matches('\n').to_string());
        });

        let script = rootfs.join("usr/bin/min");
        let mut child = std::process::Command::new("bash")
            .arg(script.to_str().unwrap())
            .args(args)
            .current_dir(rootfs)
            // Both change the request's first group, and the channel side
            // expects a bare `run%`.
            .env_remove("TRACEPARENT")
            .env_remove("MINIMAL_OTEL")
            .env("PWD", rootfs)
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .process_group(0)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| eprintln!("no bash to run the min helper with — skipping: {e}"))
            .ok()?;
        let pgid = child.id() as libc::pid_t;

        // The watchdog waits for the run to end, and kills the helper's
        // process group when it does not end by the deadline.
        let (done_tx, done_rx) = mpsc::channel::<()>();
        let watchdog = std::thread::spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) = done_rx.recv_timeout(deadline) {
                // SAFETY: kill(2) with a negative pid signals the process
                // group that `process_group(0)` made for this child.
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                true
            } else {
                false
            }
        });

        let (release_tx, release_rx) = mpsc::channel::<()>();
        let mut pipe = child.stdin.take().unwrap();
        let feeder = std::thread::spawn(move || {
            // A task that ends before it reads all of its stdin closes the
            // pipe, so this write can fail.
            let _ = pipe.write_all(&stdin);
            if !close_stdin {
                // Hold the stdin open until the helper ends.
                let _ = release_rx.recv();
            }
        });
        let collect = |mut from: Box<dyn std::io::Read + Send>| {
            let sink = Arc::new(Mutex::new(Vec::new()));
            let into = Arc::clone(&sink);
            let reader = std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = from.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    into.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            });
            (sink, reader)
        };
        let (stdout, stdout_reader) = collect(Box::new(child.stdout.take().unwrap()));
        let (stderr, stderr_reader) = collect(Box::new(child.stderr.take().unwrap()));
        let status = child.wait().unwrap();
        let _ = done_tx.send(());
        let killed = watchdog.join().unwrap();
        // The group is gone after a kill. On a normal exit, a background
        // copy can still hold the pipes, so end the group before the reads.
        // SAFETY: as above, the child's own process group.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
        let _ = stdout_reader.join();
        let _ = stderr_reader.join();
        drop(release_tx);
        let _ = feeder.join();
        let stdout = String::from_utf8_lossy(&stdout.lock().unwrap()).into_owned();
        let stderr = String::from_utf8_lossy(&stderr.lock().unwrap()).into_owned();
        assert!(
            !killed,
            "the min helper did not end within {deadline:?} and was killed; stderr: {stderr}"
        );
        // The channel side reads with a timeout, so it ends soon after the
        // helper does.
        let waited = std::time::Instant::now();
        while !server.is_finished() && waited.elapsed() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            server.is_finished(),
            "the channel side did not end within {deadline:?}; helper stderr: {stderr}"
        );
        if server.join().is_err() {
            panic!("the channel side failed its checks; helper stderr: {stderr}");
        }
        Some((stdout, stderr, status.code().unwrap_or(-1)))
    }

    // A run whose stdin never ends and whose channel waits for that EOF
    // fails within seconds, with the helper's stderr, and does not hang
    // the test binary.
    #[test]
    fn min_helper_run_against_channel_fails_fast_when_stdin_never_ends() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        if host_socat().is_none() {
            eprintln!("no socat to run the min helper with — skipping");
            return;
        }
        let deadline = std::time::Duration::from_secs(3);
        let started = std::time::Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_min_against_channel_within(
                rootfs,
                &["task", "run", "query"],
                b"never ends\n".to_vec(),
                false,
                deadline,
                |mut stream, _line| {
                    use std::io::Read as _;
                    writeln!(stream, "stdin:").unwrap();
                    let mut got = Vec::new();
                    stream.read_to_end(&mut got).unwrap();
                },
            )
        }));
        let elapsed = started.elapsed();
        let panic = outcome.expect_err("a run that never ends must fail");
        let message = panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_string()))
            .unwrap_or_default();
        assert!(
            message.contains("stderr:"),
            "the failure carries the helper's stderr: {message}"
        );
        assert!(
            elapsed < deadline * 3,
            "the failure came after {elapsed:?}, not within seconds"
        );
    }

    /// The data of a `run` request line, past `run%`.
    fn run_request_data(line: &str) -> TaskRunRequest {
        let data = line
            .strip_prefix("run%")
            .unwrap_or_else(|| panic!("not a run request: {line:?}"));
        TaskRunRequest::parse(data)
    }

    // T123, BOX-038: the in-box `min task run` is a task box's entrypoint,
    // so the run's stdin is its stdin. It says in the request that it
    // forwards that stdin, sends it only after the channel's `stdin:` line,
    // and closes it at its EOF. A run the channel refuses never sends it.
    #[test]
    fn minenv_run_forwards_stdin_to_the_task() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        let input = b"select 1;\nselect 2;\n".to_vec();
        let expected = input.clone();
        let Some((stdout, stderr, code)) = run_min_against_channel(
            rootfs,
            &["task", "run", "query", "--limit", "5"],
            input,
            move |mut stream, line| {
                use std::io::Read as _;
                let request = run_request_data(&line);
                assert!(
                    request.stdin,
                    "the request says it forwards stdin: {line:?}"
                );
                assert_eq!(request.task, "query");
                assert_eq!(
                    request.args,
                    TaskRunArgs::Argv(vec!["--limit".to_string(), "5".to_string()])
                );
                writeln!(stream, "stdin:").unwrap();
                let mut got = Vec::new();
                stream.read_to_end(&mut got).unwrap();
                assert_eq!(got, expected, "all of the stdin, after the line, then EOF");
                writeln!(stream, "msg:read {} bytes", got.len()).unwrap();
                writeln!(stream, "exit:0").unwrap();
            },
        ) else {
            return;
        };
        assert_eq!(code, 0, "{stdout} {stderr}");
        assert_eq!(stdout, "read 20 bytes\n");

        // A refusal sends no `stdin:` line, so the helper sends none of
        // its stdin, and it exits with the refusal's code.
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        let Some((stdout, stderr, code)) = run_min_against_channel(
            rootfs,
            &["task", "run", "nope"],
            b"never sent\n".to_vec(),
            |mut stream, line| {
                use std::io::Read as _;
                assert!(run_request_data(&line).stdin);
                write!(stream, "error: no such task 'nope'\nexit:4\n").unwrap();
                let mut got = Vec::new();
                stream.read_to_end(&mut got).unwrap();
                assert!(got.is_empty(), "no stdin without `stdin:`: {got:?}");
            },
        ) else {
            return;
        };
        assert_eq!(code, 4, "{stdout} {stderr}");
        assert!(stdout.is_empty(), "{stdout}");
        assert!(stderr.contains("no such task 'nope'"), "{stderr}");

        // The flag is a fourth group, after the environment, and an older
        // request without it forwards nothing.
        let parsed = TaskRunRequest::parse("/w\u{1e}lint\u{1e}A=1\u{1f}B=2\u{1e}stdin");
        assert!(parsed.stdin);
        assert_eq!(parsed.env.get("B").map(String::as_str), Some("2"));
        let parsed = TaskRunRequest::parse("/w\u{1e}lint\u{1e}A=1");
        assert!(!parsed.stdin);
        let mut marked = TaskRunRequest::parse("/w\u{1e}lint\u{1e}A=1\u{1e}stdin");
        marked.mark_invalid_bytes(b"/w\x1elint\x1eA=\xff\x1estdin");
        assert!(marked.invalid_env.contains("A"));
    }

    /// The channel side of a forwarded `run`, built from the pieces the
    /// channel's `run_task` uses: a `stdin:` line, the task's stdin fed by
    /// [`crate::exec::ForwardedStdin`], its stdout as `msg:` lines and its
    /// stderr as `err:` lines, then its exit code and the close.
    fn serve_task(script: &'static str) -> impl FnOnce(UnixStream, String) + Send + 'static {
        move |stream, line| {
            assert!(run_request_data(&line).stdin, "{line:?}");
            let mut task = std::process::Command::new("/bin/sh")
                .args(["-c", script])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut forwarded =
                crate::exec::ForwardedStdin::start(&stream, task.stdin.take().unwrap()).unwrap();
            let shared = Arc::new(Mutex::new(stream.try_clone().unwrap()));
            writeln!(shared.lock().unwrap(), "stdin:").unwrap();
            let (stdout, stderr) = (task.stdout.take().unwrap(), task.stderr.take().unwrap());
            let (out, err) = (shared.clone(), shared.clone());
            let out = std::thread::spawn(move || forward_lines(stdout, &out, "msg"));
            let err = std::thread::spawn(move || forward_lines(stderr, &err, "err"));
            out.join().unwrap();
            err.join().unwrap();
            let status = task.wait().unwrap();
            forwarded.task_ended();
            let result = match status.code() {
                Some(0) => Ok(true),
                code => Err(Error::Execution {
                    idx: 0,
                    code: code.unwrap_or(1),
                    reason: String::new(),
                    stderr: String::new(),
                    stdout: String::new(),
                }),
            };
            let mut stream = stream;
            BoxChannel::end_task_run(
                &mut stream,
                true,
                "err",
                "query",
                result,
                Some(&mut forwarded),
            );
            forwarded.finish(std::time::Duration::from_secs(10));
        }
    }

    // T123, BOX-038: `cat q.sql | min task run query > out.csv` in a task
    // box. The run's stdin goes through the in-box helper to the task's
    // stdin pipe and closes at its end. The helper's stdout is the task's
    // stdout alone, and it exits with the task's code. A task that ends
    // before it reads all of its stdin still reports its code.
    #[test]
    fn task_run_pipes_stdin_through_the_in_box_helper() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        let Some((stdout, stderr, code)) = run_min_against_channel(
            rootfs,
            &["task", "run", "query"],
            b"select 1;\nselect 2;\n".to_vec(),
            serve_task("read first; echo \"first:$first\"; echo diag >&2; cat; exit 7"),
        ) else {
            return;
        };
        assert_eq!(code, 7, "{stdout} {stderr}");
        assert_eq!(stdout, "first:select 1;\nselect 2;\n");
        assert_eq!(stderr, "diag\n");

        // Far more input than any pipe holds, and a task that reads one
        // byte: the channel drops the rest, and the run still ends with
        // the task's code.
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        let Some((stdout, stderr, code)) = run_min_against_channel(
            rootfs,
            &["task", "run", "query"],
            vec![b'y'; 4 * 1024 * 1024],
            serve_task("head -c 1; echo; exit 0"),
        ) else {
            return;
        };
        assert_eq!(code, 0, "{stdout} {stderr}");
        assert_eq!(stdout, "y\n");
        assert!(stderr.is_empty(), "{stderr}");
    }

    /// Ends a run with `result` while its forwarded stdin fails with a
    /// reset connection, before or after the task ended, and returns what
    /// the channel sends the helper.
    fn end_run_after_a_stdin_reset(result: Result<bool, Error>, after_task_ended: bool) -> String {
        use std::io::Read as _;
        let (connection, helper) = UnixStream::pair().unwrap();
        let mut forwarded =
            crate::exec::ForwardedStdin::start(&connection, std::io::sink()).unwrap();
        if after_task_ended {
            forwarded.task_ended();
        }
        // A peer that closes with unread data resets the connection, so the
        // copy's next read fails.
        (&connection).write_all(b"unread").unwrap();
        drop(helper);
        forwarded.wait_for_copy_end();
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        BoxChannel::end_task_run(
            &mut ours,
            true,
            "err",
            "query",
            result,
            Some(&mut forwarded),
        );
        drop(ours);
        let mut sent = String::new();
        theirs.read_to_string(&mut sent).unwrap();
        sent
    }

    // T123, BOX-038: a task that fails with its own code while its
    // forwarded stdin fails still ends with its own code.
    #[test]
    fn task_run_pipes_stdin_through_the_in_box_helper_keeps_a_failed_task_code() {
        let failed = Err(Error::Execution {
            idx: 0,
            code: 4,
            reason: String::new(),
            stderr: String::new(),
            stdout: String::new(),
        });
        let sent = end_run_after_a_stdin_reset(failed, false);
        assert!(sent.ends_with("exit:4\n"), "{sent:?}");
        // The same reset while the task read its stdin fails a run that
        // passed, so the reset above did reach the run.
        let sent = end_run_after_a_stdin_reset(Ok(true), false);
        assert!(!sent.contains("exit:0"), "{sent:?}");
        assert!(sent.contains("could not pass its stdin"), "{sent:?}");
    }

    // T123, BOX-038: a forwarded stdin that fails after the task ended
    // with 0 leaves the run's code 0.
    #[test]
    fn task_run_pipes_stdin_through_the_in_box_helper_keeps_a_pass_after_the_task_ended() {
        let sent = end_run_after_a_stdin_reset(Ok(true), true);
        assert_eq!(sent, "exit:0\n");
    }

    /// T62: a refusal for a project configuration error exits 3 (a link a
    /// box may not follow among them), a missing package exits 4, and any
    /// other refusal exits 125.
    #[test]
    fn refusal_exit_code_gives_a_config_error_exit_3() {
        let config = Error::Config(mctx::ConfigError::InvalidRemoteCacheUrl(String::new()));
        assert_eq!(refusal_exit_code(&config), 3);
        let other = Error::Other(anyhow::anyhow!("no sandbox"));
        assert_eq!(refusal_exit_code(&other), 125);
        let conflict = Error::Graph(Box::new(graph::Error::ConflictingStack {
            name: "dev".into(),
        }));
        assert_eq!(refusal_exit_code(&conflict), 3);
        let missing = Error::Graph(Box::new(graph::Error::NoSuchPkg {
            name: "nope".into(),
        }));
        assert_eq!(refusal_exit_code(&missing), 4);
        let fetch = Error::Graph(Box::new(graph::Error::Fetch("offline".into())));
        assert_eq!(refusal_exit_code(&fetch), 125);
        let refused = Error::Graph(Box::new(graph::Error::LinkRefused {
            link: "../elsewhere".into(),
            reason: "it leads out of the project".into(),
        }));
        assert_eq!(refusal_exit_code(&refused), 3);
    }

    /// The channel's trace log never carries a `run` request's environment.
    #[test]
    fn loggable_request_cuts_the_run_environment() {
        let line = "run%/w\u{1e}lint\u{1f}a\u{1e}TOKEN=secret\u{1f}HOME=/h";
        let logged = loggable_request(line);
        assert_eq!(
            logged,
            "run%/w\u{1e}lint\u{1f}a\u{1e}<environment redacted>"
        );
        assert_eq!(loggable_request("run%lint a b"), "run%lint a b");
    }

    /// BCLI-010 (T62): `min task run`, a task box's entrypoint, exits with
    /// the code the channel relays for the task, and the channel relays the
    /// task's own code.
    #[test]
    fn task_entrypoint_relays_the_task_exit_code() {
        // The channel side: the code that ends a run.
        let failed = |code| {
            Err(Error::Execution {
                idx: 0,
                code,
                reason: String::new(),
                stderr: String::new(),
                stdout: String::new(),
            })
        };
        assert_eq!(relayed_exit_code(&Ok(())), Some(0));
        assert_eq!(relayed_exit_code(&failed(3)), Some(3));
        assert_eq!(relayed_exit_code(&failed(137)), Some(137));
        assert_eq!(relayed_exit_code(&failed(0)), Some(1));
        assert_eq!(relayed_exit_code(&failed(300)), Some(1));
        assert_eq!(relayed_exit_code(&failed(-1)), Some(1));
        assert_eq!(
            relayed_exit_code(&Err(Error::Other(anyhow::anyhow!("no sandbox")))),
            None
        );

        // The helper side: it exits with the relayed code, after the
        // task's output.
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        for (args, code) in [
            (&["task", "run", "lint"][..], 3),
            (&["task", "run", "lint"][..], 0),
            (&["run", "lint"][..], 42),
            (&["task", "run", "lint"][..], 137),
        ] {
            let reply = format!("msg:task output\nexit:{code}\n");
            let Some((stdout, stderr, got, _)) = run_min_against(rootfs, rootfs, args, &[], &reply)
            else {
                return;
            };
            assert_eq!(got, code, "{args:?}: {stdout} {stderr}");
            assert!(stdout.contains("task output"), "{args:?}: {stdout}");
        }

        // A refusal exits with the code the channel sends after it.
        for (reply, code) in [
            ("error: no such task nope\nexit:4\n", 4),
            (
                "err:usage line\nerror: failed parsing arguments for task\nexit:2\n",
                2,
            ),
            (
                "err:report\nerror: sandbox command failed.\nexit:125\n",
                125,
            ),
            ("err:report\nerror: sandbox command failed.\nexit:3\n", 3),
            // A refusal with no `exit:` line, as an older daemon sends.
            ("error: no such task nope\n", 125),
        ] {
            let Some((stdout, stderr, got, _)) =
                run_min_against(rootfs, rootfs, &["task", "run", "nope"], &[], reply)
            else {
                return;
            };
            assert_eq!(got, code, "{reply:?}: {stderr}");
            assert!(stderr.contains("error:"), "{reply:?}: {stderr}");
            assert!(stdout.is_empty(), "{reply:?}: {stdout}");
            assert!(
                !stderr.contains("the connection closed"),
                "{reply:?}: {stderr}"
            );
        }

        // A stream that ends with no `exit:` line, as when the connection
        // drops mid-task, is a failure of min, not a success.
        for reply in ["msg:task output\n", "msg:task output\ndone:\n", ""] {
            let Some((_, stderr, got, _)) =
                run_min_against(rootfs, rootfs, &["task", "run", "lint"], &[], reply)
            else {
                return;
            };
            assert_eq!(got, 125, "{reply:?}: {stderr}");
            assert!(
                stderr.contains("the connection closed before the task reported its exit status"),
                "{reply:?}: {stderr}"
            );
        }

        // A line that `echo` reads as a flag prints as it is.
        let Some((stdout, stderr, got, _)) = run_min_against(
            rootfs,
            rootfs,
            &["task", "run", "lint"],
            &[],
            "msg:-n\nerr:-E\nexit:0\n",
        ) else {
            return;
        };
        assert_eq!(got, 0, "{stderr}");
        assert_eq!(stdout, "-n\n");
        assert_eq!(stderr, "-E\n");

        // A name the channel echoes stays on one line, so a newline in it
        // cannot end the run with an `exit:` line of its own.
        assert_eq!(one_line("nope\nexit:0"), "nope\\nexit:0");
        assert_eq!(one_line("nope\r\x1b"), "nope\\r\\u{1b}");
        assert_eq!(one_line("lint"), "lint");

        // A task that writes only to stderr leaves the helper's stdout empty.
        let Some((stdout, stderr, got, _)) = run_min_against(
            rootfs,
            rootfs,
            &["task", "run", "lint"],
            &[],
            "err:task stderr\nexit:1\n",
        ) else {
            return;
        };
        assert_eq!(got, 1, "{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
        assert!(stderr.contains("task stderr"), "{stderr}");

        // The channel side of a refusal and of the task's stderr.
        use std::io::Read as _;
        let read_all = |mut rx: UnixStream| {
            let mut got = String::new();
            rx.read_to_string(&mut got).unwrap();
            got
        };
        let (mut tx, rx) = UnixStream::pair().unwrap();
        relay_refusal_exit(&mut tx, true, "nope", EXIT_NOT_FOUND);
        relay_refusal_exit(&mut tx, false, "nope", EXIT_NOT_FOUND);
        drop(tx);
        assert_eq!(read_all(rx), "exit:4\n");

        let (tx, rx) = UnixStream::pair().unwrap();
        forward_lines(&b"one\ntwo\n"[..], &Mutex::new(tx), "err");
        assert_eq!(read_all(rx), "err:one\nerr:two\n");

        let (tx, rx) = UnixStream::pair().unwrap();
        let (mut out, mut err) = StreamWriter::pair_tagged(&tx, "err").unwrap();
        drop(tx);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            use tokio::io::AsyncWriteExt as _;
            out.write_all(b"to stdout\n").await.unwrap();
            err.write_all(b"to stderr\n").await.unwrap();
        });
        drop((out, err));
        assert_eq!(read_all(rx), "msg:to stdout\nerr:to stderr\n");
    }

    /// TEL-023 on a task box (T43): the task an in-box `min task run` runs
    /// gets the request span's `TRACEPARENT` on opt-in, over whatever the
    /// task declares, and keeps its other variables. The helper's exported
    /// `TRACEPARENT` is not what it gets: that names the exec, and the task's
    /// work is a child of the span that served the request. A helper that
    /// opted out hands the task the marker and no `TRACEPARENT`; with
    /// telemetry off, or no recorded span, nothing is added. Scenario 712b.
    #[test]
    fn an_in_box_task_run_gives_the_task_the_request_traceparent() {
        let exec_tp = "00-af79b928d8ae574b659f1fbf40208758-ed105930ec67df47-01";
        let span_tp = "00-af79b928d8ae574b659f1fbf40208758-1111111111111111-01";
        let declared = || {
            BTreeMap::from([
                ("KEPT".to_string(), EnvVarValue::Value("k".to_string())),
                (
                    "TRACEPARENT".to_string(),
                    EnvVarValue::Value("from-toml".to_string()),
                ),
            ])
        };
        let on = TaskRunRequest::parse(&format!(
            "/workbench{RUN_GROUP_SEP}t{RUN_GROUP_SEP}TRACEPARENT={exec_tp}"
        ));

        let mut vars = declared();
        let joined = TaskTrace::Parent(Some(span_tp.to_string()));
        run_task_trace(&mut vars, true, joined.clone(), &on.env);
        assert_eq!(
            vars,
            BTreeMap::from([
                ("KEPT".to_string(), EnvVarValue::Value("k".to_string())),
                (
                    "TRACEPARENT".to_string(),
                    EnvVarValue::Value(span_tp.to_string()),
                ),
            ]),
            "the task gets the request span's TRACEPARENT and keeps the rest"
        );

        // Telemetry off, or a request span no export records: nothing added.
        for (telemetry_on, traceparent) in [(false, Some(span_tp.to_string())), (true, None)] {
            let mut vars = declared();
            run_task_trace(
                &mut vars,
                telemetry_on,
                TaskTrace::Parent(traceparent),
                &on.env,
            );
            assert_eq!(vars, declared());
        }

        // TEL-045: a helper whose exported environment carries the opt-out
        // marker opts its task out, even with a TRACEPARENT for the request.
        let off = TaskRunRequest::parse(&format!(
            "/workbench{RUN_GROUP_SEP}t{RUN_GROUP_SEP}{}={}",
            minimald_rpc::trace::OTEL_ENV,
            minimald_rpc::trace::OTEL_OFF,
        ));
        let mut vars = BTreeMap::new();
        run_task_trace(&mut vars, true, joined, &off.env);
        assert_eq!(
            vars,
            BTreeMap::from([(
                minimald_rpc::trace::OTEL_ENV.to_string(),
                EnvVarValue::Value(minimald_rpc::trace::OTEL_OFF.to_string()),
            )])
        );
    }

    /// TEL-024 on the in-box path: with no exporter the request span is not
    /// recorded, so a `run` request yields no `TRACEPARENT` for its task,
    /// even when the helper sent one.
    #[test]
    fn an_unrecorded_request_span_gives_the_task_no_traceparent() {
        let tp = "00-af79b928d8ae574b659f1fbf40208758-ed105930ec67df47-01";
        let line = format!("traceparent%{tp}%run%/workbench{RUN_GROUP_SEP}t");
        let (_, request, trace) = super::channel_request_span(&line, "b", None);
        assert_eq!(request, format!("run%/workbench{RUN_GROUP_SEP}t"));
        assert_eq!(trace, TaskTrace::Parent(None));
    }

    /// TEL-045 on the in-box path: a helper that opted out sends the
    /// opt-out on the request itself (`otel%off%`). The daemon's span for
    /// the request is marked `telemetry=opt-out`, parents nothing, and is
    /// exported nowhere, nor is a span under it; the same request without
    /// the prefix is exported. The task gets `MINIMAL_OTEL=off` and no
    /// `TRACEPARENT`, from the request alone: a Line-form request has no
    /// environment to carry the marker in. Scenario 712e.
    #[test]
    fn an_opted_out_helper_request_records_no_span_and_opts_its_task_out() {
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
        use tracing_subscriber::layer::SubscriberExt as _;

        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let log = crate::test_harness::SpanLog::default();
        let _g = tracing::subscriber::set_default(
            tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("t")))
                .with(log.clone()),
        );
        let exported = || -> Vec<String> {
            exporter
                .get_finished_spans()
                .unwrap()
                .iter()
                .map(|s| s.name.to_string())
                .collect()
        };

        let run = format!("run%/workbench{RUN_GROUP_SEP}t");
        let line = format!("otel%off%{run}");
        let (span, request, trace) = super::channel_request_span(&line, "off", None);
        assert_eq!(request, run);
        assert_eq!(trace, TaskTrace::OptedOut);
        span.in_scope(|| drop(tracing::info_span!("under").entered()));
        drop(span);
        let served = log.one("session.channel", "box.id", "off");
        assert_eq!(served.field("telemetry"), Some(crate::exec::OPT_OUT));
        assert_eq!(served.field("parent_span_id"), None, "{served:?}");
        assert!(served.field("trace_id").is_some(), "ids for the file log");
        assert_eq!(exported(), Vec::<String>::new(), "nothing exported");

        let (span, request, trace) = super::channel_request_span(&run, "on", None);
        assert_eq!(request, run);
        assert_eq!(trace, TaskTrace::Parent(None));
        drop(span);
        assert_eq!(exported(), vec!["session.channel".to_string()]);

        // Only `off` opts out; another value is stripped and ignored.
        let (_, request, trace) = super::channel_request_span("otel%on%net-expose%8770", "b", None);
        assert_eq!(request, "net-expose%8770");
        assert_eq!(trace, TaskTrace::Parent(None));

        let off = BTreeMap::from([(
            minimald_rpc::trace::OTEL_ENV.to_string(),
            EnvVarValue::Value(minimald_rpc::trace::OTEL_OFF.to_string()),
        )]);
        for telemetry_on in [true, false] {
            let line_form = TaskRunRequest::parse("t");
            assert!(line_form.env.is_empty());
            let mut vars = BTreeMap::new();
            run_task_trace(&mut vars, telemetry_on, TaskTrace::OptedOut, &line_form.env);
            assert_eq!(vars, off, "telemetry_on={telemetry_on}");
        }
    }

    /// The Line form an older helper sends (`run%<task> <args>`: no prefix,
    /// no environment) hands its task nothing, as before T43's fix: its
    /// request span is a root the daemon minted, and a recorded root is no
    /// trace the caller asked to join. A prefixed request's recorded span
    /// is handed on; an unrecorded one never is (TEL-024).
    #[test]
    fn a_bare_request_hands_its_task_no_traceparent() {
        let span_tp = "00-af79b928d8ae574b659f1fbf40208758-1111111111111111-01";
        assert_eq!(task_traceparent(false, Some(span_tp.to_string())), None);
        assert_eq!(task_traceparent(false, None), None);
        assert_eq!(task_traceparent(true, None), None);
        assert_eq!(
            task_traceparent(true, Some(span_tp.to_string())),
            Some(span_tp.to_string())
        );

        let (_, request, trace) = super::channel_request_span("run%lint a b", "old", None);
        assert_eq!(request, "run%lint a b");
        assert_eq!(trace, TaskTrace::Parent(None));
        let line_form = TaskRunRequest::parse("lint a b");
        assert_eq!(line_form.args, TaskRunArgs::Line("a b".to_string()));
        let mut vars = BTreeMap::new();
        run_task_trace(&mut vars, true, trace, &line_form.env);
        assert_eq!(vars, BTreeMap::new());
    }

    /// BCLI-010 (T62): the request `min task run` sends carries the caller's
    /// args with their spaces, its `$PWD` and its exported variables. The
    /// channel fills the task's `inherit` variables from them and starts an
    /// `inherit_cwd` task in that directory.
    #[test]
    fn task_entrypoint_carries_env_cwd_and_args() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();
        let cwd = rootfs.join("some dir");
        std::fs::create_dir_all(&cwd).unwrap();

        let Some((stdout, stderr, code, request)) = run_min_against(
            rootfs,
            &cwd,
            &[
                "task",
                "run",
                "lint",
                "--name",
                "two words",
                "back\\slash",
                "",
            ],
            &[("CALLER_TOKEN", "a=b\nline two\x1fx\\y")],
            "exit:0\n",
        ) else {
            return;
        };
        assert_eq!(code, 0, "{stdout} {stderr}");
        let data = request
            .trim_end_matches('\n')
            .strip_prefix("run%")
            .unwrap_or_else(|| panic!("not a run request: {request:?}"));
        let parsed = TaskRunRequest::parse(data);
        assert!(parsed.relays_exit());
        assert_eq!(parsed.task, "lint");
        assert_eq!(
            parsed.args,
            TaskRunArgs::Argv(vec![
                "--name".to_string(),
                "two words".to_string(),
                "back\\slash".to_string(),
                String::new(),
            ])
        );
        assert_eq!(parsed.cwd.as_deref(), cwd.to_str());
        assert_eq!(
            parsed.env.get("CALLER_TOKEN").map(String::as_str),
            Some("a=b\nline two\x1fx\\y")
        );

        // An older helper's `<task> <args>` line still parses, and reads
        // no `exit:` line.
        let legacy = TaskRunRequest::parse("lint --name x");
        assert_eq!(legacy.task, "lint");
        assert_eq!(legacy.args, TaskRunArgs::Line("--name x".to_string()));
        assert!(!legacy.relays_exit());

        // Env: the caller's value fills an `inherit` variable, and one the
        // caller does not set refuses the run, not read from the daemon.
        let mut vars = BTreeMap::from([
            ("CALLER_TOKEN".to_string(), EnvVarValue::Inherit),
            ("NOT_SET_BY_CALLER".to_string(), EnvVarValue::Inherit),
        ]);
        assert_eq!(
            inherit_from_caller(&mut vars, &parsed.env, &parsed.invalid_env),
            Err("NOT_SET_BY_CALLER".to_string())
        );
        let mut vars = BTreeMap::from([
            ("CALLER_TOKEN".to_string(), EnvVarValue::Inherit),
            ("FIXED".to_string(), EnvVarValue::Value("v".to_string())),
        ]);
        assert_eq!(
            inherit_from_caller(&mut vars, &parsed.env, &parsed.invalid_env),
            Ok(())
        );
        assert_eq!(
            vars,
            BTreeMap::from([
                (
                    "CALLER_TOKEN".to_string(),
                    EnvVarValue::Value("a=b\nline two\x1fx\\y".to_string())
                ),
                ("FIXED".to_string(), EnvVarValue::Value("v".to_string())),
            ])
        );

        // Cwd: an `inherit_cwd` task starts in the caller's directory under
        // `/workbench` when the session's tree has it.
        let working = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(working.path().join("sub/deeper")).unwrap();
        let w = working.path();
        assert_eq!(
            start_dir_in_box(true, Some("/workbench/sub/deeper"), w),
            Ok(Some("/workbench/sub/deeper".to_string()))
        );
        assert_eq!(start_dir_in_box(true, Some("/workbench"), w), Ok(None));
        assert_eq!(start_dir_in_box(false, Some("/workbench/sub"), w), Ok(None));
        assert_eq!(start_dir_in_box(true, None, w), Ok(None));
        // A symlink in the box's tree that points out of it is not a
        // directory under `/workbench`.
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), w.join("escape")).unwrap();
        for outside in [
            "/workbench/missing",
            "/home",
            "/workbench/../etc",
            "/workbench/escape",
        ] {
            let notice = start_dir_in_box(true, Some(outside), w).unwrap_err();
            assert_eq!(
                notice,
                format!(
                    "{outside} is not a directory under /workbench, so the task runs in /workbench."
                )
            );
        }
        // A `$PWD` with a newline in it stays on one line in the notice.
        let notice = start_dir_in_box(true, Some("/home\nexit:0"), w).unwrap_err();
        assert!(!notice.contains('\n'), "{notice:?}");
        assert!(notice.starts_with("/home\\nexit:0 is not"), "{notice:?}");

        // Bytes that are not valid UTF-8: a declared `inherit` value that
        // held one refuses the run with the laptop's text, as does an
        // argument. An undeclared variable that held one is ignored.
        let raw = b"traceparent%00-ab-cd-01%run%/workbench\x1elint\x1fok\x1fbad\xff\x1e\
                    TOKEN=caf\xe9\x1fOTHER=\xfe\x1fFINE=v";
        let data = run_data_bytes(raw).unwrap();
        let mut parsed = TaskRunRequest::parse(&String::from_utf8_lossy(data));
        parsed.mark_invalid_bytes(data);
        assert!(parsed.invalid_arg);
        assert_eq!(
            parsed.invalid_env,
            BTreeSet::from(["TOKEN".to_string(), "OTHER".to_string()])
        );
        assert_eq!(run_data_bytes(b"search%x\xff"), None);
        // The opt-out prefix is skipped the same way (TEL-045).
        assert_eq!(
            run_data_bytes(b"otel%off%run%/w\x1et\xff"),
            Some(&b"/w\x1et\xff"[..])
        );
        assert_eq!(run_data_bytes(b"otel%off%search%x"), None);
        let mut vars = BTreeMap::from([
            ("TOKEN".to_string(), EnvVarValue::Inherit),
            ("FINE".to_string(), EnvVarValue::Inherit),
        ]);
        assert_eq!(
            inherit_from_caller(&mut vars, &parsed.env, &parsed.invalid_env),
            Err("TOKEN".to_string())
        );
        let mut vars = BTreeMap::from([("FINE".to_string(), EnvVarValue::Inherit)]);
        assert_eq!(
            inherit_from_caller(&mut vars, &parsed.env, &parsed.invalid_env),
            Ok(())
        );
        assert_eq!(
            inherit_refusal("lint", "TOKEN"),
            "error: task 'lint' declares `env_vars.TOKEN = { inherit = true }`, \
             but TOKEN is not set in this shell; export it before running the task"
        );
        assert_eq!(
            invalid_arg_refusal("lint"),
            "error: an argument for task 'lint' is not valid UTF-8, so the task did not run"
        );
        let mut valid_args = TaskRunRequest::parse("/workbench\x1elint\x1fok\x1eFINE=v");
        valid_args.mark_invalid_bytes(b"/workbench\x1elint\x1fok\x1eFINE=v");
        assert!(!valid_args.invalid_arg);
        assert!(valid_args.invalid_env.is_empty());
    }

    /// A project whose `needs-token` task inherits `TOKEN` from the caller.
    fn inherit_task_repo() -> TempDir {
        let repo = tempdir().unwrap();
        let pkgs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../mctx/testdata/fakepkgs");
        std::fs::write(
            repo.path().join("minimal.toml"),
            format!(
                "[upstream]\ndir = {:?}\n\n\
                 [tasks.needs-token]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
                 env_vars.TOKEN = {{ inherit = true }}\n",
                pkgs.to_str().unwrap()
            ),
        )
        .unwrap();
        repo
    }

    /// Hands `raw` to a channel over the project at `repo`, as the listener
    /// does for a line that was not valid UTF-8, and returns its reply.
    async fn handle_lossy_line(repo: &Path, raw: &[u8]) -> String {
        let (_state, _rootfs, _cwd, mut chan, _sender) =
            setup_channel_in(crate::box_actor::WeakBoxHandle::dangling(), "web", repo);
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        let line = String::from_utf8_lossy(raw).into_owned();
        chan.handle_raw(&line, Some(raw), TaskTrace::Parent(None), &mut ours)
            .await;
        drop(ours);
        let mut reply = String::new();
        std::io::Read::read_to_string(&mut theirs, &mut reply).unwrap();
        reply
    }

    // BCLI-010 (T62): a declared `inherit` value with a byte that is not
    // valid UTF-8 refuses the run with exit 2, as the laptop does.
    #[tokio::test]
    async fn task_run_refuses_an_inherit_value_that_is_not_utf8() {
        let repo = inherit_task_repo();
        let reply = handle_lossy_line(
            repo.path(),
            b"run%/workbench\x1eneeds-token\x1eTOKEN=caf\xe9",
        )
        .await;
        assert_eq!(
            reply,
            "error: task 'needs-token' declares `env_vars.TOKEN = { inherit = true }`, \
             but TOKEN is not set in this shell; export it before running the task\nexit:2\n"
        );
    }

    // BCLI-010 (T62): an argument with a byte that is not valid UTF-8
    // refuses the run with exit 2.
    #[tokio::test]
    async fn task_run_refuses_an_argument_that_is_not_utf8() {
        let repo = inherit_task_repo();
        let reply = handle_lossy_line(
            repo.path(),
            b"run%/workbench\x1eneeds-token\x1fcaf\xe9\x1eTOKEN=v",
        )
        .await;
        assert_eq!(
            reply,
            "error: an argument for task 'needs-token' is not valid UTF-8, \
             so the task did not run\nexit:2\n"
        );
    }

    // BCLI-010 (T62): an exported variable that the task does not declare
    // neither refuses nor drops the run, whatever bytes it holds.
    #[tokio::test]
    async fn task_run_ignores_an_undeclared_value_that_is_not_utf8() {
        let repo = inherit_task_repo();
        let reply = handle_lossy_line(
            repo.path(),
            b"run%/workbench\x1eneeds-token\x1eTOKEN=v\x1fOTHER=caf\xe9",
        )
        .await;
        assert!(!reply.contains("not valid UTF-8"), "{reply}");
        assert!(!reply.contains("is not set in this shell"), "{reply}");
        // The run reaches the box: the test's box is gone, so it ends there.
        assert_eq!(reply, "error: session is gone\nexit:125\n");
    }

    /// In an argument slot a bare `help` is a package name, search term, or
    /// task name, not a help request, so it still reaches the daemon. So
    /// does a help flag after a task name: it is the task's argument. So
    /// does a help flag in a materialize value slot: it is the path.
    #[test]
    fn help_word_in_argument_slot_reaches_rpc() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs = tmp.path();
        install_min_helpers(rootfs).unwrap();

        for args in [
            "search help",
            "add help",
            "package build help",
            "task run help",
            "run mytask --help",
            "materialize --output --help x",
            "materialize -o -h x",
        ] {
            let Some((stdout, stderr, _)) = run_min_command(rootfs, args) else {
                return;
            };
            assert!(
                stderr.contains("RPC-CALLED"),
                "`{args}` should reach the daemon, got: {stdout} {stderr}"
            );
        }
    }

    use camino::Utf8PathBuf;
    use mctx::ConfigBuilder;
    use std::io::{BufRead, BufReader};
    use tempfile::tempdir;

    /// Builds a `Context` and `Graph` from mctx's fakerepo fixture, plus a
    /// `BoxChannel` wired to them with a dummy receiver so handlers can be
    /// driven directly.
    fn setup_channel() -> (TempDir, TempDir, TempDir, BoxChannel) {
        setup_channel_with(crate::box_actor::WeakBoxHandle::dangling(), "web")
    }

    /// [`setup_channel`] for a channel bound to the session that owns it: the
    /// session's weak handle and the box's name, so the paths that reach into
    /// the session — the expose hop — can be driven against a live one.
    fn setup_channel_with(
        session: crate::box_actor::WeakBoxHandle,
        name: &str,
    ) -> (TempDir, TempDir, TempDir, BoxChannel) {
        let (state, rootfs, cwd, channel, _sender) = setup_channel_sender(session, name);
        (state, rootfs, cwd, channel)
    }

    /// [`setup_channel_with`] keeping the request sender too, for a test
    /// that drives the actor's own loop ([`BoxChannel::run`]) rather than a
    /// handler: the loop ends when the sender is dropped.
    fn setup_channel_sender(
        session: crate::box_actor::WeakBoxHandle,
        name: &str,
    ) -> (
        TempDir,
        TempDir,
        TempDir,
        BoxChannel,
        mpsc::Sender<ChannelRequest>,
    ) {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        setup_channel_in(
            session,
            name,
            &manifest_dir.join("../mctx/testdata/fakerepo"),
        )
    }

    /// [`setup_channel_sender`] for the project at `repo`.
    fn setup_channel_in(
        session: crate::box_actor::WeakBoxHandle,
        name: &str,
        repo: &Path,
    ) -> (
        TempDir,
        TempDir,
        TempDir,
        BoxChannel,
        mpsc::Sender<ChannelRequest>,
    ) {
        setup_channel_under(session, name, repo, &std::env::temp_dir())
    }

    /// [`setup_channel_in`] with the channel's directories under `base`.
    fn setup_channel_under(
        session: crate::box_actor::WeakBoxHandle,
        name: &str,
        repo: &Path,
        base: &Path,
    ) -> (
        TempDir,
        TempDir,
        TempDir,
        BoxChannel,
        mpsc::Sender<ChannelRequest>,
    ) {
        let cwd = tempfile::tempdir_in(base).unwrap();
        let state = tempfile::tempdir_in(base).unwrap();
        let home = tempfile::tempdir_in(base).unwrap();
        let rootfs = tempfile::tempdir_in(base).unwrap();
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(repo.to_path_buf())
            .with_stdlib_dir(manifest_dir.join("../stdlib/minimal-ncl"))
            .with_no_fetch(true)
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();
        let mut graph = ctx.graph_from_all_packages().unwrap();
        graph.top_levels = vec![];

        let (tx, rx) = mpsc::channel(4);
        let channel = BoxChannel {
            name: name.to_string(),
            rootfs: DaemonAbsPath::try_new(
                Utf8PathBuf::try_from(rootfs.path().to_path_buf()).unwrap(),
            )
            .unwrap(),
            state_dir: DaemonAbsPath::try_new(
                Utf8PathBuf::try_from(state.path().to_path_buf()).unwrap(),
            )
            .unwrap(),
            working: DaemonAbsPath::try_new(
                Utf8PathBuf::try_from(cwd.path().to_path_buf()).unwrap(),
            )
            .unwrap(),
            home: DaemonAbsPath::try_new(Utf8PathBuf::try_from(home.path().to_path_buf()).unwrap())
                .unwrap(),
            has_packages: HashSet::new(),
            box_id: "a session in a test".to_string(),
            classifier_leaf: None,
            session_id: None,
            ot: None,
            session,
            runtime_env: RuntimeEnv::default(),
            ctx,
            graph,
            rx,
        };
        (state, rootfs, cwd, channel, tx)
    }

    /// NET-079: an in-box task of a host-address box runs in the classifier
    /// leaf of its box, and its network follows the verdict of that leaf. A
    /// box with no leaf runs its task with none, and a task of an own-address
    /// box takes no host-address leaf.
    #[test]
    fn run_task_runs_in_the_box_classifier_leaf() {
        let (_state, _rootfs, _cwd, mut channel) = setup_channel();
        let unplaced = channel.ctx.clone();
        assert_eq!(unplaced.classifier_leaf(), None);
        assert_eq!(
            channel
                .task_context(unplaced.clone(), "t")
                .classifier_leaf(),
            None
        );

        let leaf = ClassifierLeaf::under(
            Path::new("/sys/fs/cgroup/minimald.slice"),
            "box-1",
            sandbox::config::Verdict::Allow,
        );
        channel.classifier_leaf = Some(leaf.clone());
        let ctx = channel.task_context(unplaced, "t");
        assert_eq!(ctx.classifier_leaf(), Some(&leaf));

        assert_eq!(
            crate::net::classifier::task_box_leaf(
                boxes::NetworkMode::HostNet,
                ctx.classifier_leaf()
            ),
            Some((leaf.clone(), sandbox::config::Verdict::Allow))
        );
        let deny = ClassifierLeaf::under(
            Path::new("/sys/fs/cgroup/minimald.slice"),
            "box-2",
            sandbox::config::Verdict::Deny,
        );
        assert_eq!(
            crate::net::classifier::task_box_leaf(boxes::NetworkMode::HostNet, Some(&deny)),
            Some((deny, sandbox::config::Verdict::Deny))
        );
        assert_eq!(
            crate::net::classifier::task_box_leaf(boxes::NetworkMode::OwnIp, Some(&leaf)),
            None
        );
        assert_eq!(
            crate::net::classifier::task_box_leaf(boxes::NetworkMode::HostNet, None),
            None
        );
    }

    /// TEL-045 at the channel's own loop: an opted-out helper request
    /// (`otel%off%`) leaves no command line in the daemon's records, the
    /// trace-level "session channel handling" record included, while the
    /// same request without the prefix leaves its line. The loop is driven
    /// through the request sender, so the guard at the record is what is
    /// under test, not the span alone. A thread-local subscriber at TRACE
    /// reads the record: the shared capture sits above it.
    #[tokio::test]
    async fn an_opted_out_helper_request_keeps_its_line_out_of_the_log() {
        let capture = crate::test_harness::CaptureWriter::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(capture.clone())
                .with_ansi(false)
                .finish(),
        );
        let (_state, _rootfs, _cwd, chan, tx) =
            setup_channel_sender(crate::box_actor::WeakBoxHandle::dangling(), "optout");
        // Two public-exposure requests, refused without a session so the
        // handler is quick: the plain one and the opted-out one. The ports
        // tell their lines apart in the log.
        let mut replies = Vec::new();
        for line in ["net-expose-public%3131", "otel%off%net-expose-public%3232"] {
            let (ours, theirs) = UnixStream::pair().unwrap();
            replies.push(ours);
            tx.send(ChannelRequest {
                line: line.to_string(),
                raw: None,
                stream: theirs,
            })
            .await
            .unwrap();
        }
        drop(tx);
        chan.run().await;
        for reply in &replies {
            assert_eq!(
                read_lines(reply),
                vec![
                    "error: public exposure is not available on this host. Nothing was published."
                ],
                "both requests were handled"
            );
        }
        // The channel's own line, the one that names the request as it
        // arrived, is written for the plain request and withheld for the
        // opted-out one. The handler's lines under the opted-out request
        // carry the span's `telemetry="opt-out"` mark, which the export
        // layer honours (TEL-045); a plain local sink like this one shows
        // them, and that is not what the opt-out is for.
        let logged = capture.contents();
        assert!(
            logged.contains("session channel handling: net-expose-public%3131"),
            "the plain request leaves its line: {logged}"
        );
        assert!(
            !logged.contains("session channel handling: otel%off%net-expose-public%3232")
                && !logged.contains("session channel handling: net-expose-public%3232"),
            "the opted-out request's own line is withheld: {logged}"
        );
        let opted_out_lines: Vec<&str> =
            logged.lines().filter(|l| l.contains("port=3232")).collect();
        assert!(
            !opted_out_lines.is_empty()
                && opted_out_lines
                    .iter()
                    .all(|l| l.contains("telemetry=\"opt-out\"")),
            "every line under the opted-out request carries the opt-out mark: {opted_out_lines:?}"
        );
        assert!(
            logged
                .lines()
                .filter(|l| l.contains("port=3131"))
                .all(|l| !l.contains("telemetry=\"opt-out\"")),
            "the plain request's lines carry no opt-out mark: {logged}"
        );
    }

    /// An in-box `min task run` refuses a task whose attachment entry is not under
    /// `~/` before it reaches the session, with exit 3 for a helper that
    /// relays it, and lets a `~/` entry and a task with no attachments through to
    /// the session, which is gone in this harness (inbox#602). An entry the
    /// box adds to its own minimal.toml after the channel started is refused
    /// the same way, since each run reads the file again.
    #[tokio::test]
    async fn in_box_run_refuses_an_attachment_outside_home() {
        let repo = tempdir().unwrap();
        let fakepkgs = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../mctx/testdata/fakepkgs")
            .canonicalize()
            .unwrap();
        let manifest = format!(
            "[upstream]\ndir = {:?}\n\n\
             [tasks.abs]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
             attachment.dir.\"/etc\" = \"read-only\"\n\n\
             [tasks.home]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
             attachment.dir.\"~/.cache/tool\" = \"read-write\"\n\n\
             [tasks.plain]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n",
            fakepkgs.display().to_string()
        );
        std::fs::write(repo.path().join("minimal.toml"), &manifest).unwrap();
        let (_state, _rootfs, _cwd, mut chan, _sender) = setup_channel_in(
            crate::box_actor::WeakBoxHandle::dangling(),
            "web",
            repo.path(),
        );
        let refusal = "error: refused task 'abs': its `attachments.dir` entry `/etc` is not under \
                       `~/`, the session's home, and a task may attach in only paths there; a \
                       loadout copies host files in at activation, not as a live mount";
        for (line, want) in [
            ("run%abs", vec![refusal.to_string()]),
            (
                "run%/workbench\x1eabs\x1e",
                vec![refusal.to_string(), "exit:3".to_string()],
            ),
            ("run%home", vec!["error: session is gone".to_string()]),
            ("run%plain", vec!["error: session is gone".to_string()]),
        ] {
            let (mut ours, theirs) = UnixStream::pair().unwrap();
            #[expect(
                clippy::large_futures,
                reason = "the handle future carries the harness's whole channel; the test awaits \
                          it to completion"
            )]
            chan.handle(line, &mut ours).await;
            drop(ours);
            assert_eq!(read_lines(&theirs), want, "{line}");
        }

        std::fs::write(
            repo.path().join("minimal.toml"),
            format!("{manifest}attachment.file.\"/run/x.sock\" = \"read-only\"\n"),
        )
        .unwrap();
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits it \
                      to completion"
        )]
        chan.handle("run%plain", &mut ours).await;
        drop(ours);
        let lines = read_lines(&theirs);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with(
                "error: refused task 'plain': its `attachments.file` entry `/run/x.sock` is not \
                 under `~/`"
            ),
            "{lines:?}"
        );
    }

    /// Reads all currently-available lines from a `UnixStream`.
    fn read_lines(stream: &UnixStream) -> Vec<String> {
        stream.set_nonblocking(true).unwrap();
        BufReader::new(stream)
            .lines()
            .map_while(Result::ok)
            .collect()
    }

    /// A directory that can hold a sandbox: one that is not `nodev` or
    /// `noexec`, since the sandbox remounts its rootfs and runs from it.
    /// `/run` and `/state` are not candidates: the sandbox mounts its own
    /// over them, so a task cannot reach a path the channel made there.
    fn sandbox_base_dir() -> Option<PathBuf> {
        use nix::sys::statvfs::{FsFlags, statvfs};
        let target_tmp = std::env::var_os("CARGO_TARGET_DIR")
            .map(|dir| PathBuf::from(dir).join("tmp"))
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp"));
        let _ = std::fs::create_dir_all(&target_tmp);
        [std::env::temp_dir(), PathBuf::from("/var/tmp"), target_tmp]
            .into_iter()
            .find(|dir| {
                tempfile::tempdir_in(dir).is_ok()
                    && statvfs(dir).is_ok_and(|st| {
                        !st.flags()
                            .intersects(FsFlags::ST_NODEV | FsFlags::ST_NOEXEC)
                    })
            })
    }

    /// Sends one request line to the channel and returns every line of its
    /// answer.
    async fn channel_reply(chan: &mut BoxChannel, line: &str) -> Vec<String> {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle(line, &mut ours).await;
        drop(ours);
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut &theirs, &mut raw).unwrap();
        String::from_utf8_lossy(&raw)
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// D2983: an `inherit_cwd` task and a default task run through the one
    /// sandbox run path, end to end through `BoxChannel::run_task`. The
    /// `inherit_cwd` task starts in the caller's directory, the default one
    /// in the box's working directory, and both relay their exit as the
    /// last line: `exit:0` for a task that passes, and the same nonzero
    /// line for a task that fails.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_task_relays_exit_through_both_paths() {
        // The `uroot` fixture package ships only an amd64 build of u-root, so
        // its `/bbin` programs cannot exec on any other architecture.
        if std::env::consts::ARCH != "x86_64" {
            eprintln!(
                "skipping run_task_relays_exit_through_both_paths: the uroot fixture package \
                 is amd64-only and this host is {}",
                std::env::consts::ARCH
            );
            return;
        }
        // A host that denies the unprivileged user namespace (stock Ubuntu
        // 24.04+ runners) cannot start the sandbox a task runs in.
        if let Some(reason) = sandbox::user_namespaces_restriction() {
            eprintln!(
                "skipping run_task_relays_exit_through_both_paths: this host denies the \
                 unprivileged user namespace every sandbox starts by unsharing: {reason}"
            );
            return;
        }
        let Some(base) = sandbox_base_dir() else {
            eprintln!("no directory on this host can hold a sandbox — skipping");
            return;
        };
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fakepkgs = manifest_dir
            .join("../mctx/testdata/fakepkgs")
            .canonicalize()
            .unwrap();
        let repo = tempfile::tempdir_in(&base).unwrap();
        std::fs::write(
            repo.path().join("minimal.toml"),
            format!(
                "[upstream]\ndir = \"{}\"\n\n\
                 [tasks.cwd-pwd]\npackages = [\"uroot\"]\ninherit_cwd = true\nexec = \"/bbin/pwd\"\n\n\
                 [tasks.plain-pwd]\npackages = [\"uroot\"]\nexec = \"/bbin/pwd\"\n\n\
                 [tasks.cwd-fail]\npackages = [\"uroot\"]\ninherit_cwd = true\nexec = \"/bbin/gosh -c 'pwd; printf no-newline; exit 3'\"\n\n\
                 [tasks.plain-fail]\npackages = [\"uroot\"]\nexec = \"/bbin/gosh -c 'pwd; printf no-newline; exit 3'\"\n\n\
                 [tasks.cwd-stdin]\npackages = [\"uroot\"]\ninherit_cwd = true\nexec = \"/bbin/cat\"\n",
                fakepkgs.display()
            ),
        )
        .unwrap();

        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        let id = crate::test_harness::create_configured_box(&mut client, "runweb", "/tmp").await;
        let handle = server
            .state
            .box_manager()
            .await
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the session resolves");
        let (_state, _rootfs, cwd, mut chan, _sender) =
            setup_channel_under(handle.downgrade(), "runweb", repo.path(), &base);
        std::fs::create_dir(cwd.path().join("sub")).unwrap();
        // The harness drops the home tempdir it made. A run mounts the home,
        // so make it again. `repo` is removed at the end of the test.
        std::fs::create_dir_all(chan.home.as_utf8_path().as_std_path()).unwrap();

        let run = |task: &str| format!("run%/workbench/sub{RUN_GROUP_SEP}{task}");
        let cwd_pwd = channel_reply(&mut chan, &run("cwd-pwd")).await;
        let plain_pwd = channel_reply(&mut chan, &run("plain-pwd")).await;
        assert_eq!(
            cwd_pwd.last().map(String::as_str),
            Some("exit:0"),
            "{cwd_pwd:?}"
        );
        assert_eq!(
            plain_pwd.last().map(String::as_str),
            Some("exit:0"),
            "{plain_pwd:?}"
        );
        assert!(
            cwd_pwd.iter().any(|l| l == "msg:/workbench/sub"),
            "an inherit_cwd task starts in the caller's directory: {cwd_pwd:?}"
        );
        assert!(
            plain_pwd.iter().any(|l| l == "msg:/workbench"),
            "a default task starts in the box's working directory: {plain_pwd:?}"
        );

        // A task that fails with code 3, after a last line without a
        // newline: both paths send that line, then the same exit line.
        let cwd_fail = channel_reply(&mut chan, &run("cwd-fail")).await;
        let plain_fail = channel_reply(&mut chan, &run("plain-fail")).await;
        assert_eq!(
            cwd_fail,
            ["msg:/workbench/sub", "msg:no-newline", "exit:3"],
            "a failed inherit_cwd task relays its own exit"
        );
        assert_eq!(
            plain_fail,
            ["msg:/workbench", "msg:no-newline", "exit:3"],
            "a failed default task relays the same exit line"
        );

        // A forwarded stdin reaches an inherit_cwd task on the same path.
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(b"from the helper\n").unwrap();
        theirs.shutdown(std::net::Shutdown::Write).unwrap();
        let line = format!(
            "{}{RUN_GROUP_SEP}{RUN_GROUP_SEP}{RUN_STDIN_FLAG}",
            run("cwd-stdin")
        );
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle(&line, &mut ours).await;
        drop(ours);
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut theirs, &mut raw).unwrap();
        assert_eq!(raw, "stdin:\nmsg:from the helper\nexit:0\n");
    }

    /// A runner that starts no sandbox. It prints the directory the run
    /// options give, or the box's working directory, and then the stdin it
    /// gets and a last line without a newline. It ends with `code`.
    struct FakeRunner {
        code: i32,
        seen: Vec<(Option<String>, bool)>,
    }

    impl InvocationRunner for FakeRunner {
        async fn run_invocations(
            &mut self,
            invocations: Vec<sandbox::config::Invocation>,
            stdout: &mut StreamWriter,
            _stderr: &mut StreamWriter,
            options: sandbox::RunOptions,
        ) -> Result<(), Error> {
            use std::io::Read as _;
            use tokio::io::AsyncWriteExt as _;

            assert_eq!(invocations.len(), 1, "the run gets the task's invocations");
            self.seen
                .push((options.current_dir.clone(), options.stdin.is_some()));
            // The sandbox hands the stdin pipe to its slot before it reads
            // any output, so the fake does the same.
            let stdin = options.stdin.map(|slot| {
                let (reader, writer) = std::io::pipe().unwrap();
                slot(std::fs::File::from(std::os::fd::OwnedFd::from(writer)))
                    .expect("the slot takes the pipe");
                reader
            });
            let dir = options
                .current_dir
                .unwrap_or_else(|| format!("/{}", sandbox::SESSION_DEFAULT_WD));
            stdout
                .write_all(format!("{dir}\n").as_bytes())
                .await
                .unwrap();
            if let Some(mut reader) = stdin {
                let got = spawn_blocking(move || {
                    let mut got = Vec::new();
                    reader.read_to_end(&mut got).map(|_| got)
                })
                .await
                .unwrap()
                .unwrap();
                stdout.write_all(&got).await.unwrap();
            }
            stdout.write_all(b"no-newline").await.unwrap();
            if self.code == 0 {
                return Ok(());
            }
            Err(Error::Execution {
                idx: 0,
                code: self.code,
                reason: "the fake task failed".to_string(),
                stderr: String::new(),
                stdout: String::new(),
            })
        }
    }

    /// Runs one task through the relay that `BoxChannel::run_task` uses, with
    /// `runner` in place of the sandbox, and returns what the helper reads.
    async fn relay_with(
        runner: &mut FakeRunner,
        start_dir: Option<String>,
        helper_stdin: Option<&[u8]>,
    ) -> String {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        if let Some(bytes) = helper_stdin {
            theirs.write_all(bytes).unwrap();
            theirs.shutdown(std::net::Shutdown::Write).unwrap();
        }
        let invocation = sandbox::config::Invocation {
            executable: "/bbin/pwd".to_string(),
            args: Vec::new(),
            envs: Default::default(),
        };
        let mut forwarded = None;
        let result = run_invocations_relayed(
            runner,
            &mut ours,
            "err",
            "fake",
            vec![invocation],
            start_dir,
            helper_stdin.is_some(),
            &mut forwarded,
            None,
            HELPER_HANGUP_GRACE,
        )
        .await;
        BoxChannel::end_task_run(&mut ours, true, "err", "fake", result, forwarded.as_mut());
        if let Some(forwarded) = forwarded {
            forwarded.finish(FORWARDED_STDIN_CLOSE_WAIT);
        }
        drop(ours);
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut theirs, &mut raw).unwrap();
        raw
    }

    /// D2983: an `inherit_cwd` task and a default task go through the same
    /// relay, and only the run options differ. Both send the task's output
    /// and then the same exit line. A fake runner stands in for the
    /// sandbox, so this test needs no user namespace and never skips.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_task_relays_exit_through_both_paths_with_a_fake_runner() {
        let working = tempfile::tempdir().unwrap();
        std::fs::create_dir(working.path().join("sub")).unwrap();
        let inherit = start_dir_in_box(true, Some("/workbench/sub"), working.path()).unwrap();
        let default = start_dir_in_box(false, Some("/workbench/sub"), working.path()).unwrap();
        assert_eq!(inherit.as_deref(), Some("/workbench/sub"));
        assert_eq!(default, None);

        for (code, exit) in [(0, "exit:0"), (3, "exit:3")] {
            let mut runner = FakeRunner {
                code,
                seen: Vec::new(),
            };
            let cwd = relay_with(&mut runner, inherit.clone(), None).await;
            let plain = relay_with(&mut runner, default.clone(), None).await;
            assert_eq!(
                cwd,
                format!("msg:/workbench/sub\nmsg:no-newline\n{exit}\n"),
                "an inherit_cwd task relays its own exit"
            );
            assert_eq!(
                plain,
                format!("msg:/workbench\nmsg:no-newline\n{exit}\n"),
                "a default task relays the same exit line"
            );
            assert_eq!(
                runner.seen,
                [(Some("/workbench/sub".to_string()), false), (None, false)],
                "the run options carry the start directory and no stdin"
            );
        }

        // A forwarded stdin reaches an inherit_cwd task on the same path.
        let mut runner = FakeRunner {
            code: 0,
            seen: Vec::new(),
        };
        let raw = relay_with(&mut runner, inherit.clone(), Some(b"from the helper\n")).await;
        assert_eq!(
            raw,
            "stdin:\nmsg:/workbench/sub\nmsg:from the helper\nmsg:no-newline\nexit:0\n"
        );
        assert_eq!(runner.seen, [(Some("/workbench/sub".to_string()), true)]);
    }

    /// A runner that runs each invocation as `argv`, a real process on this
    /// host, in place of a sandbox container. Like the sandbox, it hands the
    /// spawn hook the process's pid, kills the process when the hook refuses
    /// it or the run is cancelled, and starts no later invocation then.
    struct ProcessRunner {
        argv: Vec<&'static str>,
        /// The pid of each process it started, in order.
        started: Arc<Mutex<Vec<u32>>>,
        /// How each process ended, in order.
        ended: Vec<std::process::ExitStatus>,
        /// Wait for each process with a blocking `waitpid` inside the
        /// run's poll, as the sandbox does once the process closed its
        /// output, instead of polling it.
        blocking_wait: bool,
    }

    impl ProcessRunner {
        fn new(argv: &[&'static str]) -> Self {
            Self {
                argv: argv.to_vec(),
                started: Arc::default(),
                ended: Vec::new(),
                blocking_wait: false,
            }
        }
    }

    impl InvocationRunner for ProcessRunner {
        async fn run_invocations(
            &mut self,
            invocations: Vec<sandbox::config::Invocation>,
            _stdout: &mut StreamWriter,
            _stderr: &mut StreamWriter,
            mut options: sandbox::RunOptions,
        ) -> Result<(), Error> {
            let failed = |what: &str| Error::Other(anyhow::anyhow!("{what}"));
            for _ in invocations {
                if options.cancel.is_cancelled() {
                    return Err(failed("cancelled"));
                }
                let mut child = std::process::Command::new(self.argv[0])
                    .args(&self.argv[1..])
                    .stdin(if options.stdin.is_some() {
                        std::process::Stdio::piped()
                    } else {
                        std::process::Stdio::null()
                    })
                    .spawn()
                    .unwrap();
                let held = match options.on_spawn.as_mut().map(|hook| hook(child.id())) {
                    Some(Err(e)) => {
                        let _ = child.kill();
                        self.ended.push(child.wait().unwrap());
                        return Err(failed(&format!("refused: {e}")));
                    }
                    held => held,
                };
                if let Some(slot) = options.stdin.take() {
                    let pipe = child.stdin.take().unwrap();
                    slot(std::fs::File::from(std::os::fd::OwnedFd::from(pipe)))
                        .expect("the slot takes the pipe");
                }
                self.started.lock().unwrap().push(child.id());
                let status = loop {
                    if self.blocking_wait {
                        break child.wait().unwrap();
                    }
                    if let Some(status) = child.try_wait().unwrap() {
                        break status;
                    }
                    if options.cancel.is_cancelled() {
                        let _ = child.kill();
                        self.ended.push(child.wait().unwrap());
                        return Err(failed("cancelled"));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                };
                drop(held);
                self.ended.push(status);
                if !status.success() {
                    return Err(Error::Execution {
                        idx: 0,
                        code: status.code().unwrap_or(1),
                        reason: "the process failed".to_string(),
                        stderr: String::new(),
                        stdout: String::new(),
                    });
                }
            }
            Ok(())
        }
    }

    /// Runs two invocations of `runner` through the relay, and hangs the
    /// helper up once the first one started. Returns when the run ends, or
    /// panics when it does not end within `within`. The helper is a thread,
    /// not a future, so it hangs up even while the run blocks the runtime.
    /// Past `within` it kills the processes the run started, so a run that
    /// does not end fails the test instead of hanging it. With `ready`, the
    /// helper also waits for that file, which the task writes once it is
    /// set up, before it hangs up.
    async fn relay_then_hang_up(
        runner: &mut ProcessRunner,
        forward_stdin: bool,
        grace: std::time::Duration,
        within: std::time::Duration,
        ready: Option<std::path::PathBuf>,
    ) -> Result<bool, Error> {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let invocation = sandbox::config::Invocation {
            executable: "/bin/sleep".to_string(),
            args: Vec::new(),
            envs: Default::default(),
        };
        let started = runner.started.clone();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let run_ended = finished.clone();
        let helper = std::thread::spawn(move || {
            let pause = std::time::Duration::from_millis(20);
            let ended = || run_ended.load(std::sync::atomic::Ordering::SeqCst);
            // A run that ends before it starts a process, as one whose
            // watch did not start, is the caller's to judge from its
            // result. One that starts nothing within `within` fails.
            let deadline = std::time::Instant::now() + within;
            while started.lock().unwrap().is_empty()
                || ready.as_ref().is_some_and(|ready| !ready.exists())
            {
                if ended() {
                    return true;
                }
                if std::time::Instant::now() >= deadline {
                    for pid in started.lock().unwrap().iter() {
                        // SAFETY: kill(2) on a process this test started,
                        // so a task that never got ready does not outlive
                        // the test.
                        unsafe { libc::kill(libc::pid_t::try_from(*pid).unwrap(), libc::SIGKILL) };
                    }
                    return false;
                }
                std::thread::sleep(pause);
            }
            // The helper is interrupted: its socat closes the connection.
            drop(theirs);
            let deadline = std::time::Instant::now() + within;
            while !ended() && std::time::Instant::now() < deadline {
                std::thread::sleep(pause);
            }
            if ended() {
                return true;
            }
            for pid in started.lock().unwrap().iter() {
                // SAFETY: kill(2) on a process this test started, so the
                // blocked run ends and the test reports the failure.
                unsafe { libc::kill(libc::pid_t::try_from(*pid).unwrap(), libc::SIGKILL) };
            }
            false
        });
        let mut forwarded = None;
        let relay = run_invocations_relayed(
            runner,
            &mut ours,
            "err",
            "slow",
            vec![invocation.clone(), invocation],
            None,
            forward_stdin,
            &mut forwarded,
            None,
            grace,
        );
        let result = relay.await;
        finished.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            helper.join().unwrap(),
            "the run did not end within {within:?} of its helper hanging up"
        );
        if let Some(stdin) = forwarded {
            stdin.task_ended();
        }
        result
    }

    /// Waits up to `within` for `child` to exit. `None` when it still runs.
    fn wait_within(
        child: &mut std::process::Child,
        within: std::time::Duration,
    ) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + within;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return Some(status);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Whether process `pid` still runs: it exists and is no zombie.
    fn process_runs(pid: u32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().next().map(|s| s != "Z"))
            })
            .unwrap_or(false)
    }

    /// #4284: an in-box `min task run` interrupted with SIGINT or SIGTERM
    /// closes its connection. The task then gets SIGTERM, the run starts
    /// no later invocation, and the run ends, so the box's channel serves
    /// the next request, and the next run starts and completes. A forwarded
    /// stdin changes none of that.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_task_stops_its_task_when_the_helper_hangs_up() {
        use std::os::unix::process::ExitStatusExt as _;

        for forward_stdin in [false, true] {
            let mut runner = ProcessRunner::new(&["sleep", "600"]);
            let result = relay_then_hang_up(
                &mut runner,
                forward_stdin,
                std::time::Duration::from_secs(60),
                std::time::Duration::from_secs(20),
                None,
            )
            .await;
            assert!(result.is_err(), "stdin {forward_stdin}: {result:?}");
            let started = runner.started.lock().unwrap().clone();
            assert_eq!(
                started.len(),
                1,
                "stdin {forward_stdin}: no later invocation starts"
            );
            assert_eq!(
                runner.ended.iter().map(|s| s.signal()).collect::<Vec<_>>(),
                [Some(libc::SIGTERM)],
                "stdin {forward_stdin}: the task ends on SIGTERM"
            );
            assert!(!process_runs(started[0]), "stdin {forward_stdin}");
        }

        // The next run in the box starts and completes.
        let mut next = ProcessRunner::new(&["true"]);
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        let mut forwarded = None;
        let result = run_invocations_relayed(
            &mut next,
            &mut ours,
            "err",
            "greet",
            vec![sandbox::config::Invocation {
                executable: "/bin/true".to_string(),
                args: Vec::new(),
                envs: Default::default(),
            }],
            None,
            false,
            &mut forwarded,
            None,
            HELPER_HANGUP_GRACE,
        )
        .await;
        BoxChannel::end_task_run(&mut ours, true, "err", "greet", result, None);
        drop(ours);
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut theirs, &mut raw).unwrap();
        assert_eq!(raw, "exit:0\n");
    }

    /// #4284: a task that closes its output and runs on still stops when
    /// its helper hangs up. The sandbox reads the task's output to its end
    /// and then waits for it with a blocking `waitpid` inside the run's
    /// poll, so a watch that shares that poll, or the runtime's one thread,
    /// never runs again. The fake blocks the same way, on a runtime with one
    /// thread. The real sandbox path needs a user namespace, so this fake
    /// stands in for it.
    #[tokio::test]
    async fn run_task_stops_a_task_that_closed_its_output_while_the_run_blocks() {
        use std::os::unix::process::ExitStatusExt as _;

        let mut runner = ProcessRunner::new(&["sh", "-c", "exec >/dev/null 2>&1; exec sleep 600"]);
        runner.blocking_wait = true;
        let result = relay_then_hang_up(
            &mut runner,
            false,
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(20),
            None,
        )
        .await;
        assert!(result.is_err(), "{result:?}");
        let started = runner.started.lock().unwrap().clone();
        assert_eq!(started.len(), 1, "no later invocation starts");
        assert_eq!(
            runner.ended.iter().map(|s| s.signal()).collect::<Vec<_>>(),
            [Some(libc::SIGTERM)],
            "the task ends on SIGTERM"
        );
        assert!(!process_runs(started[0]));
    }

    /// Runs one invocation of `runner` through the relay with a helper
    /// that stays, and sends the exit line as `BoxChannel::run_task` does.
    /// Returns the run's result and the helper's end of the connection.
    async fn relay_once(
        runner: &mut ProcessRunner,
        helper_stdin: Option<&[u8]>,
    ) -> (Result<bool, Error>, UnixStream) {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        if let Some(bytes) = helper_stdin {
            theirs.write_all(bytes).unwrap();
            theirs.shutdown(std::net::Shutdown::Write).unwrap();
        }
        let mut forwarded = None;
        let result = run_invocations_relayed(
            runner,
            &mut ours,
            "err",
            "greet",
            vec![sandbox::config::Invocation {
                executable: "/bin/true".to_string(),
                args: Vec::new(),
                envs: Default::default(),
            }],
            None,
            helper_stdin.is_some(),
            &mut forwarded,
            None,
            HELPER_HANGUP_GRACE,
        )
        .await;
        let ok = match &result {
            Ok(ran) => Ok(*ran),
            Err(e) => Err(Error::Other(anyhow::anyhow!("{e}"))),
        };
        BoxChannel::end_task_run(&mut ours, true, "err", "greet", result, forwarded.as_mut());
        if let Some(forwarded) = forwarded {
            forwarded.finish(FORWARDED_STDIN_CLOSE_WAIT);
        }
        drop(ours);
        (ok, theirs)
    }

    /// #4284: a helper that hung up before the run starts gets no task. A
    /// helper that only ended its forwarded stdin, a half-close, is still
    /// there, and its task runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_task_starts_no_task_for_a_helper_that_already_hung_up() {
        let mut runner = ProcessRunner::new(&["true"]);
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        let mut forwarded = None;
        let result = run_invocations_relayed(
            &mut runner,
            &mut ours,
            "err",
            "slow",
            vec![sandbox::config::Invocation {
                executable: "/bin/true".to_string(),
                args: Vec::new(),
                envs: Default::default(),
            }],
            None,
            false,
            &mut forwarded,
            None,
            HELPER_HANGUP_GRACE,
        )
        .await;
        assert!(matches!(result, Ok(false)), "{result:?}");
        assert!(runner.started.lock().unwrap().is_empty(), "no task started");
        assert!(forwarded.is_none());

        let mut runner = ProcessRunner::new(&["true"]);
        let (result, mut theirs) = relay_once(&mut runner, Some(b"input\n")).await;
        assert!(matches!(result, Ok(true)), "{result:?}");
        assert_eq!(runner.started.lock().unwrap().len(), 1, "the task ran");
        let mut raw = String::new();
        std::io::Read::read_to_string(&mut theirs, &mut raw).unwrap();
        assert_eq!(raw, "stdin:\nexit:0\n");
    }

    /// #4284: the hang-up watch holds a copy of the connection. It is
    /// closed by the time the exit line goes out, so the helper reads EOF
    /// right after `exit:0`, not once the watch next wakes. The helper
    /// reads on a thread of its own while the run goes on, and its read for
    /// EOF after the exit line is bounded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_task_helper_reads_eof_right_after_the_exit_line() {
        use std::io::{BufRead as _, Read as _};

        let mut runner = ProcessRunner::new(&["true"]);
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let helper = std::thread::spawn(move || -> Result<(), String> {
            theirs
                .set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .unwrap();
            let mut reader = std::io::BufReader::new(&theirs);
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .map_err(|e| format!("reading the exit line: {e}"))?;
            if line != "exit:0\n" {
                return Err(format!("the first line was {line:?}"));
            }
            theirs
                .set_read_timeout(Some(std::time::Duration::from_millis(50)))
                .unwrap();
            let mut rest = [0u8; 64];
            match reader.read(&mut rest) {
                Ok(0) => Ok(()),
                Ok(n) => Err(format!(
                    "more after the exit line: {:?}",
                    String::from_utf8_lossy(&rest[..n])
                )),
                Err(e) => Err(format!("no EOF within 50 ms of the exit line: {e}")),
            }
        });
        let mut forwarded = None;
        let result = run_invocations_relayed(
            &mut runner,
            &mut ours,
            "err",
            "greet",
            vec![sandbox::config::Invocation {
                executable: "/bin/true".to_string(),
                args: Vec::new(),
                envs: Default::default(),
            }],
            None,
            false,
            &mut forwarded,
            None,
            HELPER_HANGUP_GRACE,
        )
        .await;
        assert!(matches!(result, Ok(true)), "{result:?}");
        // What `BoxChannel::run_task` does next: the exit line, then the
        // channel drops its end.
        BoxChannel::end_task_run(&mut ours, true, "err", "greet", result, None);
        drop(ours);
        helper.join().unwrap().unwrap();
    }

    /// #4284: a container the run cannot pin is refused, with the words a
    /// stop of the box refuses it with (BOX-013), so a hang-up never leaves
    /// a container that it cannot signal.
    #[test]
    fn hangup_hook_refuses_a_container_it_cannot_pin() {
        let pid_max: u32 = std::fs::read_to_string("/proc/sys/kernel/pid_max")
            .ok()
            .and_then(|max| max.trim().parse().ok())
            .unwrap_or(4_194_304);
        let stop = HangupStop::default();
        let mut hook = stop.hook(None);
        // No process has a pid above the kernel's maximum.
        let Err(refused) = hook(pid_max + 1) else {
            panic!("a container that cannot be pinned was accepted");
        };
        assert!(
            refused.to_string().starts_with(
                "the task cannot run in this box: this kernel cannot open a pidfd on its \
                 process, which `min box stop` needs to stop it ("
            ),
            "{refused}"
        );
        assert!(stop.state().containers.is_empty());
    }

    /// #4284: an invocation's container stays pinned while it runs, and the
    /// sandbox's drop of its spawn guard releases it, so a run of many
    /// invocations holds only the live one's pidfd.
    #[test]
    fn hangup_hook_releases_a_container_when_its_invocation_ends() {
        let stop = HangupStop::default();
        let mut hook = stop.hook(None);
        // This test's own process stands in for an invocation's container.
        let first = hook(std::process::id()).expect("pin this process");
        let second = hook(std::process::id()).expect("pin it again");
        assert_eq!(stop.state().containers.len(), 2);
        drop(first);
        assert_eq!(
            stop.state().containers.len(),
            1,
            "the ended invocation is released"
        );
        drop(second);
        assert!(stop.state().containers.is_empty());
    }

    /// #4284: a task that ignores SIGTERM gets SIGKILL once the grace
    /// period after it passes, as a stop of the box sends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_task_kills_a_task_that_ignores_sigterm_after_the_grace() {
        use std::os::unix::process::ExitStatusExt as _;

        // The task writes `ready` once its trap is in, so the hang-up's
        // SIGTERM cannot land before the trap and end the shell early.
        let tmp = tempfile::tempdir().unwrap();
        let ready = tmp.path().join("ready");
        // Leaked: the runner takes `'static` arguments, and a test leaks one.
        let script: &'static str = Box::leak(
            format!("trap '' TERM; : > '{}'; exec sleep 600", ready.display()).into_boxed_str(),
        );
        let mut runner = ProcessRunner::new(&["sh", "-c", script]);
        let result = relay_then_hang_up(
            &mut runner,
            false,
            std::time::Duration::from_millis(300),
            std::time::Duration::from_secs(20),
            Some(ready),
        )
        .await;
        assert!(result.is_err(), "{result:?}");
        let started = runner.started.lock().unwrap().clone();
        assert_eq!(started.len(), 1, "no later invocation starts");
        assert_eq!(
            runner.ended.iter().map(|s| s.signal()).collect::<Vec<_>>(),
            [Some(libc::SIGKILL)],
        );
        assert!(!process_runs(started[0]));
    }

    /// A box of the box launcher that runs `script` in a shell on pipes, driven
    /// to its program, as a task run under the box launcher switch makes one
    /// for an invocation. `None`, with the reason printed, on a host that
    /// cannot make one (root, which may not map a box onto itself, or no user
    /// namespaces for this user).
    #[cfg(target_os = "linux")]
    fn launcher_task_box(test: &str, script: &str) -> Option<TaskBox> {
        use std::ffi::OsStr;
        let skip = |why: &dyn std::fmt::Display| {
            println!("SKIP: {test}: this host starts no box launcher box: {why}");
            None
        };
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return skip(&"root may not map a box onto its own ids");
        }
        // One instruction: allow every system call.
        let allow = boxlaunch::Instruction {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000,
        };
        let spec = boxlaunch::LaunchSpec::new(
            OsStr::new("/bin/sh"),
            &[OsStr::new("sh"), OsStr::new("-c"), OsStr::new(script)],
            &[],
            1000,
            1000,
            boxlaunch::Confinement::new(&[], &[allow]).unwrap(),
        )
        .unwrap();
        let (streams, ends) = boxlaunch::Streams::pipes().unwrap();
        let mut launching = match boxlaunch::spawn(&spec, streams) {
            Ok(launching) => launching,
            Err(e) => return skip(&e),
        };
        let mut telemetry = boxlaunch::telemetry::Telemetry::begin(&tracing::Span::none());
        let reading = match launching.drive(&mut telemetry) {
            Ok(reading) if reading == boxplan::status::Launch::Started => reading,
            Ok(reading) => {
                let _ = launching.end(&mut telemetry);
                let _ = launching.wait();
                return skip(&format!("the launch read {reading:?}"));
            }
            Err(e) => return skip(&e),
        };
        Some(TaskBox {
            planned_box: None,
            launching,
            reading,
            telemetry,
            net_guard: None,
            task_record: None,
            ends,
            program: "sh".to_string(),
        })
    }

    /// Relays two invocations, each a launcher box that runs `script`, and
    /// hangs the helper up once the first box wrote its `ready` line. The
    /// run's result, how many boxes started, and how long the run took after
    /// the hang-up; `None` on a host that starts no launcher box. A run that
    /// does not end within twenty seconds fails, and every box started is
    /// killed however the test ends.
    #[cfg(target_os = "linux")]
    async fn relay_launcher_boxes_then_hang_up(
        test: &str,
        script: &str,
        grace: std::time::Duration,
    ) -> Option<(Result<bool, Error>, usize, std::time::Duration)> {
        struct KillOnDrop(Vec<std::os::fd::OwnedFd>);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                for pidfd in &self.0 {
                    crate::box_runtime::pidfd_send_signal(pidfd, libc::SIGKILL);
                }
            }
        }

        let (ours, theirs) = UnixStream::pair().unwrap();
        let hung_up_at = Arc::new(Mutex::new(None));
        let noted = hung_up_at.clone();
        let helper = std::thread::spawn(move || {
            let mut lines = BufReader::new(theirs);
            let mut line = String::new();
            while lines.read_line(&mut line).is_ok_and(|read| read > 0) {
                if line.trim() == "msg:ready" {
                    break;
                }
                line.clear();
            }
            *noted.lock().unwrap() = Some(std::time::Instant::now());
            // The helper is interrupted: its socat closes the connection.
            drop(lines);
        });
        struct LauncherBoxes<'a> {
            test: &'a str,
            script: &'a str,
            started: KillOnDrop,
            unstartable: bool,
        }
        impl TaskBoxes for &mut LauncherBoxes<'_> {
            async fn start(&mut self, _idx: usize) -> Result<TaskBox, Error> {
                let Some(task_box) = launcher_task_box(self.test, self.script) else {
                    self.unstartable = true;
                    return Err(Error::Other(anyhow::anyhow!("no launcher box")));
                };
                let pidfd = task_box.launching.pidfd().try_clone_to_owned().unwrap();
                self.started.0.push(pidfd);
                Ok(task_box)
            }
        }
        let mut boxes = LauncherBoxes {
            test,
            script,
            started: KillOnDrop(Vec::new()),
            unstartable: false,
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            relay_task_boxes(2, &mut boxes, &ours, "err", "slow", None, grace),
        )
        .await;
        let ended = std::time::Instant::now();
        drop(ours);
        helper.join().unwrap();
        if boxes.unstartable {
            return None;
        }
        let result = result.expect("the run ends once its helper hung up");
        let hung_up_at = hung_up_at.lock().unwrap().expect("the helper hung up");
        Some((
            result,
            boxes.started.0.len(),
            ended.duration_since(hung_up_at),
        ))
    }

    /// #4284 under the box launcher switch: a helper that hangs up stops
    /// the task. The box's program gets SIGTERM, its trap runs and it exits
    /// 0, and the run still starts no later invocation.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hang_up_stops_a_launcher_task_box_and_starts_no_later_one() {
        let grace = std::time::Duration::from_secs(10);
        let Some((result, started, took)) = relay_launcher_boxes_then_hang_up(
            "a_hang_up_stops_a_launcher_task_box_and_starts_no_later_one",
            "trap 'exit 0' TERM; echo ready; while :; do sleep 0.05; done",
            grace,
        )
        .await
        else {
            return;
        };
        let refused = result.expect_err("a run whose helper hung up does not pass");
        assert!(
            refused.to_string().contains("ended before its task"),
            "{refused}"
        );
        assert_eq!(started, 1, "no later invocation starts");
        assert!(
            took < grace,
            "the SIGTERM ended the box, not the SIGKILL: {took:?}"
        );
    }

    /// #4284 under the box launcher switch: a box whose program ignores
    /// SIGTERM gets SIGKILL once the grace period passes, and the run ends
    /// with the box's end.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_launcher_task_box_that_ignores_sigterm_is_killed_after_the_grace() {
        let grace = std::time::Duration::from_millis(500);
        let Some((result, started, took)) = relay_launcher_boxes_then_hang_up(
            "a_launcher_task_box_that_ignores_sigterm_is_killed_after_the_grace",
            "trap '' TERM; echo ready; while :; do sleep 0.05; done",
            grace,
        )
        .await
        else {
            return;
        };
        assert!(
            matches!(
                result,
                Err(Error::Execution {
                    idx: 0,
                    code: 125,
                    ref reason,
                    ..
                }) if reason == "container received signal SIGKILL"
            ),
            "{result:?}"
        );
        assert_eq!(started, 1, "no later invocation starts");
        assert!(took >= grace, "the box had its grace: {took:?}");
    }

    /// #4284 under the box launcher switch: a helper that hung up before
    /// the run starts gets no box.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_helper_that_hung_up_before_the_run_gets_no_launcher_box() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        drop(theirs);
        struct NoBoxes(usize);
        impl TaskBoxes for &mut NoBoxes {
            async fn start(&mut self, _idx: usize) -> Result<TaskBox, Error> {
                self.0 += 1;
                Err(Error::Other(anyhow::anyhow!("no box is asked for")))
            }
        }
        let mut boxes = NoBoxes(0);
        let result = relay_task_boxes(
            2,
            &mut boxes,
            &ours,
            "err",
            "slow",
            None,
            std::time::Duration::from_secs(1),
        )
        .await;
        assert!(matches!(result, Ok(false)), "{result:?}");
        assert_eq!(boxes.0, 0);
    }

    /// #4284: the daemon reads a helper that shut only its sending side,
    /// as a forwarded stdin's end does, as still there, and one that closed
    /// the connection as gone.
    #[test]
    fn helper_hung_up_only_once_the_helper_closes() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let now = std::time::Duration::ZERO;
        assert!(!helper_hung_up(&ours, now));
        theirs.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(!helper_hung_up(&ours, now), "a stdin that ended");
        drop(theirs);
        assert!(helper_hung_up(&ours, now), "a closed connection");
    }

    /// D2983: the text after the last newline reaches the helper as a line
    /// when the writer shuts down, as the run's output did when it ran
    /// through a path of its own.
    #[tokio::test]
    async fn stream_writer_flushes_last_line_on_shutdown() {
        use std::io::Read as _;
        use tokio::io::AsyncWriteExt as _;

        let (tx, mut rx) = UnixStream::pair().unwrap();
        let (mut out, mut err) = StreamWriter::pair_tagged(&tx, "err").unwrap();
        drop(tx);
        out.write_all(b"one\nno newline").await.unwrap();
        err.write_all(b"warning without newline").await.unwrap();
        out.shutdown().await.unwrap();
        err.shutdown().await.unwrap();
        // A second shutdown sends nothing more.
        out.shutdown().await.unwrap();
        drop((out, err));
        let mut got = String::new();
        rx.read_to_string(&mut got).unwrap();
        assert_eq!(
            got,
            "msg:one\nmsg:no newline\nerr:warning without newline\n"
        );
    }

    #[tokio::test]
    async fn errs_on_unknown_command() {
        let (_state, _rootfs, _cwd, mut chan) = setup_channel();
        let (mut ours, theirs) = UnixStream::pair().unwrap();

        chan.handle("garbage-input", &mut ours).await;
        drop(ours);

        let lines = read_lines(&theirs);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].contains("error: unhandled input 'garbage-input'"),
            "unexpected output: {lines:?}"
        );
    }

    /// The box's `min net expose <port>` reaches the channel as
    /// `net-expose%<port>` (NET-043) — the request shape the helper sends —
    /// and the channel answers it rather than treating it as unknown input:
    /// a non-numeric port is refused as one, and a numeric one is routed to
    /// the session that owns the channel (here a dangling handle, so the
    /// routing is what the reply names). The decision itself — against the
    /// box's `dynamic_ingress` — is the session actor's, proven where it
    /// lives.
    #[tokio::test]
    async fn net_expose_reaches_the_session_channel() {
        let (_state, _rootfs, _cwd, mut chan) = setup_channel();
        let (mut ours, theirs) = UnixStream::pair().unwrap();

        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%http", &mut ours).await;
        drop(ours);
        assert_eq!(
            read_lines(&theirs),
            vec!["error: 'http' is not a port number"],
            "a non-numeric port is refused as one"
        );

        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%3000", &mut ours).await;
        drop(ours);
        assert_eq!(
            read_lines(&theirs),
            vec!["error: session is gone"],
            "a numeric port is routed to the session that owns the channel"
        );
    }

    /// NET-145: the box's `min net expose --public [<port>]` arrives as its
    /// own request, with or without a port, and is refused with the plain
    /// line the helper prints before it exits 1. The session is never asked,
    /// so nothing is published: the dangling session handle here would
    /// answer `session is gone` if it were. The info line names the box, the
    /// port as given and the outcome.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expose_public_refused_without_public_surface() {
        let capture = crate::test_harness::captured_log();
        let (_state, _rootfs, _cwd, mut chan) = setup_channel();
        for request in ["net-expose-public%3000", "net-expose-public%"] {
            let (mut ours, theirs) = UnixStream::pair().unwrap();
            #[expect(
                clippy::large_futures,
                reason = "the handle future carries the harness's whole channel; the test \
                          awaits it to completion"
            )]
            chan.handle(request, &mut ours).await;
            drop(ours);
            assert_eq!(
                read_lines(&theirs),
                vec![
                    "error: public exposure is not available on this host. Nothing was published."
                ],
                "{request}: the public request is refused, and the session is not asked"
            );
        }
        assert_eq!(
            super::channel_method("net-expose-public%3000"),
            "net-expose-public"
        );
        let logged = capture.contents();
        let lines: Vec<&str> = logged
            .lines()
            .filter(|line| {
                line.contains("dynamic ingress expose")
                    && line.contains("outcome=\"refused: public exposure\"")
            })
            .collect();
        assert_eq!(lines.len(), 2, "one line per request, got: {logged}");
        assert!(lines[0].contains("port=3000"), "{}", lines[0]);
    }

    /// NET-044's observability for the paths no session actor ever saw — the
    /// ones a `min net expose` request can take without one deciding it: a
    /// port that is not a number, a session that is gone, a reply channel an
    /// actor dropped before answering, and a record the actor could not
    /// read, whose line the actor cannot write because the box's name lives
    /// in the record it could not read. This channel holds its own copy of
    /// the name, so it writes those lines; each request leaves exactly one,
    /// naming the box, the port as given, and the outcome. Every path the
    /// actor did see — including a publish that failed, whatever the source
    /// — leaves its own line there, pinned by the expose tests in `box_actor`,
    /// so the channel writes none for it: one request, one line, on every
    /// path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expose_logs_every_path_from_the_channel() {
        let capture = crate::test_harness::captured_log();

        // A port that is not a number, and a session that is gone: two
        // requests a dangling channel answers on its own. Under this test's
        // own box name — the shared capture holds every test's lines, so
        // each request's line below is found and counted by the box it
        // names.
        let (_state, _rootfs, _cwd, mut chan) =
            setup_channel_with(crate::box_actor::WeakBoxHandle::dangling(), "chanweb");
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%http", &mut ours).await;
        drop(ours);
        assert_eq!(
            read_lines(&theirs),
            vec!["error: 'http' is not a port number"],
            "a non-numeric port is refused as one"
        );

        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%3000", &mut ours).await;
        drop(ours);
        assert_eq!(
            read_lines(&theirs),
            vec!["error: session is gone"],
            "a numeric port is routed to the session that owns the channel"
        );

        // A session whose record cannot be read: the actor returns its own
        // typed failure — it cannot name the box — and the line is this
        // channel's, which knows the name without the record.
        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        let id = crate::test_harness::create_configured_box(&mut client, "recweb", "/tmp").await;
        let manager = server.state.box_manager().await;
        let handle = manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the session resolves");
        // The record, made unreadable on disk: the read every expose request
        // does now fails, before any decision exists to log.
        let sessions_dir = server
            .state
            .minimal_state_dir()
            .await
            .as_utf8_path()
            .as_std_path()
            .join("sessions");
        let records: Vec<std::path::PathBuf> = std::fs::read_dir(&sessions_dir)
            .expect("the state root holds the sessions dir")
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().is_ok_and(|file_type| file_type.is_dir()))
            .map(|entry| entry.path().join("record.json"))
            .filter(|record| record.is_file())
            .collect();
        assert_eq!(records.len(), 1, "one session, one record: {records:?}");
        std::fs::write(&records[0], "not a record").expect("the record is made unreadable");

        let (_state, _rootfs, _cwd, mut chan) = setup_channel_with(handle.downgrade(), "recweb");
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%3000", &mut ours).await;
        drop(ours);
        let lines = read_lines(&theirs);
        assert_eq!(lines.len(), 1, "one reply: {lines:?}");
        assert!(
            lines[0].starts_with(
                "error: port 3000 was not opened: the session's saved state could not be read:"
            ),
            "the reply is the typed record-read failure: {lines:?}"
        );

        // A publish that failed with `ENOTCONN` out of a bind the actor did
        // attempt: the actor saw the request, so its line is the actor's and
        // this channel must not add one — a real `ENOTCONN` there is a
        // `Publish` failure, not the dead-actor failure it must not be
        // conflated with. A stand-in actor answers it, then drops the reply
        // channel of the next request, which no actor saw: that one is the
        // `ActorGone` failure, and its line is this channel's.
        let (_state, _rootfs, _cwd, mut chan) = setup_channel_with(
            crate::box_actor::WeakBoxHandle::answering(vec![Err(
                crate::net::policy::ExposeFailure::Publish {
                    port: 3000,
                    source: std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "a bind answered ENOTCONN",
                    ),
                },
            )]),
            "bindweb",
        );
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%3000", &mut ours).await;
        drop(ours);
        let lines = read_lines(&theirs);
        assert_eq!(lines.len(), 1, "one reply: {lines:?}");
        assert!(
            lines[0].starts_with("error: publishing port 3000 failed:")
                && lines[0].contains("a bind answered ENOTCONN"),
            "the reply is the typed publish failure, source intact: {lines:?}"
        );

        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%3000", &mut ours).await;
        drop(ours);
        let lines = read_lines(&theirs);
        assert_eq!(lines.len(), 1, "one reply: {lines:?}");
        assert!(
            lines[0].starts_with("error: port 3000 was not opened: the box is stopping or stopped"),
            "a reply channel the actor dropped is its own typed failure: {lines:?}"
        );

        // One line per request — four wrote one, and the ENOTCONN publish
        // wrote none — each naming the box and the port as given. Counted
        // and taken per box name: under the shared capture every test's
        // lines ride one buffer, so a request's line is found by the box
        // it names.
        let logged = capture.contents();
        let lines_for = |name: &str| -> Vec<&str> {
            logged
                .lines()
                .filter(|line| {
                    line.contains("dynamic ingress expose")
                        && line.contains(&format!("name={name}"))
                })
                .collect()
        };
        assert_eq!(
            lines_for("chanweb").len(),
            2,
            "one line per request the dangling channel answered on its own: {logged}"
        );
        assert_eq!(
            lines_for("recweb").len(),
            1,
            "the record the actor could not read says its one line: {logged}"
        );
        assert_eq!(
            lines_for("bindweb").len(),
            1,
            "the dropped reply channel says its one line: {logged}"
        );
        assert!(
            !logged
                .lines()
                .any(|line| line.contains("publishing port 3000 failed")),
            "a publish the actor attempted is the actor's line to write, and \
             this channel must not add one for the same request: {logged}"
        );
        assert!(
            lines_for("chanweb")[0].contains("port=http")
                && lines_for("chanweb")[0].contains("outcome=\"refused\"")
                && lines_for("chanweb")[0].contains("reason='http' is not a port number"),
            "the non-numeric port's line names the port as given: {}",
            lines_for("chanweb")[0]
        );
        assert!(
            lines_for("chanweb")[1].contains("port=3000")
                && lines_for("chanweb")[1].contains("outcome=\"refused\"")
                && lines_for("chanweb")[1].contains("reason=the session is gone"),
            "the gone session's line says so: {}",
            lines_for("chanweb")[1]
        );
        assert!(
            lines_for("recweb")[0].contains("port=3000")
                && lines_for("recweb")[0].contains("outcome=\"refused\"")
                && lines_for("recweb")[0].contains(
                    "reason=port 3000 was not opened: the session's saved state could not be read"
                ),
            "the record-read failure's line names the box, whose name the \
             unreadable record could not: {}",
            lines_for("recweb")[0]
        );
        assert!(
            lines_for("bindweb")[0].contains("port=3000")
                && lines_for("bindweb")[0].contains("outcome=\"refused\"")
                && lines_for("bindweb")[0]
                    .contains("reason=port 3000 was not opened: the box is stopping or stopped"),
            "the dropped reply channel's line is this channel's, naming the \
             box: {}",
            lines_for("bindweb")[0]
        );
    }

    /// The publish reply is a plain fact for every port (NET-044): a port
    /// the box declared was admitted when it attached, and a runtime-only
    /// port in the same range is admitted by the publish itself, so neither
    /// reply carries a "not yet reachable" caveat. One box, one flow.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expose_reply_is_a_plain_publish_for_declared_and_runtime_ports() {
        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        // The hand vouched for, so the registry publishes it: both publishes
        // below bind at the box's own address.
        let manager = server.state.box_manager().await;
        manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
        let web = crate::box_actor::tests::finalize_declared_dynamic_ingress_box(
            &mut client,
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 51),
            std::net::Ipv4Addr::new(127, 0, 64, 51),
        )
        .await;
        let handle = manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
            .await
            .unwrap()
            .expect("the box resolves");
        handle
            .ensure_host("tester".to_string())
            .await
            .expect("the box launches its host");
        let sock = handle
            .net_switch()
            .await
            .unwrap()
            .lock()
            .await
            .control_socket();
        let (forwarder, served) = crate::box_actor::tests::fake_forwarder(sock, 200).await;
        let (_state, _rootfs, _cwd, mut chan) = setup_channel_with(handle.downgrade(), "web");

        // The declared port: the gate admitted it when the box attached, so
        // the reply is a fact — reachable now, no caveat.
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%3000", &mut ours).await;
        drop(ours);
        assert_eq!(
            read_lines(&theirs),
            vec!["msg:published port 3000 at 127.0.64.51:3000"],
            "a declared port's reply carries no reachability caveat"
        );

        // A runtime-only port in the same range: the publish admitted it at
        // the box's gate, so its reply is the same plain fact.
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%3200", &mut ours).await;
        drop(ours);
        assert_eq!(
            read_lines(&theirs),
            vec!["msg:published port 3200 at 127.0.64.51:3200"],
            "a runtime-only port's reply carries no reachability caveat"
        );
        forwarder.abort();
        assert_eq!(
            served.lock().expect("served lock").len(),
            2,
            "one mapping is one request, and both publishes reached the switch"
        );
    }

    /// Drives one in-box `min net expose <port>` against the session that
    /// owns the channel and returns the reply lines, for the refusal tests
    /// below: each pins the line the box's caller reads, which is where a
    /// refusal names its way forward.
    async fn expose_reply(
        handle: &crate::box_actor::BoxHandle,
        name: &str,
        port: u16,
    ) -> Vec<String> {
        let (_state, _rootfs, _cwd, mut chan) = setup_channel_with(handle.downgrade(), name);
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle(&format!("net-expose%{port}"), &mut ours).await;
        drop(ours);
        read_lines(&theirs)
    }

    /// The deny refusal names the way forward: the setting that allows a
    /// publish, and the host-side forward that needs no policy change, with
    /// the box's name and the port asked for filled in by the daemon. Still
    /// an `error:` line, so the helper exits 1.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expose_deny_reply_names_the_way_forward() {
        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        let id = crate::box_actor::tests::finalize_dynamic_ingress_box(
            &mut client,
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 52),
            std::net::Ipv4Addr::new(127, 0, 64, 52),
            None,
            None,
        )
        .await;
        let manager = server.state.box_manager().await;
        let handle = manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the box resolves");
        assert_eq!(
            expose_reply(&handle, "web", 3001).await,
            vec![
                "error: dynamic ingress is denied for this box. Re-activate with --network \
                 own_ip and --dynamic-ingress allow --dynamic-range <lo>-<hi> (or \
                 --dynamic-ingress ask) to allow it, or forward it from the host now: min \
                 net forward web <local>:3001"
            ],
        );
    }

    /// The way forward names the box as it is called now, not as it was
    /// created: the channel's own copy of the name is the creation-time one,
    /// so a box renamed since would otherwise be pointed at a name no
    /// command resolves. The line is built from the record the request is
    /// decided against.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expose_reply_names_the_renamed_box() {
        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        let id = crate::box_actor::tests::finalize_dynamic_ingress_box(
            &mut client,
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 54),
            std::net::Ipv4Addr::new(127, 0, 64, 54),
            None,
            None,
        )
        .await;
        let manager = server.state.box_manager().await;
        let handle = manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the box resolves");
        handle
            .rename("api".to_string())
            .await
            .expect("the box renames");
        // The channel still carries the name the environment was built with.
        let lines = expose_reply(&handle, "web", 3001).await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].ends_with("min net forward api <local>:3001"),
            "the way forward names the box as it is called now: {}",
            lines[0]
        );
        assert!(
            !lines[0].contains("web"),
            "the creation-time name is not the one offered: {}",
            lines[0]
        );
    }

    /// A `--network none` box cannot carry dynamic ingress — the activation
    /// refuses the flags off `own_ip` — so re-activating with them is no way
    /// forward for it. The host-side forward is: it dials inside the box's
    /// own namespace, so it reaches a port a `none` box listens on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expose_deny_reply_on_a_none_box_offers_only_the_forward() {
        use minimald_rpc::{
            ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, FinalizeSession,
            FinalizeSessionRequest,
        };
        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        let mut request = crate::test_harness::create_session_req("web", "/uwu");
        request.config.network = boxes::NetworkMode::NoNet;
        let id = client.call::<CreateSession>(&request).await.unwrap().id;
        crate::test_harness::unwrap_ready(
            client
                .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                    session_id: id,
                    contribution: Default::default(),
                })
                .await
                .unwrap(),
        );
        client
            .call::<FinalizeSession>(&FinalizeSessionRequest {
                session_id: id,
                report_shared_port_collisions: false,
            })
            .await
            .unwrap();
        let manager = server.state.box_manager().await;
        let handle = manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the box resolves");
        assert_eq!(
            expose_reply(&handle, "web", 3001).await,
            vec![
                "error: dynamic ingress is denied for this box: a --network none box has no \
                 address to publish at. Forward it from the host instead: min net forward \
                 web <local>:3001"
            ],
        );
    }

    /// An `ask` with nobody attached names the two ways forward: attach a
    /// terminal and retry, or have the host forward the port. Still an
    /// `error:` line, so the helper exits 1.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expose_ask_unattended_reply_names_the_way_forward() {
        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        let id = crate::box_actor::tests::finalize_dynamic_ingress_box(
            &mut client,
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 53),
            std::net::Ipv4Addr::new(127, 0, 64, 53),
            Some(boxes::DynamicIngress::Ask),
            Some((3000, 3999)),
        )
        .await;
        let manager = server.state.box_manager().await;
        let handle = manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the box resolves");
        // No host is running, so nobody is attached to answer.
        assert_eq!(
            expose_reply(&handle, "web", 3001).await,
            vec![
                "error: dynamic ingress is set to ask and nobody is attached to answer: \
                 attach a terminal (min session attach web) and retry, or have the host \
                 forward it (min net forward web <local>:3001)"
            ],
        );
    }

    /// A host-address box's port needs no exposing: the reply says where it
    /// already answers, as a plain `msg:` line, so the helper exits 0 — the
    /// goal is met, and an error would read as a failure. The harness daemon
    /// is native, so the host's loopback is named beside the name; the
    /// VM-backed rendering, without it, is pinned in `net::policy`'s tests.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expose_host_address_reply_is_a_plain_message() {
        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        let id = crate::test_harness::create_configured_box(&mut client, "web", "/uwu").await;
        let manager = server.state.box_manager().await;
        let handle = manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(id))
            .await
            .unwrap()
            .expect("the box resolves");
        assert_eq!(
            expose_reply(&handle, "web", 3001).await,
            vec![
                "msg:port 3001 needs no exposing: this box shares the host's network, so it \
                 already answers at web.min.internal:3001 (and localhost:3001)"
            ],
        );
    }

    /// A port the box's own listening process published already is the goal
    /// met, not a refusal: the reply says where the port answers and that
    /// the publication lasts while the process listens, as a plain `msg:`
    /// line, so the helper exits 0.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn expose_reply_on_a_listen_published_port_is_a_plain_message() {
        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        let manager = server.state.box_manager().await;
        let listener = crate::box_actor::tests::listening_socket();
        let port = crate::box_actor::tests::port_of(&listener);
        let loopback = std::net::Ipv4Addr::new(127, 0, 64, 86);
        let (handle, gate, _served) = crate::box_actor::tests::box_with_listen_plan(
            &mut client,
            &manager,
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 86),
            loopback,
            (port, port),
        )
        .await;
        crate::box_actor::tests::soon(|| gate.admits_tcp(port)).await;
        assert_eq!(
            expose_reply(&handle, "web", port).await,
            vec![format!(
                "msg:port {port} is published already at {loopback}:{port}, because a \
                 process in this box is listening on it. It is unpublished when that \
                 process stops listening on it."
            )],
        );
        handle.stop().await;
        drop(listener);
    }

    /// NET-043's host-side-only boundary: the dynamic ingress stance and
    /// range are create inputs, and nothing a process inside the box can
    /// send sets or widens them. The in-box expose request carries a port
    /// and no policy field — a request spelling anything more than the
    /// port is not a port number and is refused as one — so a publish,
    /// allowed or refused, is decided against the stance the box was
    /// created with and leaves the record's policy bit-identical. There is
    /// no in-box verb that writes `IngressPolicy` at all; this pins the
    /// boundary from the box's side: the only reachable request cannot
    /// carry a stance, and the record the daemon holds after a successful
    /// publish is the one the create stored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn in_box_expose_cannot_change_ingress_policy() {
        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;
        // The hand vouched for, so the registry publishes it: the allowed
        // publish below binds at the box's own address.
        let manager = server.state.box_manager().await;
        manager.land_range_verdict(crate::net::dns::RangeVerdict::Present);
        let web = crate::box_actor::tests::finalize_dynamic_ingress_box(
            &mut client,
            "web",
            std::net::Ipv4Addr::new(100, 64, 128, 61),
            std::net::Ipv4Addr::new(127, 0, 64, 61),
            Some(boxes::DynamicIngress::Allow),
            Some((3000, 3999)),
        )
        .await;
        let handle = manager
            .get_box(crate::box_manager::BoxKeyPredicate::Id(web))
            .await
            .unwrap()
            .expect("the box resolves");
        handle
            .ensure_host("tester".to_string())
            .await
            .expect("the box launches its host");
        let sock = handle
            .net_switch()
            .await
            .unwrap()
            .lock()
            .await
            .control_socket();
        let (forwarder, served) = crate::box_actor::tests::fake_forwarder(sock, 200).await;
        let (_state, _rootfs, _cwd, mut chan) = setup_channel_with(handle.downgrade(), "web");

        // The stance the create stored — the fixed point every request below
        // must leave bit-identical, including the range an in-box request
        // would most want to widen.
        let policy_at_create = client
            .call::<minimald_rpc::GetSessionRecord>(&minimald_rpc::GetSessionRecordRequest::Id(web))
            .await
            .record
            .expect("the create left a record")
            .policy;
        assert_eq!(
            policy_at_create.ingress,
            Some(boxes::IngressPolicy {
                port_mappings: vec![],
                dynamic_allowed_range: Some((3000, 3999)),
                dynamic_ingress: Some(boxes::DynamicIngress::Allow),
            }),
            "the harness box is the one this test's stance describes"
        );

        // A publish the stance allows — the request that would have the
        // best claim on the stance if any did.
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%3000", &mut ours).await;
        drop(ours);
        assert_eq!(
            read_lines(&theirs),
            vec!["msg:published port 3000 at 127.0.64.61:3000"],
            "the allowed publish is a fact, admitted at the gate (NET-044)"
        );

        // The refusal the range gives a port outside it — decided against
        // the stored stance, typed as its own error.
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        #[expect(
            clippy::large_futures,
            reason = "the handle future carries the harness's whole channel; the test awaits \
                      it to completion"
        )]
        chan.handle("net-expose%4200", &mut ours).await;
        drop(ours);
        assert_eq!(
            read_lines(&theirs),
            vec![
                "error: port 4200 is outside this box's --dynamic-range 3000-3999. Nothing \
                 was published."
                    .to_string()
            ],
            "the out-of-range request is refused with its own typed error"
        );

        // A request trying to smuggle a stance in the port field: the
        // request carries a port and no policy field, so this is not a port
        // number — refused as one, not parsed as an in-box policy write.
        for smuggle in [
            "net-expose%3000:dynamic_ingress=allow",
            "net-expose%3000-3999",
        ] {
            let (mut ours, theirs) = UnixStream::pair().unwrap();
            #[expect(
                clippy::large_futures,
                reason = "the handle future carries the harness's whole channel; the test awaits \
                          it to completion"
            )]
            chan.handle(smuggle, &mut ours).await;
            drop(ours);
            let lines = read_lines(&theirs);
            assert!(
                lines
                    == vec![format!(
                        "error: '{}' is not a port number",
                        smuggle
                            .split_once('%')
                            .expect("the request names its verb")
                            .1
                    )],
                "{smuggle}: the request carries a port and no policy field, so \
                 anything more is not a port number, got: {lines:?}"
            );
        }
        forwarder.abort();
        assert_eq!(
            served.lock().expect("served lock").len(),
            1,
            "only the allowed publish reached the switch: the refusals asked \
             it nothing"
        );

        // The record after it all: the stance and the range the create
        // stored, unchanged by a publish and by every refusal — no in-box
        // path rewrote the policy the box runs under.
        let policy_after = client
            .call::<minimald_rpc::GetSessionRecord>(&minimald_rpc::GetSessionRecordRequest::Id(web))
            .await
            .record
            .expect("the record still reads")
            .policy;
        assert_eq!(
            policy_after, policy_at_create,
            "no in-box request can set or rewrite the ingress policy"
        );
    }

    /// A variable a running session acquires has to reach two places: the shell,
    /// which exports it, and the daemon, which hands it to anything injected
    /// into the session later. `min add` is the source in production; this
    /// drives the announcement directly, since installing a package would mean
    /// building one.
    #[tokio::test]
    async fn an_acquired_var_reaches_both_the_shell_and_the_daemon() {
        let (_state, _rootfs, _cwd, chan) = setup_channel();
        let (mut ours, theirs) = UnixStream::pair().unwrap();

        chan.announce_env(&mut ours, "GOCACHE", "/state/gocache");
        drop(ours);

        assert_eq!(read_lines(&theirs), vec!["set_env:GOCACHE:/state/gocache"]);
        assert_eq!(
            chan.runtime_env
                .snapshot()
                .get("GOCACHE")
                .map(String::as_str),
            Some("/state/gocache"),
            "the daemon's view is missing a variable the shell was given"
        );
    }

    /// Installing over an earlier install replaces the value, as the shell's
    /// second `export` does.
    #[tokio::test]
    async fn a_reannounced_var_takes_the_newer_value() {
        let (_state, _rootfs, _cwd, chan) = setup_channel();
        let (mut ours, _theirs) = UnixStream::pair().unwrap();

        chan.announce_env(&mut ours, "PYTHONPATH", "/first");
        chan.announce_env(&mut ours, "PYTHONPATH", "/second");

        assert_eq!(
            chan.runtime_env
                .snapshot()
                .get("PYTHONPATH")
                .map(String::as_str),
            Some("/second")
        );
    }

    /// A variable name from package metadata is handed to the shell helper
    /// verbatim, where bash evaluates a `declare`d name for array subscripts —
    /// `X[$(touch /tmp/pwned)]` would run the command. An invalid name is
    /// refused: not recorded, not sent as a `set_env:` line, only explained.
    #[tokio::test]
    async fn a_var_with_an_invalid_name_is_refused() {
        let (_state, _rootfs, _cwd, chan) = setup_channel();
        let (mut ours, theirs) = UnixStream::pair().unwrap();

        chan.announce_env(&mut ours, "X[$(touch /tmp/pwned)]", "/state/gocache");
        drop(ours);

        let lines = read_lines(&theirs);
        assert_eq!(
            lines,
            vec![
                "msg:min: refusing to export environment variable with an invalid name: X[$(touch /tmp/pwned)]"
            ],
            "an invalid name must be explained and nothing else sent"
        );
        assert!(
            chan.runtime_env.snapshot().is_empty(),
            "an invalid name must not reach the daemon's environment"
        );
    }

    /// The refusal echoes the name, so a name carrying a newline would add a
    /// protocol line of its own, such as a `set_env:` the helper acts on.
    /// The echo escapes control characters and stays one `msg:` line.
    #[tokio::test]
    async fn a_refused_name_is_echoed_on_one_line() {
        let (_state, _rootfs, _cwd, chan) = setup_channel();
        let (mut ours, theirs) = UnixStream::pair().unwrap();

        chan.announce_env(&mut ours, "A\nset_env:B", "/state/gocache");
        drop(ours);

        assert_eq!(
            read_lines(&theirs),
            vec![
                "msg:min: refusing to export environment variable with an invalid name: A\\nset_env:B"
            ],
            "a refused name must not start a line of its own"
        );
        assert!(chan.runtime_env.snapshot().is_empty());
    }

    /// The helpers refuse a value opening with `(`, so the daemon must
    /// refuse it too: a recorded value the shell never exported would reach
    /// later injections and disagree with the session's own shell.
    #[tokio::test]
    async fn a_value_the_helpers_refuse_is_not_recorded() {
        let (_state, _rootfs, _cwd, chan) = setup_channel();
        let (mut ours, theirs) = UnixStream::pair().unwrap();

        chan.announce_env(&mut ours, "LIST", "(one two)");
        drop(ours);

        assert_eq!(
            read_lines(&theirs),
            vec![
                "msg:min: refusing to export LIST: a value starting with ( would be read as an array"
            ],
            "a refused value must be explained and nothing else sent"
        );
        assert!(
            chan.runtime_env.snapshot().is_empty(),
            "a value the shell refuses must not reach the daemon's environment"
        );
    }

    #[tokio::test]
    async fn search_finds_known_package() {
        let (_state, _rootfs, _cwd, mut chan) = setup_channel();
        let (mut ours, theirs) = UnixStream::pair().unwrap();

        // "uroot" is a known package in the fakerepo fixture.
        chan.handle("search%uroot", &mut ours).await;
        drop(ours);

        let lines = read_lines(&theirs);
        assert!(
            lines.iter().any(|l| l.contains("uroot")),
            "expected 'uroot' in search results, got: {lines:?}"
        );
    }

    /// Names the packages `bsrs` refers to, sorted, for comparing sets across
    /// two parses of the same repo (refs are graph-local; names are not).
    fn names<'a>(graph: &Graph, bsrs: impl IntoIterator<Item = &'a BuildSpecRef>) -> Vec<String> {
        let mut out: Vec<String> = bsrs
            .into_iter()
            .map(|bsr| graph.get(bsr).expect("bsr in graph").name.clone())
            .collect();
        out.sort();
        out
    }

    /// A refresh re-parses the mfile, so its graph's `top_levels` are the
    /// packages the *repo* declares. The session means something else by that
    /// field — the packages it has injected into its rootfs — and `install`
    /// reads it to decide whether `min add` has any work to do. A refresh that
    /// let the repo's answer through would make `min add <declared-pkg>` take
    /// the already-installed path and inject nothing.
    #[tokio::test]
    async fn refresh_does_not_adopt_the_repos_top_levels() {
        let (_state, _rootfs, _cwd, mut chan) = setup_channel();
        let (mut ours, _theirs) = UnixStream::pair().unwrap();

        // The fixture declares `uroot`; this session has installed nothing.
        assert!(
            chan.graph.by_name("uroot").is_some(),
            "fixture no longer declares uroot"
        );
        chan.graph.top_levels = vec![];
        chan.has_packages = HashSet::new();

        let (_ctx, graph, has_packages) = chan
            .refresh(&mut ours)
            .await
            .expect("refresh should succeed");

        assert!(
            graph.top_levels.is_empty(),
            "refresh adopted the repo's top-levels as the installed set: {:?}",
            names(&graph, &graph.top_levels)
        );
        assert!(has_packages.is_empty());
    }

    /// The other half: refs are graph-local, so what the session *has*
    /// installed has to be re-resolved by name onto the reparsed graph rather
    /// than carried over or dropped.
    #[tokio::test]
    async fn refresh_remaps_the_installed_set_onto_the_new_graph() {
        let (_state, _rootfs, _cwd, mut chan) = setup_channel();
        let (mut ours, _theirs) = UnixStream::pair().unwrap();

        let uroot = *chan.graph.by_name("uroot").expect("fakerepo has uroot");
        chan.graph.top_levels = vec![uroot];
        chan.has_packages = HashSet::from([uroot]);

        let (_ctx, graph, has_packages) = chan
            .refresh(&mut ours)
            .await
            .expect("refresh should succeed");

        assert_eq!(
            names(&graph, &graph.top_levels),
            vec!["uroot".to_string()],
            "refresh dropped the session's top-levels"
        );
        assert_eq!(names(&graph, &has_packages), vec!["uroot".to_string()]);
        for bsr in graph.top_levels.iter().chain(has_packages.iter()) {
            assert!(
                graph.get(bsr).is_some(),
                "a ref from the old graph leaked into the new one"
            );
        }
    }

    /// Adding a package the session already has is a no-op, but it must be a
    /// *visible* one: the wire carries no other signal, so a silent return is
    /// indistinguishable from a successful injection.
    #[tokio::test]
    async fn installing_an_already_installed_package_reports_it() {
        let (_state, _rootfs, _cwd, mut chan) = setup_channel();
        let (mut ours, theirs) = UnixStream::pair().unwrap();

        let uroot = *chan.graph.by_name("uroot").expect("fakerepo has uroot");
        chan.graph.top_levels = vec![uroot];

        // Driven directly rather than through `handle`, which would also
        // record the dependency in the fixture's checked-in minimal.toml.
        chan.install(&[("uroot", uroot)], &mut ours).await;
        drop(ours);

        let lines = read_lines(&theirs);
        assert_eq!(
            lines,
            vec!["msg:Already installed: uroot".to_string()],
            "unexpected output: {lines:?}"
        );
    }

    /// A resolved env var shaped `/state/<prefix>` seeds a state
    /// dir named `<prefix>`; non-`/state/` values are ignored. This
    /// is the isolated composition-branch derivation the parity
    /// test does not exercise via `Env::build` (which requires a
    /// full graph + built packages), pulled out into a helper so
    /// it can be unit-tested directly.
    #[test]
    fn state_dirs_from_env_vars_extracts_single_component_prefixes() {
        let env = BTreeMap::from([
            ("GOCACHE".to_string(), "/state/gocache".to_string()),
            ("GOMODCACHE".to_string(), "/state/gomodcache".to_string()),
            ("HOME".to_string(), "/home/user".to_string()),
            ("PS1".to_string(), r"\u@\h $ ".to_string()),
        ]);
        let out = state_dirs_from_env_vars(&env);
        assert_eq!(out.len(), 2);
        assert!(out.contains("gocache"));
        assert!(out.contains("gomodcache"));
    }

    /// A value that's literally `/state/` (no prefix component) is
    /// ignored — creating `state_base_dir/` itself is nonsense.
    #[test]
    fn state_dirs_from_env_vars_ignores_bare_state() {
        let env = BTreeMap::from([("WEIRD".to_string(), "/state/".to_string())]);
        assert!(state_dirs_from_env_vars(&env).is_empty());
    }

    /// `.` and `..` are single components by the `/`-count alone, but
    /// joining them onto the state base would leave it, so they are
    /// dropped like any other unusable prefix.
    #[test]
    fn state_dirs_from_env_vars_drops_dot_components() {
        let env = BTreeMap::from([
            ("DOT".to_string(), "/state/.".to_string()),
            ("DOTDOT".to_string(), "/state/..".to_string()),
        ]);
        assert!(state_dirs_from_env_vars(&env).is_empty());
    }

    /// The sandbox working directory the helper sends, for tests that don't
    /// care which subdirectory of the workspace the command was typed in.
    fn wd(sub: &str) -> Utf8PathBuf {
        Utf8Path::new(WORKSPACE_ROOT).join(sub)
    }

    /// A session's two daemon directories, `work` and `home`, under `dir`.
    fn session_dirs(dir: &TempDir) -> (DaemonAbsPath, DaemonAbsPath) {
        let root = Utf8PathBuf::try_from(dir.path().to_path_buf()).unwrap();
        let dirs = (root.join("work"), root.join("home"));
        std::fs::create_dir_all(&dirs.0).unwrap();
        std::fs::create_dir_all(&dirs.1).unwrap();
        (
            DaemonAbsPath::try_new(dirs.0).unwrap(),
            DaemonAbsPath::try_new(dirs.1).unwrap(),
        )
    }

    /// An absolute sandbox path, as `resolve_output` produces.
    fn sbx(path: &str) -> SandboxAbsPath {
        SandboxAbsPath::try_new(path).unwrap()
    }

    /// The parse mirrors `mip materialize`'s clap interface, including the
    /// `--flag=value` form clap accepts alongside `--flag value`.
    #[test]
    fn materialize_args_parse_both_flag_forms() {
        let expected = MaterializeArgs {
            opts: crate::box_ops::MaterializeOpts {
                output_name: "image".to_string(),
                arch: Some("arm64".to_string()),
            },
            output: SandboxAbsPath::try_new("/workbench/dist/image.tar").unwrap(),
        };

        let cwd = wd("");
        assert_eq!(
            MaterializeArgs::from_args(&cwd, "--output dist/image.tar --arch arm64 image").unwrap(),
            expected
        );
        assert_eq!(
            MaterializeArgs::from_args(&cwd, "-o=dist/image.tar --arch=arm64 image").unwrap(),
            expected
        );
        // The positional is recognised wherever it lands.
        assert_eq!(
            MaterializeArgs::from_args(&cwd, "image -o dist/image.tar --arch arm64").unwrap(),
            expected
        );
    }

    /// The request line carries the helper's working directory ahead of the
    /// arguments; without it there is nothing to resolve `--output` against,
    /// which must be an error rather than a guess at the workspace root.
    #[test]
    fn materialize_request_carries_the_working_directory() {
        let args = MaterializeArgs::from_request(&format!("{}%-o out.tar image", wd("sub")))
            .expect("a well-formed request");
        assert_eq!(args.output.as_str(), "/workbench/sub/out.tar");

        let err = MaterializeArgs::from_request("-o out.tar image")
            .expect_err("a request without a working directory is malformed");
        assert!(
            err.contains("working directory"),
            "the error must say what is missing, got {err:?}",
        );
    }

    /// The point of sending the cwd: `min materialize -o out.tar` run from a
    /// subdirectory resolves *there*, not at the workspace root. Resolution
    /// stops at an absolute sandbox path — which session directory it names is
    /// `sandbox_to_daemon`'s decision, so `/home` resolves as readily as
    /// `/workbench` and neither is checked here.
    #[test]
    fn materialize_output_resolves_against_the_working_directory() {
        for (cwd, output, want) in [
            // A bare name lands beside the user, wherever they are.
            (
                "/workbench/sub/deep",
                "out.tar",
                "/workbench/sub/deep/out.tar",
            ),
            ("/workbench", "out.tar", "/workbench/out.tar"),
            ("/home/nested", "out.tar", "/home/nested/out.tar"),
            // `..` and `.` are resolved away.
            (
                "/workbench/sub/deep",
                "../out.tar",
                "/workbench/sub/out.tar",
            ),
            (
                "/workbench/sub",
                "./dist/out.tar",
                "/workbench/sub/dist/out.tar",
            ),
            // An absolute path is already a sandbox path: the cwd doesn't
            // enter into it, so it resolves the same way from anywhere.
            (
                "/workbench/sub",
                "/workbench/dist/out.tar",
                "/workbench/dist/out.tar",
            ),
            ("/workbench", "/home/somefile", "/home/somefile"),
            ("/home", "/workbench/somefile", "/workbench/somefile"),
        ] {
            let resolved = resolve_output(Utf8Path::new(cwd), Utf8Path::new(output))
                .unwrap_or_else(|e| panic!("resolving {output:?} from {cwd:?}: {e}"));
            assert_eq!(resolved.as_str(), want, "`-o {output}` from {cwd}");
        }
    }

    /// Each of the two directories a sandbox path can name maps to its own
    /// daemon directory — `/workbench` to the workspace, `/home` to the home.
    #[tokio::test]
    async fn sandbox_paths_land_in_the_session_directory_they_name() {
        let tmp = tempdir().unwrap();
        let (working, home) = session_dirs(&tmp);

        for (path, want) in [
            (
                "/workbench/dist/out.tar",
                working.as_utf8_path().join("dist/out.tar"),
            ),
            (
                "/home/.cache/out.tar",
                home.as_utf8_path().join(".cache/out.tar"),
            ),
        ] {
            create_artifact(&working, &home, &sbx(path))
                .await
                .unwrap_or_else(|e| panic!("creating {path}: {e}"));
            assert!(want.is_file(), "`{path}` should have landed at {want}");
        }
    }

    /// Anything under neither directory is refused rather than redirected:
    /// `/tmp/x.tar` names a file in the *sandbox*, which the daemon cannot
    /// write, and a root names a directory, not an artifact.
    #[tokio::test]
    async fn sandbox_paths_outside_the_session_directories_are_refused() {
        let tmp = tempdir().unwrap();
        let (working, home) = session_dirs(&tmp);

        for (path, want) in [
            ("/tmp/x.tar", "outside the session's"),
            ("/etc/passwd", "outside the session's"),
            ("/", "outside the session's"),
            // A prefix match must be by component, or this would resolve.
            ("/workbenchx/out.tar", "outside the session's"),
            ("/workbench", "is a session directory"),
            ("/home", "is a session directory"),
        ] {
            let err = create_artifact(&working, &home, &sbx(path))
                .await
                .expect_err("a path outside the session directories");
            assert!(
                err.to_string().contains(want),
                "expected {want:?} for {path}, got {err}",
            );
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    /// A `..` that climbs out shows up as a path under neither directory —
    /// `resolve_output` normalizes first precisely so the prefix match cannot
    /// be fooled by a leading component.
    #[tokio::test]
    async fn traversals_out_of_the_session_directories_are_refused() {
        let tmp = tempdir().unwrap();
        let (working, home) = session_dirs(&tmp);

        for (cwd, output) in [
            ("/workbench", "/etc/passwd"),
            ("/workbench", "../out.tar"),
            ("/workbench/sub", "../../out.tar"),
            ("/home", "../../../../etc/passwd"),
            ("/workbench", "/workbench/../etc/passwd"),
        ] {
            let resolved = resolve_output(Utf8Path::new(cwd), Utf8Path::new(output))
                .expect("resolution itself does not judge the destination");
            let err = create_artifact(&working, &home, &resolved)
                .await
                .expect_err("a path leaving the session directories must be refused");
            assert!(
                err.to_string().contains("outside the session's"),
                "expected a containment error for `-o {output}` from {cwd}, got {err}",
            );
        }
    }

    /// The directories leading to the artifact are created, and the bytes go
    /// straight into it — there is no staging copy to publish.
    #[tokio::test]
    async fn create_artifact_creates_the_file_and_its_parents() {
        use tokio::io::AsyncWriteExt as _;

        let tmp = tempdir().unwrap();
        let (working, home) = session_dirs(&tmp);

        let mut file = create_artifact(&working, &home, &sbx("/workbench/dist/image.tar"))
            .await
            .expect("the parent directories are created");
        file.write_all(b"tarball").await.unwrap();
        file.flush().await.unwrap();
        drop(file);

        let dest = working.as_utf8_path().join("dist/image.tar");
        assert_eq!(std::fs::read(&dest).unwrap(), b"tarball");
    }

    /// `resolve_output` reasons about a path in the sandbox's namespace, so it
    /// cannot see a symlink in the workspace pointing out of it. The daemon is
    /// not confined to the sandbox, so the check has to happen on disk or
    /// `-o escape/x.tar` writes wherever the link leads.
    #[tokio::test]
    async fn create_artifact_refuses_a_parent_symlinked_out_of_the_session() {
        let tmp = tempdir().unwrap();
        let (working, home) = session_dirs(&tmp);
        let outside = Utf8PathBuf::try_from(tmp.path().join("outside")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, working.as_utf8_path().join("escape")).unwrap();

        let err = create_artifact(&working, &home, &sbx("/workbench/escape/x.tar"))
            .await
            .expect_err("a symlinked parent leaving the session must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            !outside.join("x.tar").exists(),
            "nothing may be created outside the session directory"
        );
    }

    /// The parent check cannot catch a symlink at the *destination itself*, so
    /// the open refuses to follow one. Otherwise `-o out.tar`, with `out.tar`
    /// linked to `/etc/passwd`, would have the daemon write through it.
    #[tokio::test]
    async fn create_artifact_refuses_a_symlinked_destination() {
        let tmp = tempdir().unwrap();
        let (working, home) = session_dirs(&tmp);
        let outside = Utf8PathBuf::try_from(tmp.path().join("outside.tar")).unwrap();
        std::os::unix::fs::symlink(&outside, working.as_utf8_path().join("out.tar")).unwrap();

        create_artifact(&working, &home, &sbx("/workbench/out.tar"))
            .await
            .expect_err("a symlinked destination must not be followed");
        assert!(
            !outside.exists(),
            "the link's target must not be created, let alone written"
        );
    }

    /// The containment check has to run *before* any directory is created, or
    /// `create_dir_all` walks through the link and materializes directories
    /// outside the session on its way to a destination that is then refused.
    #[tokio::test]
    async fn create_artifact_creates_nothing_through_a_symlinked_parent() {
        let tmp = tempdir().unwrap();
        let (working, home) = session_dirs(&tmp);
        let outside = Utf8PathBuf::try_from(tmp.path().join("outside")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, working.as_utf8_path().join("escape")).unwrap();

        let err = create_artifact(&working, &home, &sbx("/workbench/escape/deep/x.tar"))
            .await
            .expect_err("a destination below a symlinked parent must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            !outside.join("deep").exists(),
            "no directory may be created outside the session"
        );
    }

    /// A symlinked *directory* that stays inside the session directory is
    /// ordinary content and keeps working — the check is containment, not a
    /// ban on links.
    #[tokio::test]
    async fn create_artifact_allows_a_symlink_within_the_session() {
        let tmp = tempdir().unwrap();
        let (working, home) = session_dirs(&tmp);
        std::fs::create_dir_all(working.as_utf8_path().join("real")).unwrap();
        std::os::unix::fs::symlink(
            working.as_utf8_path().join("real"),
            working.as_utf8_path().join("link"),
        )
        .unwrap();

        create_artifact(&working, &home, &sbx("/workbench/link/x.tar"))
            .await
            .expect("a link inside the session directory is fine");
        assert!(
            working.as_utf8_path().join("real/x.tar").exists(),
            "the file lands in the directory the link points at"
        );
    }

    /// `--arch` is optional (the output's own arch, else the host's, applies);
    /// `--output` and the name are not.
    #[test]
    fn materialize_args_require_an_output_path_and_a_name() {
        let cwd = wd("");
        let args = MaterializeArgs::from_args(&cwd, "-o image.tar image").unwrap();
        assert_eq!(args.opts.arch, None);

        for (args, want) in [
            ("image", "--output"),
            ("-o image.tar", "requires the name"),
            ("-o", "requires a value"),
            ("-o image.tar image other", "expected one output name"),
        ] {
            let err = MaterializeArgs::from_args(&cwd, args).expect_err("incomplete invocation");
            assert!(
                err.contains(want),
                "expected {want:?} in the error for {args:?}, got {err:?}",
            );
        }
    }

    /// A mistyped flag must be an error, never a positional: read as one it
    /// would be a second output name, and the report would complain about the
    /// count instead of naming the typo.
    #[test]
    fn materialize_args_reject_unknown_flags() {
        let err = MaterializeArgs::from_args(&wd(""), "--ouput image.tar image")
            .expect_err("a mistyped flag must not parse as an output name");
        assert!(
            err.contains("unknown flag") && err.contains("--ouput"),
            "the error must name the offending flag, got {err:?}",
        );
    }

    /// A multi-component prefix that leaked past the extractor
    /// (which should have already rejected it) is silently dropped
    /// here — the extractor is the layer that surfaces the error
    /// to the client. This helper is the last line of defense but
    /// its concern is producing a valid single-component set, not
    /// diagnosing bad ones.
    #[test]
    fn state_dirs_from_env_vars_silently_drops_multi_component() {
        let env = BTreeMap::from([("WEIRD".to_string(), "/state/foo/bar".to_string())]);
        assert!(state_dirs_from_env_vars(&env).is_empty());
    }
}
