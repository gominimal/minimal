use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::Permissions,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
};

use crate::{AddDepMode, Context, Error, TaskPatchPolicy};
use futures::stream::StreamExt;
use graph::{BuildSpecRef, Graph, SetupForPackages, Transitives, TransitivesDep};
use mfile::{EnvPatches, EnvVarValue};
use op::Runnable;
use ot::OpTracker;
#[cfg(target_os = "linux")]
use sandbox::Container;
use sandbox::config::{Invocation, SandboxMapped};
use tempfile::TempDir;

struct EnvChannel<'a> {
    graph: &'a mut Graph,
    ctx: &'a mut Context,

    task_name: String,
    state_dir: PathBuf,
    has_packages: HashSet<BuildSpecRef>,

    daemon_id: Option<String>,
    ot: Option<OpTracker>,
}

impl EnvChannel<'_> {
    /// Helper for installing packages into the environment.
    fn install(
        &mut self,
        pkgs: &Vec<(&str, BuildSpecRef)>,
        stream: &mut UnixStream,
        rootfs: &Path,
    ) {
        if pkgs
            .iter()
            .all(|(_n, bsr)| self.graph.top_levels.contains(bsr))
        {
            return; // Already installed.
        }

        let mut new_graph = self.graph.clone();
        pkgs.iter().for_each(|(_n, bsr)| {
            if !new_graph.top_levels.contains(bsr) {
                new_graph.top_levels.push(*bsr);
            }
        });
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        if let Err(e) = rt.block_on(self.ctx.build_graph(&new_graph, false, None)) {
            writeln!(stream, "error: {}", e).ok();
            return;
        };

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
                if !setup.fs_mappings.dir.is_empty() || !setup.fs_mappings.file.is_empty() {
                    writeln!(stream, "msg:Error: A package needed for this install requires files from your host to be patched in,").ok();
                    writeln!(
                        stream,
                        "msg:which cannot be performed within an existing session."
                    )
                    .ok();
                    writeln!(stream, "msg:").ok();
                    writeln!(stream, "msg:Exit the session, add the package yourself, and then restart your session to work around this.").ok();
                    writeln!(stream, "error: Failed installation.").ok();
                    return;
                }

                for want_dir in setup.state_dirs {
                    std::fs::create_dir_all(self.state_dir.join(want_dir)).unwrap();
                }
                setup.env_vars.iter().for_each(|(k, v)| {
                    writeln!(stream, "set_env:{}:{}", k, v).ok();
                });
            }
            Err(e) => {
                writeln!(stream, "error: {}", e).ok();
                return;
            }
        }
        for bsr in transitives.keys() {
            if self.has_packages.insert(*bsr)
                && let Err(e) = common::hardlink_dir_contents(
                    self.ctx
                        .daemon
                        .cache
                        .read_dir(&new_graph.spec_hash(bsr))
                        .unwrap()
                        .path(),
                    rootfs,
                )
            {
                writeln!(stream, "error: {}", e).ok();
                return;
            }
        }
        writeln!(
            stream,
            "msg:Installed {}",
            pkgs.iter().map(|t| t.0).collect::<Vec<_>>().join(", ")
        )
        .ok();
        *self.graph = new_graph;
    }

    fn parse_pkgs_line<'a>(&self, pkgs: &'a str) -> Result<Vec<(&'a str, BuildSpecRef)>, &'a str> {
        pkgs.split(" ")
            .map(|n| match self.graph.by_name(n) {
                None => Err(n),
                Some(bsr) => Ok((n, *bsr)),
            })
            .collect()
    }

    /// Helper for writing an [Error] back to the user
    fn write_error(e: Error, stream: &mut UnixStream) {
        let mut buf = codespan_reporting::term::termcolor::NoColor::new(Vec::with_capacity(512));
        e.report_to(&mut buf);
        for line in buf.into_inner().split(|c| *c == b'\n') {
            stream.write_all(b"msg:").ok();
            stream.write_all(line).ok();
            stream.write_all(b"\n").ok();
        }
        writeln!(stream, "error: sandbox command failed.").ok();
    }

    /// Implementation of `min check`
    fn run_check(&mut self, stream: &mut UnixStream, _rootfs: &Path, args: &str) {
        let mut flag_packages = false;
        let mut flag_stacks = false;
        let mut fix = false;
        let mut filter_names: Vec<String> = Vec::new();

        for token in args.split_whitespace() {
            match token {
                "--packages" => flag_packages = true,
                "--stacks" => flag_stacks = true,
                "--fix" => fix = true,
                _ => filter_names.push(token.to_string()),
            }
        }

        // If no kind flags specified, check everything (same as cmd_check default).
        let check_all = !flag_packages && !flag_stacks;

        let mut check_ctx = match self.ctx.cloned_reinit() {
            Err(e) => return EnvChannel::write_error(e, stream),
            Ok(ctx) => ctx,
        };
        let graph = match check_ctx.graph_from_all_packages() {
            Err(e) => return EnvChannel::write_error(e, stream),
            Ok(g) => g,
        };

        let upstream_dir = check_ctx.minimal_file().dir_path().unwrap().to_path_buf();

        let mut checks_stream = match check::run_checks(
            if check_all || flag_packages {
                Some(upstream_dir.join("packages"))
            } else {
                None
            },
            if check_all || flag_stacks {
                Some(upstream_dir.join("stacks"))
            } else {
                None
            },
            check::CheckCtx::new(
                filter_names,
                vec![],
                fix,
                Some(std::sync::Arc::new(tokio::sync::RwLock::new(graph))),
                check_ctx.stdlib_dir().to_path_buf(),
                check_ctx.local_cache(),
                self.ot.clone(),
                self.daemon_id.clone(),
            ),
        ) {
            Err(e) => return EnvChannel::write_error(e.into(), stream),
            Ok(res_stream) => res_stream,
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        if let Err(e) = rt.block_on(async {
            while let Some((heading, result)) = checks_stream.next().await {
                let checks = result?;
                writeln!(stream, "msg:").ok();
                writeln!(stream, "msg:{}", heading).ok();
                for check in checks {
                    writeln!(stream, "msg:{}...{}", check.check, check.verdict).ok();
                    for err in check.err {
                        writeln!(stream, "msg:\t{}", err).ok();
                    }
                }
            }
            Ok::<(), check::Error>(())
        }) {
            writeln!(stream, "error: {}", e).ok();
        }
    }

    /// Implementation of `min patched-pkg <pkgname>`
    fn run_patched_pkg(&mut self, stream: &mut UnixStream, _rootfs: &Path, pkg_name: &str) {
        let mut build_ctx = match self.ctx.cloned_reinit() {
            Err(e) => return EnvChannel::write_error(e, stream),
            Ok(ctx) => ctx,
        };
        let graph = match build_ctx.graph_from_package_names([pkg_name]) {
            Err(e) => return EnvChannel::write_error(e, stream),
            Ok(g) => g,
        };

        let bsr = graph.top_levels[0];
        // NET-155: in a box, a patched build's spec is one the box can
        // change, so it runs in a build box on the box's own rules and looks
        // up nothing (NET-169), as the daemon's patched build does. With no
        // build boxes, as on the client, it stays the caller's own traffic.
        let spec_hash = graph.spec_hash(&bsr);
        let build_box = build_ctx.build_boxes().map(|boxes| {
            boxes.build_box(
                pkg_name,
                op::build_box::declared_packages(&graph, &bsr),
                &spec_hash,
                false,
            )
        });
        let build_boxes = build_ctx.build_boxes().cloned();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        if let Err(e) = rt.block_on(async {
            let run = op::BuildBoxRun::start(build_boxes, build_box.clone(), pkg_name, spec_hash);
            let remote_storage = build_ctx
                .remote_storage()
                .await
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            let remote_cache = if build_ctx.use_remote_cache() {
                // No flag to name: the in-sandbox `min` helper takes none, and
                // only a sandbox started by `mip --no-fetch run` has no_fetch
                // set (a daemon-launched task has no switch at all).
                Some(
                    build_ctx
                        .remote_cache(false, false)
                        .await
                        .map_err(|e| crate::remote_cache_setup_error(e, None))?,
                )
            } else {
                None
            };

            let output_base = build_ctx.builds_base_dir();
            std::fs::create_dir_all(&output_base).ok();

            let cache = build_ctx.local_cache();
            let (stdout_writer, stderr_writer) = StreamWriter::pair(stream);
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
                graph: &graph,
                exec_base: output_base,
                ot: self.ot.clone(),
                daemon_id: self.daemon_id.clone(),
            })
            .await;
            run.end().await;
            let res = res.map_err(|e| anyhow::anyhow!("{}", e))?;

            res.outputs
                .finalize(res.meta)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            Ok::<(), anyhow::Error>(())
        }) {
            writeln!(stream, "error: {:#}", e).ok();
            return;
        };
        writeln!(
            stream,
            "msg:Written to cache with hash {}",
            graph.spec_hash(&bsr).patched_slot().0
        )
        .ok();
    }

    /// Implementation of `min run <task>`
    fn run_task(&mut self, stream: &mut UnixStream, _rootfs: &Path, task_name: &str, args: &str) {
        let mut build_ctx = match self.ctx.cloned_reinit() {
            Err(e) => return EnvChannel::write_error(e, stream),
            Ok(ctx) => ctx,
        };

        // An `echo` task carries its whole output in its declaration, so it
        // needs no package graph or sandbox — service it straight from the
        // mfile. Only mfile-local tasks are matched here; a stack-provided
        // echo task falls through to the normal (sandboxed) path below.
        if let Some(task) = build_ctx.minimal_file().task(task_name)
            && task.action.as_echo().is_some()
        {
            let parsed_args = if task.args.is_empty() {
                None
            } else {
                match task.args.parse(args) {
                    Err(e) => {
                        for line in format!("{}", e.render().ansi()).lines() {
                            writeln!(stream, "msg:{}", line).ok();
                        }
                        writeln!(stream, "error: failed parsing arguments for task").ok();
                        return;
                    }
                    Ok(args) => Some(args),
                }
            };
            match crate::interpolate_task_strings(&task, parsed_args.as_ref()) {
                Err(e) => return EnvChannel::write_error(e, stream),
                // `msg:` framing matches how task stdout lines reach the client.
                Ok(t) => writeln!(stream, "msg:{}", t.action.as_echo().unwrap_or_default()).ok(),
            };
            return;
        }

        let graph = match build_ctx.graph_from_all_packages() {
            Err(e) => return EnvChannel::write_error(e, stream),
            Ok(g) => g,
        };
        let task = match build_ctx.task(graph, task_name) {
            Err(e) => return EnvChannel::write_error(e, stream),
            Ok(v) => v,
        };
        let (task, mut graph) = match task {
            None => {
                writeln!(stream, "error: no such task '{}'", task_name).ok();
                return;
            }
            Some((t, g)) => (t, g),
        };
        // The same `[patches]` gate `mip run <task>` applies, before the
        // task's patches reach `make_env` (inbox#1128): a nested `run` is
        // another way to run a project task by name, and without the gate a
        // task with no patches could run one that has them, past the policy.
        let task = match crate::gate_task_patches(&build_ctx, task_name, task) {
            Err(e) => return EnvChannel::write_error(e, stream),
            Ok(gated) => {
                if let Some(notice) = gated.ignored_notice(task_name) {
                    writeln!(stream, "msg:{notice}").ok();
                }
                gated.task
            }
        };
        let parsed_args = if !task.args.is_empty() {
            Some(match task.args.parse(args) {
                Err(e) => {
                    for line in format!("{}", e.render().ansi()).lines() {
                        writeln!(stream, "msg:{}", line).ok();
                    }
                    writeln!(stream, "error: failed parsing arguments for task").ok();
                    return;
                }
                Ok(args) => args,
            })
        } else {
            None
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let result: Result<(), Error> = rt.block_on(async {
            let mut env = build_ctx
                .make_env(
                    task_name,
                    &mut graph,
                    if task.inherit_cwd {
                        Some(std::env::current_dir().unwrap())
                    } else {
                        None
                    },
                    task.state_key.as_ref(),
                    Some(&task.patch),
                    Some(&task.vars),
                    task.packages.clone(),
                    // A nested `min task` inside a bound-dir sandbox: paths
                    // are mirrored one-for-one and `sandbox` gave this process
                    // the outer environment's `HOME`, so the ambient home is
                    // the outer home, which is the one `~/` meant all along.
                    PatchHome::Ambient,
                )
                .await?;

            let (interactive, invocations) =
                env.task_invocations(&task, parsed_args.as_ref()).await?;
            if interactive {
                return Err(Error::Other(anyhow::anyhow!(
                    "cannot run interactive tasks from within an environment"
                )));
            }

            let (stdout_writer, stderr_writer) = StreamWriter::pair(stream);
            env.run(invocations, Some(stdout_writer), Some(stderr_writer))
                .await
        });

        if let Err(e) = result {
            EnvChannel::write_error(e, stream)
        }
    }
}

impl sandbox::Channel for EnvChannel<'_> {
    fn handle(&mut self, stream: &mut UnixStream, line: &str, rootfs: &Path) {
        // handle, eg: echo 'add-ephemeral%mermaid-ascii' | socat -,ignoreeof UNIX-CONNECT:/run/minenv_sock

        let add_dep = match line.split_once("%") {
            Some(("add-session", pkgs)) => match self.parse_pkgs_line(pkgs) {
                Err(n) => {
                    writeln!(stream, "error: no such package '{}'", n).ok();
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream, rootfs);
                    None
                }
            },
            Some(("add-build", pkgs)) => match self.parse_pkgs_line(pkgs) {
                Err(n) => {
                    writeln!(stream, "error: no such package '{}'", n).ok();
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream, rootfs);
                    Some((AddDepMode::BuildPackages, pkgs))
                }
            },
            Some(("add-runtime", pkgs)) => match self.parse_pkgs_line(pkgs) {
                Err(n) => {
                    writeln!(stream, "error: no such package '{}'", n).ok();
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream, rootfs);
                    Some((AddDepMode::RuntimePackages, pkgs))
                }
            },
            Some(("add-task", pkgs)) => match self.parse_pkgs_line(pkgs) {
                Err(n) => {
                    writeln!(stream, "error: no such package '{}'", n).ok();
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream, rootfs);
                    Some((
                        AddDepMode::TaskPackages {
                            name: self.task_name.clone(),
                        },
                        pkgs,
                    ))
                }
            },
            Some(("search", term)) => {
                self.graph
                    .fuzzy_name_search(term, 8)
                    .iter()
                    .for_each(|(bsr, m)| {
                        let b = self.graph.get(bsr).unwrap();
                        let name = &b.name;
                        if name.ends_with(" (prebuilt)") {
                            return;
                        }

                        write!(stream, "msg: * {}", name).ok();
                        if let Some(v) = b.upstream_version() {
                            write!(stream, " (version {})", v).ok();
                        }
                        if !m.outputs.is_empty() {
                            write!(
                                stream,
                                " [provides {}]",
                                m.outputs.keys().cloned().collect::<Vec<_>>().join(",")
                            )
                            .ok();
                        }
                        writeln!(stream).ok();
                    });
                None
            }
            Some(("check", args)) => {
                self.run_check(stream, rootfs, args);

                None
            }
            Some(("patched-pkg", name)) => {
                self.run_patched_pkg(stream, rootfs, name);

                None
            }
            Some(("run", args)) => {
                let (name, rest) = match args.split_once(" ") {
                    Some(v) => v,
                    None => (args, ""),
                };
                self.run_task(stream, rootfs, name, rest);

                None
            }
            _ => {
                writeln!(stream, "error: unhandled input '{}'", line).ok();
                None
            }
        };

        if let Some((add_mode, pkgs)) = add_dep
            && let Err(e) = self.ctx.add_deps(
                self.graph,
                pkgs.into_iter().map(|a| a.1).collect::<Vec<_>>(),
                add_mode,
            )
        {
            writeln!(stream, "error: {}", e).ok();
        }
    }
}

/// How the sandbox's working directory is laid out.
///
/// The default mirrors host paths one-for-one ([`WdSetup::BoundDir`]): the
/// working directory is the host directory named by [`EnvArgs::cwd`], and
/// `~/`-rooted patch paths expand against [`EnvArgs::home`]. A session
/// instead owns its layout outright ([`WdSetup::Session`]): the working
/// directory is mounted at `/workbench` and the home at `/home`, so a task
/// run by the daemon sees the same paths the interactive session does rather
/// than the daemon's internal tree.
///
/// [`WdSetup`]: sandbox::config::WdSetup
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum WdLayout {
    /// Mirror host paths one-for-one; the working directory is [`EnvArgs::cwd`].
    #[default]
    BoundDir,
    /// Use the session layout: `working` at `/workbench`, `home` at `/home`.
    Session {
        /// The host directory mounted at `/home`.
        home: PathBuf,
        /// The host directory mounted at `/workbench`.
        working: PathBuf,
    },
}

/// Applies the working-directory layout to a fresh sandbox config.
///
/// [`WdLayout::BoundDir`] mirrors host paths one-for-one: the working
/// directory is `cwd` and `home` (when present) is the `$HOME` the sandbox
/// reports. [`WdLayout::Session`] owns its layout outright, mounting `home`
/// at `/home` and `working` at `/workbench`. The `fs_mappings` apply under
/// both layouts with their declared modes; under the session layout a mapping
/// whose host path lies inside `home` or `working` is retargeted to the same
/// place under `/home` or `/workbench` (see [`session_mapping`]).
fn apply_wd_layout(
    config: sandbox::config::Config,
    layout: &WdLayout,
    cwd: &Path,
    home: Option<&Path>,
    fs_mappings: Vec<common::FsMapping>,
) -> sandbox::config::Config {
    match layout {
        WdLayout::BoundDir => config
            .with_wd(cwd.to_path_buf(), false, fs_mappings)
            .with_home(home.map(Path::to_path_buf)),
        WdLayout::Session { home, working } => {
            let fs_mappings = fs_mappings
                .into_iter()
                .map(|m| session_mapping(m, home, working))
                .collect();
            config.with_session_dirs_mapped(home.clone(), working.clone(), fs_mappings)
        }
    }
}

/// Retargets one file mapping for the session layout.
///
/// The session home is mounted at `/home` and the working directory at
/// `/workbench`, so a mapping whose host path is inside either one lands at
/// the matching path under that mount; the more specific of the two wins
/// when one directory is nested in the other. Any other mapping keeps the
/// sandbox path it already had.
fn session_mapping(mut m: common::FsMapping, home: &Path, working: &Path) -> common::FsMapping {
    if m.sandbox_path.is_some() {
        return m;
    }
    let mut bases = [
        (home, sandbox::SESSION_HOME),
        (working, sandbox::SESSION_DEFAULT_WD),
    ];
    bases.sort_by_key(|(base, _)| std::cmp::Reverse(base.as_os_str().len()));
    let host = Path::new(&m.host_path);
    if let Some((rel, mount)) = bases
        .iter()
        .find_map(|(base, mount)| Some((host.strip_prefix(base).ok()?, *mount)))
    {
        m.sandbox_path = Some(if rel.as_os_str().is_empty() {
            format!("/{mount}")
        } else {
            format!("/{mount}/{}", rel.display())
        });
    }
    m
}

/// The arguments used to construct a runtime environment.
pub struct EnvArgs<'a> {
    /// A symbolic name for the environment. For tasks, this is the task name.
    pub name: &'a str,
    /// The exhaustive set of packages needed in the environment, aka transitive dependencies.
    pub transitives: HashMap<BuildSpecRef, TransitivesDep>,

    /// The path to the directory which will back /state.
    pub state_base_dir: PathBuf,
    /// The working directory to map.
    pub cwd: PathBuf,
    /// How the working directory is laid out; see [`WdLayout`].
    pub wd_layout: WdLayout,
    /// Any additional pinhole bind mounts / file mappings.
    pub patches: Option<&'a EnvPatches>,
    /// The home directory `~/`-rooted patch paths expand against, and that
    /// the sandbox reports as `$HOME`.
    pub home: PatchHome,

    /// Environment variables to set.
    pub env_vars: Option<&'a BTreeMap<String, EnvVarValue>>,
    /// The hostname to set, if any.
    pub hostname: Option<String>,

    /// The sandbox's network provider. Decides the namespace, the tap and the
    /// resolver the sandbox gets, and does any post-spawn wiring; see
    /// [`sandbox::Network`].
    pub network: std::sync::Arc<dyn sandbox::Network>,
    /// The classifier leaf of the box the environment runs for, if any. A
    /// task of a host-address box runs in its box's leaf, so the box's
    /// egress verdict decides the task's connections. `None` runs the
    /// sandbox as its caller's own traffic.
    pub classifier_leaf: Option<sandbox::config::ClassifierLeaf>,
    /// The id slot of the environment's boxes under the box launcher, if
    /// its daemon gave it one.
    pub id_slot: Option<sandbox::config::IdSlot>,
    /// The operation tracker to use downstream, if applicable.
    pub ot: Option<OpTracker>,
}

/// Places the sandbox `config` in `leaf`, the classifier leaf of the box a
/// task runs for. The sandbox's pre-exec closure joins every invocation to
/// the leaf, so the task gets its box's egress. No leaf leaves `config` as
/// it is.
pub(crate) fn place_in_classifier_leaf(
    config: sandbox::config::Config,
    leaf: Option<sandbox::config::ClassifierLeaf>,
) -> sandbox::config::Config {
    match leaf {
        Some(leaf) => config.with_classifier_leaf(leaf),
        None => config,
    }
}

/// Returns a clone of `task` with every action string interpolated against
/// the task's parameters — `task_packages` plus any `parsed_args` — so that
/// `%{name}`-style placeholders are resolved.
///
/// Argument values are data, never code, so how a value reaches the
/// program depends on the action:
///
/// - An `exec` single string is split into argv words first, with every
///   string value standing in as an opaque token, and each value then fills
///   in the one word its reference sits in. The result is a list-form
///   `exec`: no shell runs, and a value never adds, removes or splits a
///   word, whatever it holds and however the reference is quoted.
/// - A `bash` script never has a value spliced into it: a string reference
///   expands to the shell variable `${MIN_ARG_<NAME>}`, and the value is
///   bound in the action's environment by [`task_arg_env`].
/// - `echo`, list-form `exec` and `cmdcmd` actions take values verbatim;
///   their runners start no shell.
///
/// Numbers, booleans and enum values keep their real values in every
/// action: number and boolean text cannot carry shell syntax, and an enum
/// value is one of the author's own permitted values. Only string values
/// stand in as a token or a variable reference while the Nickel expression
/// evaluates, so an expression that compares, measures or parses a string
/// argument does not see its value.
///
/// Shared by the invocation path ([`Env::task_invocations`]) and the
/// sandbox-free `echo` short-circuits, so an echoed string is interpolated
/// the same way an `exec`/`bash` action would be.
pub fn interpolate_task_strings(
    task: &mfile::Task,
    parsed_args: Option<&args::ArgsSet>,
) -> Result<mfile::Task, Error> {
    let mut args = parsed_args
        .map(|args| args.iter().collect::<Vec<_>>())
        .unwrap_or_default();
    // By name, so a refusal names two clashing arguments in one order.
    args.sort_by(|a, b| a.0.cmp(b.0));
    match &task.action {
        mfile::TaskAction::Exec(mfile::StrOrList::Single(template)) => {
            if template.contains([SENTINEL_OPEN, SENTINEL_CLOSE]) {
                return Err(Error::Other(anyhow::anyhow!(
                    "exec string contains a reserved character (U+E000 or U+E001): {template}"
                )));
            }
            let mut values = Vec::new();
            let bound: Vec<_> = args
                .into_iter()
                .map(|(k, v)| (k.as_str(), sentinel_arg(v, &mut values)))
                .collect();
            let var_ctx = task_var_ctx(task, bound);
            let interpolated = eval_task_string(&var_ctx, template).map_err(Error::Other)?;
            let argv = shlex::Shlex::new(interpolated.trim())
                .map(|word| fill_sentinels(&word, &values))
                .collect();
            Ok(mfile::Task {
                action: mfile::TaskAction::Exec(mfile::StrOrList::Multiple(argv)),
                ..task.clone()
            })
        }
        mfile::TaskAction::Bash(_) => {
            // Checked here as well as where the environment is built, so a
            // colliding pair fails before anything runs.
            check_arg_env_names(&args).map_err(Error::Other)?;
            let bound: Vec<_> = args
                .into_iter()
                .map(|(k, v)| (k.as_str(), env_reference_arg(k, v)))
                .collect();
            let var_ctx = task_var_ctx(task, bound);
            task.map_exec_strings(|s| eval_task_string(&var_ctx, s))
        }
        _ => {
            let bound: Vec<_> = args
                .into_iter()
                .map(|(k, v)| (k.as_str(), v.clone()))
                .collect();
            let var_ctx = task_var_ctx(task, bound);
            task.map_exec_strings(|s| eval_task_string(&var_ctx, s))
        }
    }
    .map_err(Error::Other)
}

/// The environment a `bash` action's argument references read: one
/// variable per argument, holding its value as data.
///
/// A scalar or enum argument `name` binds `MIN_ARG_<NAME>`, where `<NAME>`
/// is the argument name uppercased with every character outside `A-Z`/`0-9`
/// replaced by `_`. An array argument binds `MIN_ARG_<NAME>_COUNT` to its
/// length and `MIN_ARG_<NAME>_<i>` to element `i`, counting from 0. Two
/// arguments that would bind the same variable are refused.
pub fn task_arg_env(
    parsed_args: Option<&args::ArgsSet>,
) -> Result<BTreeMap<String, String>, Error> {
    let mut args = parsed_args
        .map(|args| args.iter().collect::<Vec<_>>())
        .unwrap_or_default();
    // By name, so a refusal names two clashing arguments in one order.
    args.sort_by(|a, b| a.0.cmp(b.0));
    check_arg_env_names(&args).map_err(Error::Other)?;
    let mut env = BTreeMap::new();
    for (name, arg) in args {
        let var = arg_env_name(name);
        match arg {
            args::Arg::Scalar(s) => {
                env.insert(var, scalar_text(s));
            }
            args::Arg::Enum(s) => {
                env.insert(var, s.clone());
            }
            args::Arg::Array(items) => {
                env.insert(format!("{var}_COUNT"), items.len().to_string());
                for (i, item) in items.iter().enumerate() {
                    env.insert(format!("{var}_{i}"), scalar_text(item));
                }
            }
        }
    }
    Ok(env)
}

/// The command a task runs: its argv, program first, and the variables set
/// on that process only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunCommand {
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
}

impl RunCommand {
    fn into_invocation(self) -> Invocation {
        let mut argv = self.argv.into_iter();
        Invocation {
            executable: argv.next().unwrap_or_default(),
            args: argv.collect(),
            envs: self.env.into_iter().collect(),
        }
    }
}

/// Why [`task_run_command`] has no command for a task.
#[derive(Debug)]
pub enum RunCommandError {
    /// The arguments do not match the task's `args` schema. Both fields hold
    /// the same lines, without and with terminal styling.
    Usage { plain: String, ansi: String },
    /// The action's program is empty.
    NoCommand,
    /// The action is `cmdcmd`, whose commands are known only once its
    /// meta-command has run.
    Steps,
    /// The action's strings do not evaluate, or its argument variables
    /// collide.
    Other(Error),
}

/// Resolves the command `task` runs for the words `args`, without a sandbox.
///
/// The words are parsed only when the task declares an `args` schema;
/// otherwise they are ignored. `verb` and `name` name the command in a usage
/// error, as `<verb> <name>`.
pub fn task_run_command(
    task: &mfile::Task,
    verb: &str,
    name: &str,
    args: &[String],
) -> Result<RunCommand, RunCommandError> {
    let parsed = if task.args.is_empty() {
        None
    } else {
        let parsed = task
            .args
            .parse_argv_named(&format!("{verb} {name}"), args)
            .map_err(|e| {
                let rendered = e.render();
                RunCommandError::Usage {
                    plain: with_args_refusal(&rendered.to_string()),
                    ansi: with_args_refusal(&rendered.ansi().to_string()),
                }
            })?;
        Some(parsed)
    };
    match run_command_parsed(task, parsed.as_ref()).map_err(RunCommandError::Other)? {
        None => Err(RunCommandError::Steps),
        Some(command)
            if command
                .argv
                .first()
                .is_none_or(|program| program.is_empty()) =>
        {
            Err(RunCommandError::NoCommand)
        }
        Some(command) => Ok(command),
    }
}

fn with_args_refusal(rendered: &str) -> String {
    let mut lines: Vec<&str> = rendered.lines().collect();
    lines.push("error: failed parsing arguments for task");
    lines.join("\n")
}

/// The interpolated argv of `task`, with a `bash` action's argument
/// variables. `None` for `cmdcmd`. An empty program is returned as is.
fn run_command_parsed(
    task: &mfile::Task,
    parsed_args: Option<&args::ArgsSet>,
) -> Result<Option<RunCommand>, Error> {
    let mapped = interpolate_task_strings(task, parsed_args)?;
    let Some((program, args)) = mapped.exec_and_args() else {
        return Ok(None);
    };
    // A `bash` script reads its arguments from these variables; see
    // [`interpolate_task_strings`].
    let env = if matches!(task.action, mfile::TaskAction::Bash(_)) {
        task_arg_env(parsed_args)?
    } else {
        BTreeMap::new()
    };
    let mut argv = vec![program];
    argv.extend(args);
    Ok(Some(RunCommand { argv, env }))
}

/// The variable a `bash` action binds argument `name` to; see
/// [`task_arg_env`].
fn arg_env_name(name: &str) -> String {
    let upper: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("MIN_ARG_{upper}")
}

/// Refuses two arguments that would bind the same variable (`a-b` and
/// `a_b`, or array `a` and scalar `a_0`).
fn check_arg_env_names(args: &[(&String, &args::Arg)]) -> Result<(), anyhow::Error> {
    let mut owners: BTreeMap<String, &str> = BTreeMap::new();
    for (name, arg) in args {
        let var = arg_env_name(name);
        let vars = match arg {
            args::Arg::Array(items) => std::iter::once(format!("{var}_COUNT"))
                .chain((0..items.len()).map(|i| format!("{var}_{i}")))
                .collect(),
            _ => vec![var],
        };
        for v in vars {
            if let Some(other) = owners.insert(v.clone(), name.as_str()) {
                anyhow::bail!(
                    "task arguments `{other}` and `{name}` both bind the environment \
                     variable `{v}`; rename one of them"
                );
            }
        }
    }
    Ok(())
}

/// The text a scalar value takes in an environment variable.
fn scalar_text(s: &args::ScalarArg) -> String {
    match s {
        args::ScalarArg::String(s) => s.clone(),
        args::ScalarArg::Number(n) => n.to_string(),
        args::ScalarArg::Boolean(b) => b.to_string(),
    }
}

/// Binds a `bash` argument for Nickel: each string becomes a reference to
/// the variable [`task_arg_env`] holds it in, so the script carries the
/// reference and never the value. An enum value is bound as it is.
fn env_reference_arg(name: &str, arg: &args::Arg) -> args::Arg {
    let var = arg_env_name(name);
    let reference = |v: String| args::ScalarArg::String(format!("${{{v}}}"));
    match arg {
        args::Arg::Scalar(args::ScalarArg::String(_)) => args::Arg::Scalar(reference(var)),
        // Validated against the author's permitted set, so author text.
        args::Arg::Enum(_) => arg.clone(),
        args::Arg::Scalar(other) => args::Arg::Scalar(other.clone()),
        args::Arg::Array(items) => args::Arg::Array(
            items
                .iter()
                .enumerate()
                .map(|(i, item)| match item {
                    args::ScalarArg::String(_) => reference(format!("{var}_{i}")),
                    other => other.clone(),
                })
                .collect(),
        ),
    }
}

/// Open and close the token a string value stands in as while an `exec`
/// string is split into words. Private-use characters: shlex treats them
/// as ordinary word characters, and an author has no reason to type them.
const SENTINEL_OPEN: char = '\u{E000}';
const SENTINEL_CLOSE: char = '\u{E001}';

/// Binds an `exec` argument for Nickel: each string becomes an opaque
/// token naming its slot in `values`, which [`fill_sentinels`] swaps back
/// once the words are split. An enum value is bound as it is.
fn sentinel_arg(arg: &args::Arg, values: &mut Vec<String>) -> args::Arg {
    let mut token = |v: &str| {
        values.push(v.to_string());
        format!("{SENTINEL_OPEN}{}{SENTINEL_CLOSE}", values.len() - 1)
    };
    match arg {
        args::Arg::Scalar(args::ScalarArg::String(s)) => {
            args::Arg::Scalar(args::ScalarArg::String(token(s)))
        }
        // Validated against the author's permitted set, so author text.
        args::Arg::Enum(_) => arg.clone(),
        args::Arg::Scalar(other) => args::Arg::Scalar(other.clone()),
        args::Arg::Array(items) => args::Arg::Array(
            items
                .iter()
                .map(|item| match item {
                    args::ScalarArg::String(s) => args::ScalarArg::String(token(s)),
                    other => other.clone(),
                })
                .collect(),
        ),
    }
}

/// Replaces each token [`sentinel_arg`] made in one split word with the
/// value it stands for. Text that is not a whole token stays as it is.
fn fill_sentinels(word: &str, values: &[String]) -> String {
    let mut out = String::with_capacity(word.len());
    let mut rest = word;
    while let Some(start) = rest.find(SENTINEL_OPEN) {
        out.push_str(&rest[..start]);
        let after = &rest[start + SENTINEL_OPEN.len_utf8()..];
        let filled = after.find(SENTINEL_CLOSE).and_then(|end| {
            let value = values.get(after[..end].parse::<usize>().ok()?)?;
            Some((value, end))
        });
        match filled {
            Some((value, end)) => {
                out.push_str(value);
                rest = &after[end + SENTINEL_CLOSE.len_utf8()..];
            }
            None => {
                out.push(SENTINEL_OPEN);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// The Nickel context a task's strings evaluate in: `task_packages` plus
/// the arguments as `bound`.
fn task_var_ctx(task: &mfile::Task, bound: Vec<(&str, args::Arg)>) -> common::ncl_eval::VarCtx {
    let base = (
        "task_packages",
        args::Arg::Array(
            task.packages
                .iter()
                .map(|s| args::ScalarArg::String(s.clone()))
                .collect(),
        ),
    );
    common::ncl_eval::VarCtx::from_iter(std::iter::once(base).chain(bound))
}

/// Evaluates one task string, pointing a failed `%{` at its escape.
fn eval_task_string(var_ctx: &common::ncl_eval::VarCtx, s: &str) -> Result<String, anyhow::Error> {
    var_ctx.eval_string(s).map_err(|_| {
        if s.contains("%{") {
            anyhow::anyhow!(
                "nickel eval failed for string: {s}\n\
                 note: command strings are Nickel-evaluated, so `%{{` opens an \
                 interpolation even when the task defines no matching arg; to keep a \
                 literal `%{{` (as in curl's `-w \"%{{http_code}}\"`), escape it as \
                 `%{{\"%\"}}{{http_code}}` — see docs/reference/tasks.md"
            )
        } else {
            anyhow::anyhow!("nickel eval failed for string: {s}")
        }
    })
}

/// Names whoever put a patch path into the environment: the package that
/// declared it, or — for a path that arrived through the task's own `patch`
/// table rather than a package attribute — the task itself.
fn declared_by(packages: &BTreeMap<String, String>, declared: &str, task: &str) -> String {
    match packages.get(declared) {
        Some(p) => format!("package `{p}`"),
        None => format!("task `{task}`"),
    }
}

/// The mappings in `patch`, the packages' own set, each with the package
/// that declared it, directory entries first, for a context's gate
/// ([`crate::TaskPatchGate::gate_package_mappings`]).
fn package_mappings<'a>(
    patch: &'a EnvPatches,
    packages: &'a BTreeMap<String, String>,
) -> Vec<crate::PackageMapping<'a>> {
    let dirs = patch.dir.keys().map(|key| (key, false));
    let files = patch.file.keys().map(|key| (key, true));
    dirs.chain(files)
        .map(|(key, is_file)| crate::PackageMapping {
            declared: key.as_str(),
            is_file,
            package: packages.get(key).map_or("", String::as_str),
        })
        .collect()
}

/// Refuses a session environment whose patch set, the packages' mappings
/// with the task's own entries over them, declares an entry that is not
/// under `~/`, naming the entry and who declared it.
///
/// The packages and the task come from the project in the box's working
/// tree, which anything in the box can edit. A path under `~/` expands
/// against the session's home and stays in the box; any other names a path
/// on the machine the daemon runs on. The task's own entries are refused the
/// same way before they get here (inbox#602); this holds the packages'
/// mappings to the same rule. Directory entries come first, each kind in
/// declaration-key order, so the same entry is named on every run.
fn refuse_session_patches_outside_home(
    patch: &EnvPatches,
    packages: &BTreeMap<String, String>,
    task: &str,
) -> Result<(), Error> {
    let dirs = patch.dir.keys().map(|key| (key.as_str(), "directory"));
    let files = patch.file.keys().map(|key| (key.as_str(), "file"));
    let Some((entry, kind)) = dirs.chain(files).find(|(key, _)| !key.starts_with("~/")) else {
        return Ok(());
    };
    let by = declared_by(packages, entry, task);
    tracing::warn!(task, patch = entry, %by, "refusing a patch outside the session home");
    Err(Error::Other(anyhow::anyhow!(
        "refused task '{task}': {by} maps in the {kind} `{entry}`, which is not under `~/`, the \
         session's home, and in a session a patch may name only paths there",
        task = task.escape_debug(),
        entry = entry.escape_debug(),
    )))
}

/// A patch path in the session home that passes through a symbolic link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SymlinkedPatch {
    /// The link, relative to the home: the patch path itself or a parent.
    pub(crate) link: PathBuf,
    /// Where the link points, when it could be read.
    pub(crate) target: Option<PathBuf>,
}

/// Why a patch path in the session home is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnsafePatch {
    /// The path has a `..` component.
    ParentDir,
    /// The path passes through a symbolic link.
    Symlink(SymlinkedPatch),
}

/// Finds why the patch at `path` cannot be mounted from the session `home`,
/// or `None` when nothing on it is unsafe.
///
/// A path with a `..` component is refused wherever it points. The link walk
/// in [`find_symlinked_patch`] checks the path as written and stops at the
/// first missing component, while the sandbox creates that component and the
/// kernel then resolves the `..` after it, and any link beyond, itself.
pub(crate) fn find_unsafe_patch(home: &Path, path: &Path) -> std::io::Result<Option<UnsafePatch>> {
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Ok(Some(UnsafePatch::ParentDir));
    }
    Ok(find_symlinked_patch(home, path)?.map(UnsafePatch::Symlink))
}

/// Finds the first symbolic link on `path` below `home`, walking one
/// component at a time without following any link (inbox#1129). `path` has
/// no `..` component; [`find_unsafe_patch`] refuses one first.
///
/// The rule is no links at all, not no escapes: a link that stays inside the
/// home is refused too, because the sandbox resolves the mount point through
/// it against a different root than the bind source. A path outside `home`
/// is not the box's to change and is not checked. The walk stops at the first
/// component that does not exist: a read-write patch creates the rest, and
/// nothing below a missing directory can be a link yet. It stops too at a
/// component below a regular file, which cannot be a link either; the sandbox
/// then fails that patch with an error that names who declared it.
///
/// The check runs before the sandbox mounts, so it catches a link that is in
/// place when the task is set up, and not one that the box makes between this
/// walk and the mount.
pub(crate) fn find_symlinked_patch(
    home: &Path,
    path: &Path,
) -> std::io::Result<Option<SymlinkedPatch>> {
    let Ok(rel) = path.strip_prefix(home) else {
        return Ok(None);
    };
    let mut at = home.to_path_buf();
    let mut link = PathBuf::new();
    for component in rel.components() {
        at.push(component);
        link.push(component);
        match std::fs::symlink_metadata(&at) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Ok(Some(SymlinkedPatch {
                    link,
                    target: std::fs::read_link(&at).ok(),
                }));
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                break;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// The refusal for a patch through a symbolic link: the patch as declared,
/// who declared it, the link and its target, and the one way out. The box
/// chose the target, so its control characters are escaped.
pub(crate) fn symlinked_patch_refusal(found: &SymlinkedPatch, declared: &str, by: &str) -> String {
    let link = found.link.display();
    let target = found
        .target
        .as_ref()
        .map(|t| format!(" to `{}`", printable(&t.to_string_lossy())))
        .unwrap_or_default();
    format!(
        "refused the patch `{declared}` from {by}: `~/{link}` in the session's home is a \
         symbolic link{target}. A patch is never mounted through a symbolic link. Replace \
         `~/{link}` in the session with a real directory or file."
    )
}

/// The refusal for a patch path with a `..` component: the patch as
/// declared, who declared it, and the one way out.
pub(crate) fn parent_dir_patch_refusal(declared: &str, by: &str) -> String {
    format!(
        "refused the patch `{declared}` from {by}: the path contains `..`. A patch path \
         cannot contain `..`. Declare the patch without `..`."
    )
}

/// `text` with each control character escaped (`\n`, `\u{1b}`), so a link
/// target the box chose cannot move the cursor or fake a line in the error.
fn printable(text: &str) -> std::borrow::Cow<'_, str> {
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

/// Refuses the first patch whose path in the session home has a `..`
/// component or passes through a symbolic link, naming the patch as it was
/// declared (inbox#1129).
fn refuse_unsafe_patches(
    home: &Path,
    fs_mappings: &[common::FsMapping],
    declarations: &BTreeMap<String, Vec<DeclaredMapping<'_>>>,
    packages: &BTreeMap<String, String>,
    task: &str,
) -> Result<(), Error> {
    for mapping in fs_mappings {
        let path = Path::new(&mapping.host_path);
        let found = find_unsafe_patch(home, path).map_err(|e| {
            Error::IO(
                "checking a patch path for symbolic links",
                path.to_path_buf(),
                e,
            )
        })?;
        let Some(found) = found else { continue };
        let declared = declarations
            .get(&mapping.host_path)
            .and_then(|d| d.first())
            .map_or(mapping.host_path.as_str(), |d| d.declared.as_str());
        let by = declared_by(packages, declared, task);
        let refusal = match &found {
            UnsafePatch::ParentDir => {
                tracing::warn!(task, patch = declared, "refusing a patch path with `..`");
                parent_dir_patch_refusal(declared, &by)
            }
            UnsafePatch::Symlink(link) => {
                tracing::warn!(
                    task,
                    patch = declared,
                    link = %link.link.display(),
                    "refusing a patch through a symbolic link in the session home"
                );
                symlinked_patch_refusal(link, declared, &by)
            }
        };
        return Err(Error::Other(anyhow::anyhow!("{refusal}")));
    }
    Ok(())
}

/// One declared patch entry that shares an expanded host path with
/// possibly other entries. A directory mapping and a file mapping can
/// expand to the same path — `Config::validate` processes directories
/// first, so a missing read-write directory is created there and a
/// later file mapping at the same path then fails as "directory mapped
/// as a file". Carrying `is_file`/`read_only` alongside the declaration
/// lets [`attribute_fs_mapping_error`] pick the entry that actually
/// caused a given failure instead of an arbitrary one sharing its path.
struct DeclaredMapping<'a> {
    declared: &'a String,
    is_file: bool,
    read_only: bool,
}

/// Expanded path → the declaration(s) of `patch` behind it, with `~/`
/// expanded against `home`. A declaration that does not expand is left out.
fn patch_declarations<'a>(
    patch: &'a EnvPatches,
    home: Option<&Path>,
) -> BTreeMap<String, Vec<DeclaredMapping<'a>>> {
    patch
        .dir
        .iter()
        .map(|(declared, setting)| (declared, false, setting))
        .chain(
            patch
                .file
                .iter()
                .map(|(declared, setting)| (declared, true, setting)),
        )
        .filter_map(|(declared, is_file, setting)| {
            Some((
                EnvPatches::expand_home(declared, home).ok()?,
                DeclaredMapping {
                    declared,
                    is_file,
                    read_only: matches!(setting, mfile::PatchSetting::ReadOnly),
                },
            ))
        })
        .fold(BTreeMap::new(), |mut declarations, (expanded, mapping)| {
            declarations.entry(expanded).or_default().push(mapping);
            declarations
        })
}

/// The mappings of task `task`'s own `patch` table for a box in the session
/// layout, as [`Env::build`] mounts them for a task it runs there: `~/`
/// expands against the box's `home`, and a mapping inside `home` or
/// `working` lands at the matching path under `/home` or `/workbench`. A
/// patch path with a `..` component or through a symbolic link in the home
/// is refused, as there.
///
/// # Errors
///
/// A path that does not expand, or one that is refused, named as declared.
pub fn session_patch_mappings(
    task: &str,
    patch: &EnvPatches,
    home: &Path,
    working: &Path,
) -> Result<Vec<common::FsMapping>, Error> {
    let none = BTreeMap::new();
    let fs_mappings = patch.to_fs_mappings(Some(home)).map_err(|e| {
        Error::Other(anyhow::anyhow!(
            "{e} (declared by {})",
            declared_by(&none, &e.declared, task)
        ))
    })?;
    let declarations = patch_declarations(patch, Some(home));
    refuse_unsafe_patches(home, &fs_mappings, &declarations, &none, task)?;
    Ok(fs_mappings
        .into_iter()
        .map(|m| session_mapping(m, home, working))
        .collect())
}

/// Attributes a sandbox build failure `e` to the entry of task `task`'s own
/// `patch` table behind it, as [`Env::build`] does: a missing read-only
/// source names the entry as declared. `None` when no entry is behind it.
pub fn session_patch_error(
    e: &sandbox::Error,
    task: &str,
    patch: &EnvPatches,
    home: &Path,
) -> Option<Error> {
    let declarations = patch_declarations(patch, Some(home));
    attribute_fs_mapping_error(e, &declarations, &BTreeMap::new(), task)
}

/// Attributes a sandbox fs-mapping failure to the declaration behind the
/// expanded path it names, so "create mapped file /.claude.json: EROFS" on
/// its own sends nobody anywhere useful (#1204). A read-only mapping is never
/// created, so a missing source surfaces as `"fs mapping"` and gets a distinct
/// message; creation failures keep the existing wording.
///
/// When several declarations expand to the same path, the match is narrowed
/// by mirroring the check in `Config::validate` that produced `op`, falling
/// back to the first declaration when nothing narrows it (the common case:
/// exactly one declaration at that path).
fn attribute_fs_mapping_error(
    e: &sandbox::Error,
    declarations: &BTreeMap<String, Vec<DeclaredMapping<'_>>>,
    fs_mapping_packages: &BTreeMap<String, String>,
    task: &str,
) -> Option<Error> {
    let sandbox::Error::IO(op, path, io_err) = e else {
        return None;
    };
    let candidates = path.to_str().and_then(|p| declarations.get(p))?;
    let declared = match *op {
        // A read-only mapping is never created, so a missing source is
        // always the read-only side of a collision.
        "fs mapping" => candidates.iter().find(|c| c.read_only),
        "create mapped file" => candidates.iter().find(|c| c.is_file && !c.read_only),
        "create mapped dir" => candidates.iter().find(|c| !c.is_file && !c.read_only),
        // "directory mapped as a file": the failing side is whichever
        // declaration named this path as a file.
        "stat fs mapping" if io_err.kind() == std::io::ErrorKind::AlreadyExists => {
            candidates.iter().find(|c| c.is_file)
        }
        _ => None,
    }
    .or_else(|| candidates.first())?
    .declared;
    let by = declared_by(fs_mapping_packages, declared, task);
    let msg = match *op {
        "fs mapping" => {
            format!("{e}; read-only patch source `{declared}` does not exist (declared by {by})")
        }
        _ => format!("{e}; mapped in by {by}, which declares it as `{declared}`"),
    };
    Some(Error::Other(anyhow::anyhow!(msg)))
}

/// The home directory this environment's `~/`-rooted patch paths expand
/// against, and that its sandbox reports as `$HOME`.
///
/// A patch path such as `~/.claude.json` has to name a real directory on the
/// filesystem the sandbox is assembled on. Reading the *ambient* home is
/// right in exactly one of the two situations this type distinguishes, so the
/// choice is made at the call site rather than silently deep in the
/// conversion: `minimald` is pid 1 inside the guest with `HOME=/`, and
/// expanding against that put package-declared files at the root of a
/// read-only rootfs, failing with `EROFS` (#1204).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PatchHome {
    /// The home of the process building the environment (`$HOME`).
    ///
    /// The right answer for `mip` run by a developer: the sandbox mirrors
    /// host paths one-for-one (`WdSetup::BoundDir`), so the home a package
    /// means by `~` *is* the invoking user's, and `sandbox` synthesizes the
    /// same home into the sandbox's passwd. An unset `HOME` leaves no home at
    /// all, which is an error for a `~/`-rooted mapping and fine for anything
    /// else.
    #[default]
    Ambient,
    /// The home directory of the `minimald` session this environment belongs
    /// to, in the daemon's filesystem view.
    ///
    /// [`Daemon`]-realm because that is the filesystem the daemon assembles
    /// the sandbox on, and because it is the realm the session already tracks
    /// its home in (`BoxPaths::home`, `minimald::env::EnvArgs::home`) —
    /// so it arrives here without a conversion that could launder the realm.
    ///
    /// [`Daemon`]: paths::Daemon
    Session(paths::DaemonAbsPath),
}

impl PatchHome {
    /// The directory to expand `~/` against, or `None` when there is no home
    /// to be had (an [`Ambient`](Self::Ambient) home with `HOME` unset).
    #[must_use]
    pub fn resolve(&self) -> Option<PathBuf> {
        match self {
            Self::Ambient => std::env::home_dir(),
            Self::Session(home) => Some(home.as_utf8_path().as_std_path().to_path_buf()),
        }
    }
}

/// A successfully-configured runtime environment.
pub struct Env<'a> {
    sandbox: sandbox::Sandbox<EnvChannel<'a>>,
    temp_dirs: Vec<TempDir>,
}

impl<'a> Env<'a> {
    /// Builds a runtime environment from the given parameters.
    ///
    /// This collects the wiring needed by packages (fs mappings, DNS, env vars),
    /// merges any caller-supplied patches and env vars, then constructs and
    /// returns the sandbox.
    pub async fn build(
        ctx: &'a mut Context,
        graph: &'a mut Graph,
        args: EnvArgs<'a>,
    ) -> Result<Self, Error> {
        let base_dir = ctx.daemon.config.task_base_dir();

        let SetupForPackages {
            fs_mappings: mut patch,
            fs_mapping_packages,
            state_dirs,
            env_vars: mut pkg_env_vars,
            ..
        } = SetupForPackages::build(graph, args.transitives.keys())
            .map_err(|e| Error::IO("package setup", "".into(), e))?;

        // An ambient `~/` is the home of the process building the
        // environment. Its context's gate judges the packages' own mappings
        // before the task's entries are merged over them: on a context the
        // daemon builds, that home is the daemon's, not the box's.
        if matches!(args.home, PatchHome::Ambient)
            && let TaskPatchPolicy::Gated(gate) = ctx.daemon.config.task_patch_policy()
        {
            let mappings = package_mappings(&patch, &fs_mapping_packages);
            if !mappings.is_empty() {
                gate.gate_package_mappings(args.name, &mappings)?;
            }
        }
        if let Some(p) = args.patches {
            patch.union(p);
        }
        if matches!(args.home, PatchHome::Session(_)) {
            refuse_session_patches_outside_home(&patch, &fs_mapping_packages, args.name)?;
        }
        if let Some(vars) = args.env_vars {
            pkg_env_vars.extend(
                vars.iter()
                    .map(|(k, v)| match v {
                        EnvVarValue::Value(v) => Ok::<_, Error>((k.clone(), v.clone())),
                        EnvVarValue::Inherit => Ok((
                            k.clone(),
                            std::env::var(k).map_err(|e| {
                                Error::Other(anyhow::anyhow!(
                                    "inheriting environment variable '{}': {}",
                                    k,
                                    e
                                ))
                            })?,
                        )),
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }

        // `~/`-rooted patch paths expand against the home the caller named
        // (see [`PatchHome`]), and the same home goes on to the sandbox as
        // `$HOME` so a mapped-in `~/.claude.json` lands where the process
        // will look for it. A home that can't hold the file — notably `/`,
        // which is what `minimald` sees as pid 1 in the guest with no session
        // to borrow a home from — is refused with the package named, rather
        // than landing the file at the root of a read-only rootfs (#1204).
        let home = args.home.resolve();
        let fs_mappings = patch.to_fs_mappings(home.as_deref()).map_err(|e| {
            Error::Other(anyhow::anyhow!(
                "{e} (declared by {})",
                declared_by(&fs_mapping_packages, &e.declared, args.name)
            ))
        })?;
        // Expanded path → the declaration(s) behind it. `sandbox` only ever
        // sees the expanded form, so its fs-mapping failures name a path
        // nobody wrote down; this puts the `~/`-rooted declaration back
        // into the message. A path can carry more than one declaration (a
        // dir mapping and a file mapping can expand to the same path), so
        // every declaration at a path is kept, for
        // [`attribute_fs_mapping_error`] to pick among. Built from the
        // merged patch set so the task's own `patch` table is covered
        // alongside package-declared mappings.
        let declarations = patch_declarations(&patch, home.as_deref());

        // A box owns its home, so code it runs can turn any path there into a
        // symbolic link. The sandbox follows such a link for the bind source
        // and resolves the mount point through it as well, so a patch through
        // a link is mounted somewhere other than where it was declared, or the
        // task fails to start with nothing said (inbox#1129). A `..` in a
        // patch path is refused too, since the walk cannot see past it. Only a
        // session home is the box's; an ambient home is the invoking user's own.
        if matches!(args.home, PatchHome::Session(_))
            && let Some(home) = home.as_deref()
        {
            refuse_unsafe_patches(
                home,
                &fs_mappings,
                &declarations,
                &fs_mapping_packages,
                args.name,
            )?;
        }

        let mut config = apply_wd_layout(
            sandbox::config::Config::new(args.name),
            &args.wd_layout,
            &args.cwd,
            home.as_deref(),
            fs_mappings,
        );
        config = config
            .with_rootfs(
                args.transitives
                    .keys()
                    .map(|bsr| ctx.daemon.cache.read_dir(&graph.spec_hash(bsr)))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| Error::Other(anyhow::anyhow!("loading dependency: {}", e)))?
                    .into_iter()
                    .map(|ce| SandboxMapped::Dir(ce.path().to_path_buf())),
            )
            .with_state_dir(&args.state_base_dir)
            // The provider's plan names the resolver too, so the packages'
            // own DNS need does not enter into it.
            .with_network(args.network)
            .with_env_vars(pkg_env_vars.into_iter());
        config = place_in_classifier_leaf(config, args.classifier_leaf);
        if let Some(slot) = args.id_slot {
            config = config.with_id_slot(slot);
        }
        if let Some(id) = ctx.daemon_id() {
            config = config.with_daemon_id(id);
        }
        if let Some(hn) = &args.hostname {
            config = config.with_hostname(hn);
        }
        if let Ok(username) = std::env::var("USER") {
            config = config.with_username(username);
        }

        let daemon_id = ctx.daemon_id();
        let mut sandbox = config
            .build(
                base_dir,
                EnvChannel {
                    ctx,
                    graph,
                    task_name: args.name.to_string(),
                    state_dir: args.state_base_dir.clone(),
                    has_packages: args.transitives.keys().cloned().collect(),
                    ot: args.ot.clone(),
                    daemon_id,
                },
            )
            .await
            .map_err(|e| {
                attribute_fs_mapping_error(&e, &declarations, &fs_mapping_packages, args.name)
                    .unwrap_or_else(|| e.into())
            })?;
        for want_dir in state_dirs {
            std::fs::create_dir_all(args.state_base_dir.join(&want_dir)).map_err(|e| {
                Error::IO("creating state dir", args.state_base_dir.join(want_dir), e)
            })?;
        }
        install_min_helpers(sandbox.rootfs())
            .map_err(|e| Error::IO("installing min helpers", sandbox.rootfs(), e))?;

        sandbox.keep_dir(false);

        Ok(Env {
            sandbox,
            temp_dirs: vec![],
        })
    }

    /// Gives temporary directories into the ownership of this env. Use this
    /// if you created a temporary directory for `state_base_dir` and want it to be
    /// cleaned up along with this environment.
    pub(crate) fn associate_tempdirs<I: IntoIterator<Item = TempDir>>(&mut self, dirs: I) {
        self.temp_dirs.extend(dirs);
    }

    /// Resolves the invocations to run for the given task using [`op::TaskEnv`], as well
    /// as whether they need to be in an interactive environment or not.
    ///
    /// The environment is used to resolve any meta commands (i.e. `TaskAction::CmdCmd`),
    /// and any string interpolations declared in the task are resolved.
    pub async fn task_invocations(
        &mut self,
        task: &mfile::Task,
        parsed_args: Option<&args::ArgsSet>,
    ) -> Result<(bool, Vec<Invocation>), Error> {
        if let Some(command) = run_command_parsed(task, parsed_args)? {
            return Ok((task.interactive, vec![command.into_invocation()]));
        }
        let mapped_task = interpolate_task_strings(task, parsed_args)?;
        let invocations = op::TaskEnv {
            task: &mapped_task,
            sandbox: &mut self.sandbox,
        }
        .resolve()
        .await
        .map_err(|e| Error::Other(anyhow::anyhow!("{}", e)))?;
        Ok((task.interactive, invocations))
    }

    /// Step 1 of a launch: the provider's plan, with its release owed. See
    /// [`sandbox::Sandbox::plan_launch`].
    #[cfg(target_os = "linux")]
    pub fn plan_launch(
        &self,
    ) -> impl std::future::Future<Output = Result<sandbox::PlannedLaunch, Error>> + Send + 'static
    {
        let planned = self.sandbox.plan_launch();
        async move { planned.await.map_err(Error::from) }
    }

    /// Builds the container this env's invocations run in, configured for
    /// `plan`. One *spawn* is what gets a namespace, so a caller running
    /// several invocations needs a container per plan.
    #[cfg(target_os = "linux")]
    pub fn container(&mut self, plan: &sandbox::NetPlan) -> Result<Container, Error> {
        self.sandbox
            .new_container(plan)
            .map_err(|e| Error::Other(anyhow::anyhow!("{}", e)))
    }

    #[cfg(target_os = "linux")]
    pub fn command<I, S>(
        &mut self,
        container: &Container,
        program: &str,
        args: I,
    ) -> Result<sandbox::Command, Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.sandbox
            .command(container, program, args, [("", ""); 0])
            .map_err(|e| Error::Other(anyhow::anyhow!("{}", e)))
    }

    /// Builds the command for one invocation: its program, its argv and its
    /// own environment variables ([`Invocation::envs`]).
    #[cfg(target_os = "linux")]
    pub fn invocation_command(
        &mut self,
        container: &Container,
        invocation: &Invocation,
    ) -> Result<sandbox::Command, Error> {
        self.sandbox
            .command(
                container,
                &invocation.executable,
                &invocation.args,
                &invocation.envs,
            )
            .map_err(|e| Error::Other(anyhow::anyhow!("{}", e)))
    }

    /// The box launcher's plan for one invocation, in place of
    /// [`Self::container`] and [`Self::invocation_command`]
    /// (`MINIMALD_BOX_LAUNCHER=boxlaunch`; see `sandbox::launch_plan`):
    /// its program, argv and own variables, in `cwd` when given, under
    /// `planned`, this env's provider's launch ([`Self::plan_launch`]),
    /// which the caller attaches after the spawn.
    ///
    /// # Errors
    ///
    /// The sandbox's refusal of a box outside the launcher's slice, by name,
    /// or what the plan failed on.
    #[cfg(target_os = "linux")]
    pub fn boxlaunch_spec(
        &self,
        planned: &sandbox::PlannedLaunch,
        invocation: &Invocation,
        cwd: Option<&str>,
        streams: sandbox::BoxStreams,
    ) -> Result<sandbox::PlannedBox, sandbox::PlanError> {
        self.sandbox.boxlaunch_spec_attaching(
            planned,
            &invocation.executable,
            &invocation.args,
            &invocation.envs,
            cwd,
            streams,
        )
    }

    /// Whether this env's boxes go to the box launcher.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn names_the_box_launcher(&self) -> bool {
        self.sandbox.box_launcher() == sandbox::config::BoxLauncherChoice::Boxlaunch
    }

    /// Runs one invocation in a box the box launcher starts, on this
    /// process's own standard streams. See
    /// [`sandbox::Sandbox::run_launched_inheriting`].
    ///
    /// # Errors
    ///
    /// The plan or the launch failed, or the launcher refused the box.
    #[cfg(target_os = "linux")]
    pub async fn run_launched_inheriting(
        &mut self,
        invocation: &Invocation,
    ) -> Result<sandbox::launch_run::LaunchEnd, Error> {
        self.sandbox
            .run_launched_inheriting(invocation)
            .await
            .map_err(Error::from)
    }

    /// Runs a sequence of invocations inside the sandbox, optionally streaming
    /// stdout and stderr to the provided async writers.
    pub async fn run<W1, W2>(
        &mut self,
        invocations: Vec<Invocation>,
        stdout_writer: Option<W1>,
        stderr_writer: Option<W2>,
    ) -> Result<(), Error>
    where
        W1: tokio::io::AsyncWrite + Unpin + Send,
        W2: tokio::io::AsyncWrite + Unpin + Send,
    {
        self.run_with_options(
            invocations,
            stdout_writer,
            stderr_writer,
            sandbox::RunOptions::default(),
        )
        .await
    }

    /// [`Self::run`] with the run's working directory, stdin pipe and
    /// cancellation in `options`, passed to the sandbox as they are.
    pub async fn run_with_options<W1, W2>(
        &mut self,
        invocations: Vec<Invocation>,
        stdout_writer: Option<W1>,
        stderr_writer: Option<W2>,
        options: sandbox::RunOptions,
    ) -> Result<(), Error>
    where
        W1: tokio::io::AsyncWrite + Unpin + Send,
        W2: tokio::io::AsyncWrite + Unpin + Send,
    {
        #[cfg(target_os = "linux")]
        {
            self.sandbox
                .run_with_cancel(invocations, stdout_writer, stderr_writer, options)
                .await
                .map_err(Error::from)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (invocations, stdout_writer, stderr_writer, options);
            Err(op::sandbox_unsupported().into())
        }
    }
}

fn install_min_helpers(rootfs: PathBuf) -> Result<(), std::io::Error> {
    let usr_bin = rootfs.join("usr").join("bin");
    std::fs::create_dir_all(&usr_bin)?;

    std::fs::write(usr_bin.join("min"), MIN_SCRIPT)?;
    std::fs::set_permissions(
        rootfs.join("usr").join("bin").join("min"),
        Permissions::from_mode(0o0755),
    )?;

    let etc = rootfs.join("etc");
    std::fs::create_dir_all(&etc)?;

    Ok(())
}

const MIN_SCRIPT: &str = include_str!("min_helper.sh");

/// An [`tokio::io::AsyncWrite`] implementation that writes complete lines
/// as `msg:` prefixed messages to a [`UnixStream`].
///
/// Multiple `StreamWriter` instances can share the same underlying stream
/// via an `Arc<Mutex<_>>`, preventing interleaved writes from stdout/stderr.
struct StreamWriter {
    stream: std::sync::Arc<std::sync::Mutex<UnixStream>>,
    buf: Vec<u8>,
}

impl StreamWriter {
    fn pair(stream: &UnixStream) -> (Self, Self) {
        let shared = std::sync::Arc::new(std::sync::Mutex::new(stream.try_clone().unwrap()));
        (
            Self {
                stream: shared.clone(),
                buf: Vec::new(),
            },
            Self {
                stream: shared,
                buf: Vec::new(),
            },
        )
    }

    fn emit_lines(&mut self) {
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&self.buf[..pos]);
            writeln!(self.stream.lock().unwrap(), "msg:{}", line).ok();
            self.buf.drain(..=pos);
        }
    }
}

impl tokio::io::AsyncWrite for StreamWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        self.buf.extend_from_slice(buf);
        self.emit_lines();
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConfigBuilder, TaskPatchPolicy};
    use sandbox::Channel;
    use std::io::{BufRead, BufReader};
    use tempfile::tempdir;

    /// The guest case (#1204). A task running in a `minimald` session
    /// expands `~/` against the session's own home — a real, writable
    /// directory — where the daemon's ambient home is `/` (it is pid 1 in the
    /// guest) and expanding against that produced `/.claude.json` on a
    /// read-only rootfs. Both halves are asserted here: the session home
    /// resolves and expands, and `/` is still refused for the case where
    /// there is no session home to borrow.
    #[test]
    fn a_session_home_expands_where_the_ambient_one_is_refused() {
        let patches = EnvPatches {
            file: [("~/.claude.json".to_string(), mfile::PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };

        let session = PatchHome::Session(
            paths::DaemonAbsPath::try_new("/var/lib/minimal/sessions/s1/home").unwrap(),
        );
        let home = session.resolve().expect("a session always has a home");
        assert_eq!(
            patches.to_fs_mappings(Some(&home)).unwrap()[0].host_path,
            "/var/lib/minimal/sessions/s1/home/.claude.json",
        );

        assert!(
            patches.to_fs_mappings(Some(Path::new("/"))).is_err(),
            "a pid-1 daemon with no session home to offer must still refuse `/`"
        );
    }

    /// A home with a plain directory, a final link, a link through a parent
    /// and a link that stays inside the home (inbox#1129).
    fn linked_home() -> TempDir {
        let home = tempdir().unwrap();
        let h = home.path();
        std::fs::create_dir_all(h.join("plain/inner")).unwrap();
        std::os::unix::fs::symlink("/etc", h.join("e810")).unwrap();
        std::os::unix::fs::symlink("/tmp", h.join("l810")).unwrap();
        std::fs::create_dir(h.join("real")).unwrap();
        std::os::unix::fs::symlink(h.join("real"), h.join("h810")).unwrap();
        home
    }

    #[test]
    fn a_plain_directory_patch_is_not_refused() {
        let home = linked_home();
        let h = home.path();
        assert_eq!(find_symlinked_patch(h, &h.join("plain")).unwrap(), None);
        assert_eq!(
            find_symlinked_patch(h, &h.join("plain/inner")).unwrap(),
            None
        );
        assert_eq!(
            find_symlinked_patch(h, &h.join("plain/missing/deeper")).unwrap(),
            None,
            "a path that does not exist yet has no link on it"
        );
        assert_eq!(
            find_symlinked_patch(h, Path::new("/etc/hostname")).unwrap(),
            None,
            "a path outside the home is not the box's and is not checked"
        );
    }

    #[test]
    fn a_final_component_symlink_is_refused() {
        let home = linked_home();
        let h = home.path();
        assert_eq!(
            find_symlinked_patch(h, &h.join("e810")).unwrap(),
            Some(SymlinkedPatch {
                link: "e810".into(),
                target: Some("/etc".into())
            })
        );
    }

    #[test]
    fn a_symlinked_parent_is_refused() {
        let home = linked_home();
        let h = home.path();
        let found = find_symlinked_patch(h, &h.join("l810/out810p-1")).unwrap();
        assert_eq!(
            found,
            Some(SymlinkedPatch {
                link: "l810".into(),
                target: Some("/tmp".into())
            }),
            "the link named is the parent, not the patch path"
        );
    }

    #[test]
    fn a_symlink_inside_the_home_is_still_refused() {
        let home = linked_home();
        let h = home.path();
        let found = find_symlinked_patch(h, &h.join("h810")).unwrap();
        assert_eq!(
            found.map(|f| f.link),
            Some(PathBuf::from("h810")),
            "the rule is no links, not no escapes"
        );
    }

    #[test]
    fn a_parent_dir_component_is_refused_before_the_walk() {
        let home = linked_home();
        let h = home.path();
        assert_eq!(
            find_unsafe_patch(h, &h.join("new810/../l810/out810p-2")).unwrap(),
            Some(UnsafePatch::ParentDir),
            "`new810` is missing, so the walk alone would stop before `l810`"
        );
        assert!(!h.join("new810").exists(), "the check creates nothing");
        assert_eq!(
            find_unsafe_patch(h, &h.join("plain/../plain")).unwrap(),
            Some(UnsafePatch::ParentDir),
            "`..` is refused even where it resolves to a plain directory"
        );
        assert_eq!(
            find_unsafe_patch(h, &h.join("l810/out")).unwrap(),
            Some(UnsafePatch::Symlink(SymlinkedPatch {
                link: "l810".into(),
                target: Some("/tmp".into())
            }))
        );
        assert_eq!(find_unsafe_patch(h, &h.join("plain")).unwrap(), None);
    }

    #[test]
    fn the_refusal_names_the_patch_and_the_link() {
        let found = SymlinkedPatch {
            link: "l810".into(),
            target: Some("/tmp".into()),
        };
        assert_eq!(
            symlinked_patch_refusal(&found, "~/l810/out810p-1", "task `parent`"),
            "refused the patch `~/l810/out810p-1` from task `parent`: `~/l810` in the session's \
             home is a symbolic link to `/tmp`. A patch is never mounted through a symbolic \
             link. Replace `~/l810` in the session with a real directory or file."
        );
    }

    #[test]
    fn refuse_unsafe_patches_names_the_declaration() {
        let home = linked_home();
        let h = home.path();
        let patches = EnvPatches {
            dir: [
                ("~/plain".to_string(), mfile::PatchSetting::ReadOnly),
                (
                    "~/l810/out810p-1".to_string(),
                    mfile::PatchSetting::ReadWrite,
                ),
            ]
            .into(),
            ..Default::default()
        };
        let mappings = patches.to_fs_mappings(Some(h)).unwrap();
        let declared = "~/l810/out810p-1".to_string();
        let declarations = BTreeMap::from([(
            format!("{}/l810/out810p-1", h.display()),
            vec![DeclaredMapping {
                declared: &declared,
                is_file: false,
                read_only: false,
            }],
        )]);
        let err = refuse_unsafe_patches(h, &mappings, &declarations, &BTreeMap::new(), "parent")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("refused the patch `~/l810/out810p-1` from task `parent`")
                && err.contains("`~/l810`")
                && err.contains("symbolic link"),
            "got: {err}"
        );
    }

    // A task box's first process gets its task's own `~/` patch at the
    // matching path under `/home`, from the box's home, in its declared
    // mode; a read-write one is created when it is missing. A patch through
    // a symbolic link in the home is refused, naming the task.
    #[test]
    fn session_patch_mappings_land_under_the_box_home() {
        let home = linked_home();
        let h = home.path();
        let working = tempdir().unwrap();
        let patches = EnvPatches {
            file: [("~/.e2e-p-patch".to_string(), mfile::PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };
        assert_eq!(
            session_patch_mappings("e2e-p-patch", &patches, h, working.path()).unwrap(),
            vec![common::FsMapping {
                host_path: format!("{}/.e2e-p-patch", h.display()),
                sandbox_path: Some("/home/.e2e-p-patch".to_string()),
                read_only: false,
                is_file: true,
                create_if_missing: true,
            }]
        );

        let linked = EnvPatches {
            dir: [("~/l810/x".to_string(), mfile::PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };
        let err = session_patch_mappings("peek", &linked, h, working.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("refused the patch `~/l810/x` from task `peek`"),
            "got: {err}"
        );
    }

    #[test]
    fn the_refusal_escapes_control_characters_in_the_link_target() {
        let found = SymlinkedPatch {
            link: "l810".into(),
            target: Some("/tmp/\u{1b}[2J\nfake".into()),
        };
        let refusal = symlinked_patch_refusal(&found, "~/l810/out", "task `parent`");
        assert!(
            refusal.contains("to `/tmp/\\u{1b}[2J\\nfake`"),
            "got: {refusal}"
        );
        assert!(!refusal.chars().any(char::is_control), "got: {refusal:?}");
    }

    /// A patch below a regular file is left to the sandbox, whose error
    /// names who declared it, rather than failing the walk unattributed.
    #[test]
    fn a_patch_below_a_regular_file_is_not_a_walk_error() {
        let home = linked_home();
        let h = home.path();
        std::fs::write(h.join("file810"), "").unwrap();
        assert_eq!(
            find_symlinked_patch(h, &h.join("file810/sub")).unwrap(),
            None
        );
        let patches = EnvPatches {
            dir: [("~/file810/sub".to_string(), mfile::PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };
        let mappings = patches.to_fs_mappings(Some(h)).unwrap();
        refuse_unsafe_patches(h, &mappings, &BTreeMap::new(), &BTreeMap::new(), "parent").unwrap();
    }

    #[test]
    fn refuse_unsafe_patches_refuses_a_parent_dir() {
        let home = linked_home();
        let h = home.path();
        let patches = EnvPatches {
            dir: [(
                "~/new810/../l810/out810p-2".to_string(),
                mfile::PatchSetting::ReadWrite,
            )]
            .into(),
            ..Default::default()
        };
        let mappings = patches.to_fs_mappings(Some(h)).unwrap();
        let err = refuse_unsafe_patches(h, &mappings, &BTreeMap::new(), &BTreeMap::new(), "parent")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("from task `parent`: the path contains `..`"),
            "got: {err}"
        );
        assert!(!h.join("new810").exists(), "the refusal creates nothing");
    }

    /// In a session a package's mapping that is not under `~/` is refused,
    /// naming the package and the entry as declared; one under `~/` passes.
    #[test]
    fn a_session_refuses_a_package_mapping_outside_its_home() {
        let packages = BTreeMap::from([
            ("/var/tmp/marker".to_string(), "probe".to_string()),
            ("~/.probe".to_string(), "probe".to_string()),
        ]);
        let outside = EnvPatches {
            dir: [
                ("~/.probe".to_string(), mfile::PatchSetting::ReadWrite),
                (
                    "/var/tmp/marker".to_string(),
                    mfile::PatchSetting::ReadWrite,
                ),
            ]
            .into(),
            ..Default::default()
        };
        let err = refuse_session_patches_outside_home(&outside, &packages, "peek")
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "refused task 'peek': package `probe` maps in the directory `/var/tmp/marker`, which \
             is not under `~/`, the session's home, and in a session a patch may name only paths \
             there"
        );

        let file = EnvPatches {
            file: [("relative/name".to_string(), mfile::PatchSetting::ReadOnly)].into(),
            ..Default::default()
        };
        let err = refuse_session_patches_outside_home(&file, &BTreeMap::new(), "peek")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("task `peek` maps in the file `relative/name`"),
            "got: {err}"
        );

        let inside = EnvPatches {
            dir: [("~/.probe".to_string(), mfile::PatchSetting::ReadWrite)].into(),
            file: [("~/.probe.json".to_string(), mfile::PatchSetting::ReadOnly)].into(),
        };
        refuse_session_patches_outside_home(&inside, &packages, "peek").unwrap();
    }

    /// A context's gate is given each package mapping as declared, with its
    /// package, directory entries first.
    #[test]
    fn package_mappings_name_each_entry_and_its_package() {
        let packages = BTreeMap::from([
            ("~/.codex".to_string(), "codex".to_string()),
            ("~/.toolrc".to_string(), "tool".to_string()),
        ]);
        let patch = EnvPatches {
            dir: [("~/.codex".to_string(), mfile::PatchSetting::ReadWrite)].into(),
            file: [("~/.toolrc".to_string(), mfile::PatchSetting::ReadOnly)].into(),
        };
        assert_eq!(
            package_mappings(&patch, &packages),
            vec![
                crate::PackageMapping {
                    declared: "~/.codex",
                    is_file: false,
                    package: "codex",
                },
                crate::PackageMapping {
                    declared: "~/.toolrc",
                    is_file: true,
                    package: "tool",
                },
            ]
        );
        assert!(package_mappings(&EnvPatches::default(), &packages).is_empty());
    }

    /// A `~/` entry that climbs out with `..` passes the home rule and is
    /// refused by the `..` rule that follows it in `Env::build`.
    #[test]
    fn a_session_mapping_that_climbs_out_of_home_is_refused() {
        let home = linked_home();
        let h = home.path();
        let packages = BTreeMap::from([("~/../escape810".to_string(), "probe".to_string())]);
        let patches = EnvPatches {
            dir: [("~/../escape810".to_string(), mfile::PatchSetting::ReadWrite)].into(),
            ..Default::default()
        };
        refuse_session_patches_outside_home(&patches, &packages, "peek").unwrap();
        let mappings = patches.to_fs_mappings(Some(h)).unwrap();
        let declarations = patch_declarations(&patches, Some(h));
        let err = refuse_unsafe_patches(h, &mappings, &declarations, &packages, "peek")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("`~/../escape810` from package `probe`") && err.contains("`..`"),
            "got: {err}"
        );
    }

    /// A patch path a package declared is attributed to that package; one
    /// that only the task's own `patch` table names falls back to the task.
    /// The attribution is what makes a failure to map `~/.claude.json`
    /// actionable — the path alone doesn't say who asked for it (#1204).
    #[test]
    fn declared_by_names_the_package_then_the_task() {
        let packages =
            BTreeMap::from_iter([("~/.claude.json".to_string(), "claude-code".to_string())]);
        assert_eq!(
            declared_by(&packages, "~/.claude.json", "test"),
            "package `claude-code`"
        );
        assert_eq!(
            declared_by(&packages, "~/.npmrc", "test"),
            "task `test`",
            "a path no package declared came from the task's own patch table"
        );
    }

    /// The working-directory layout choice is what routes a task into the
    /// session layout (`/workbench` + `/home`) instead of the bound-dir
    /// layout that mirrors the daemon's internal tree path. `apply_wd_layout`
    /// is the single branch both callers go through, so asserting its two
    /// outcomes pins the fix without needing a full sandbox launch.
    #[test]
    fn wd_layout_selects_session_or_bound_dir() {
        let session = apply_wd_layout(
            sandbox::config::Config::new("task"),
            &WdLayout::Session {
                home: PathBuf::from("/var/lib/minimal/sessions/s1/home"),
                working: PathBuf::from("/var/lib/minimal/sessions/s1/tree"),
            },
            Path::new("/var/lib/minimal/sessions/s1/tree"),
            None,
            vec![],
        );
        assert_eq!(session.command_cwd().unwrap(), "/workbench");
        assert_eq!(session.sandbox_home(), "/home");

        let bound = apply_wd_layout(
            sandbox::config::Config::new("task"),
            &WdLayout::BoundDir,
            Path::new("/var/lib/minimal/sessions/s1/tree"),
            Some(Path::new("/home/dev")),
            vec![],
        );
        assert_eq!(
            bound.command_cwd().unwrap(),
            "/var/lib/minimal/sessions/s1/tree"
        );
        assert_eq!(bound.sandbox_home(), "/home/dev");
    }

    /// A task's `patch` table still applies under the session layout: every
    /// mapping reaches `sandbox` with its declared mode, a mapping inside the
    /// session home or tree is retargeted under `/home` or `/workbench`, and
    /// any other absolute path (a host socket) keeps its own path.
    #[test]
    fn session_layout_keeps_and_retargets_fs_mappings() {
        let mapping = |host_path: &str, read_only: bool, is_file: bool| common::FsMapping {
            host_path: host_path.to_string(),
            sandbox_path: None,
            read_only,
            is_file,
            create_if_missing: !read_only,
        };
        let home = "/var/lib/minimal/sessions/s1/home";
        let working = "/var/lib/minimal/sessions/s1/tree";
        let config = apply_wd_layout(
            sandbox::config::Config::new("task"),
            &WdLayout::Session {
                home: PathBuf::from(home),
                working: PathBuf::from(working),
            },
            Path::new(working),
            None,
            vec![
                mapping(&format!("{home}/.config/railway"), true, false),
                mapping(&format!("{home}/.claude.json"), false, true),
                mapping(&format!("{working}/target"), false, false),
                mapping("/var/run/docker.sock", false, true),
            ],
        );
        let sandbox::config::WdSetup::Session { fs_mappings, .. } = &config.wd else {
            panic!("expected the session layout, got {:?}", config.wd);
        };
        let placed: Vec<(String, bool)> = fs_mappings
            .iter()
            .map(|m| (m.path_in_sandbox(), m.read_only))
            .collect();
        assert_eq!(
            placed,
            vec![
                ("/home/.config/railway".to_string(), true),
                ("/home/.claude.json".to_string(), false),
                ("/workbench/target".to_string(), false),
                ("/var/run/docker.sock".to_string(), false),
            ]
        );
        assert_eq!(fs_mappings[0].host_path, format!("{home}/.config/railway"));
    }

    /// A missing read-only patch source surfaces as `"fs mapping"` and must
    /// name the declaration and its owner; a creation failure keeps the
    /// existing wording. The task's own `patch` table is attributed to the
    /// task, not a package.
    #[test]
    fn attribute_fs_mapping_error_names_the_declaration() {
        let declared = "~/.aws".to_string();
        let declarations = BTreeMap::from_iter([(
            "/home/dev/.aws".to_string(),
            vec![DeclaredMapping {
                declared: &declared,
                is_file: false,
                read_only: true,
            }],
        )]);
        let packages = BTreeMap::new();

        let missing = sandbox::Error::IO(
            "fs mapping",
            PathBuf::from("/home/dev/.aws"),
            std::io::Error::from(std::io::ErrorKind::NotFound),
        );
        let msg = format!(
            "{}",
            attribute_fs_mapping_error(&missing, &declarations, &packages, "deploy")
                .expect("a missing read-only source must be attributed")
        );
        assert!(
            msg.contains("read-only patch source `~/.aws` does not exist"),
            "missing read-only source must be named, got: {msg}"
        );
        assert!(
            msg.contains("declared by task `deploy`"),
            "task-own patch entry must be attributed to the task, got: {msg}"
        );

        let create = sandbox::Error::IO(
            "create mapped file",
            PathBuf::from("/home/dev/.aws"),
            std::io::Error::from(std::io::ErrorKind::ReadOnlyFilesystem),
        );
        let msg = format!(
            "{}",
            attribute_fs_mapping_error(&create, &declarations, &packages, "deploy")
                .expect("a creation failure must be attributed")
        );
        assert!(
            msg.contains("mapped in by task `deploy`, which declares it as `~/.aws`"),
            "creation failure keeps the existing wording, got: {msg}"
        );
    }

    /// A directory mapping and a file mapping that expand to the same path
    /// collide when the directory is created first: `Config::validate`
    /// reports "directory mapped as a file" against the *file* mapping. The
    /// message must name the file declaration, not the directory one, even
    /// though both share the same host path.
    #[test]
    fn attribute_fs_mapping_error_disambiguates_dir_file_collision() {
        let dir_declared = "~/shared".to_string();
        let file_declared = "/home/dev/shared".to_string();
        let declarations = BTreeMap::from_iter([(
            "/home/dev/shared".to_string(),
            vec![
                DeclaredMapping {
                    declared: &dir_declared,
                    is_file: false,
                    read_only: false,
                },
                DeclaredMapping {
                    declared: &file_declared,
                    is_file: true,
                    read_only: true,
                },
            ],
        )]);
        let packages = BTreeMap::new();

        let collision = sandbox::Error::IO(
            "stat fs mapping",
            PathBuf::from("/home/dev/shared"),
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "directory mapped as a file",
            ),
        );
        let msg = format!(
            "{}",
            attribute_fs_mapping_error(&collision, &declarations, &packages, "deploy")
                .expect("a dir/file collision must be attributed")
        );
        assert!(
            msg.contains(&format!("declares it as `{file_declared}`")),
            "collision must name the file mapping, not the directory one, got: {msg}"
        );
    }

    /// A command string carrying a shell format specifier such as curl's
    /// `%{http_code}` is Nickel-interpolated; with no matching arg defined the
    /// eval fails, and the error must point at the literal-`%{` escape rather
    /// than reporting a bare eval failure.
    #[test]
    fn interpolate_surfaces_percent_brace_escape() {
        let task = mfile::Task {
            action: mfile::TaskAction::exec_from_str(
                "curl -s -o /dev/null -w \"%{http_code}\" https://example.com",
            ),
            ..Default::default()
        };
        let err = interpolate_task_strings(&task, None).expect_err("eval must fail");
        let msg = format!("{err}");
        assert!(
            msg.contains("%{\"%\"}{"),
            "error should suggest the literal-`%{{` escape, got: {msg}"
        );
    }

    /// The companion of the failure case above: the escape the error suggests
    /// must actually work. Applying `%{"%"}{http_code}` to curl's `-w` yields
    /// the literal `%{http_code}` in the resolved command — proving the escape
    /// documented in the error and `docs/reference/tasks.md` is correct, not
    /// just that a matching typo appears in both the code and the message.
    #[test]
    fn interpolate_escaped_percent_brace_yields_literal() {
        let task = mfile::Task {
            action: mfile::TaskAction::exec_from_str(
                "curl -s -o /dev/null -w \"%{\"%\"}{http_code}\" https://example.com",
            ),
            ..Default::default()
        };
        let resolved = interpolate_task_strings(&task, None)
            .expect("the escaped `%{` must evaluate successfully");
        let (exec, argv) = resolved.exec_and_args().unwrap();
        assert_eq!(exec, "/bin/curl");
        assert_eq!(
            argv,
            [
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "https://example.com"
            ],
            "the `%{{\"%\"}}{{...}}` escape should resolve to a literal `%{{http_code}}`"
        );
    }

    /// A repo-wide `[params]` entry resolves in a task command: its default
    /// applies when the task is invoked without arguments, and `--<name>`
    /// overrides it.
    #[test]
    fn interpolate_resolves_hydrated_repo_param() {
        let mf: mfile::File = toml::from_str(indoc::indoc! {
            r#"
            [params]
            greeting = { type = "string", default = "hi" }

            [tasks.useparam]
            exec = "echo %{greeting}"
            "#
        })
        .unwrap();
        let task = mf.task("useparam").unwrap();

        for (argv, want) in [("", "hi"), ("--greeting bye", "bye")] {
            let parsed = task.args.parse(argv).unwrap();
            let resolved = interpolate_task_strings(&task, Some(&parsed)).unwrap();
            assert_eq!(
                resolved.exec_and_args(),
                Some(("/bin/echo".to_string(), vec![want.to_string()])),
                "argv `{argv}`"
            );
        }
    }

    /// Argument values a hostile caller might pass: words, shell control
    /// operators, command substitutions, both quote characters, and nothing.
    /// `./victim` and `pwned` are relative, so a value that did run as code
    /// would act inside the test's own temporary directory.
    const HOSTILE: &[&str] = &[
        "harmless",
        "two words",
        "x; rm -rf ./victim",
        "$(touch pwned)",
        "`touch pwned`",
        "it's \"quoted\"",
        "",
    ];

    /// Parses `--name <value>` against a one-string-arg schema.
    fn name_arg(task: &mfile::Task, value: &str) -> args::ArgsSet {
        task.args
            .parse_argv_named("task", vec!["--name", value])
            .unwrap()
    }

    /// A single `exec` string is split into words before any value is
    /// filled in, so each `%{name}` lands in exactly the one argv entry it
    /// sits in — unquoted, single-quoted or double-quoted, alone or joined
    /// to other text — whatever the value holds.
    #[test]
    fn interpolate_exec_value_fills_exactly_one_argv_entry() {
        let schema: args::ArgsSpec = toml::from_str("name = \"string\"").unwrap();
        for value in HOSTILE {
            for (template, want) in [
                ("runner %{name} run", value.to_string()),
                ("runner '%{name}' run", value.to_string()),
                ("runner \"%{name}\" run", value.to_string()),
                ("runner --name=%{name} run", format!("--name={value}")),
                ("runner '--name=%{name}' run", format!("--name={value}")),
                ("runner \"--name=%{name}\" run", format!("--name={value}")),
            ] {
                let task = mfile::Task {
                    action: mfile::TaskAction::exec_from_str(template),
                    args: schema.clone(),
                    ..Default::default()
                };
                let parsed = name_arg(&task, value);
                let resolved = interpolate_task_strings(&task, Some(&parsed)).unwrap();
                assert_eq!(
                    resolved.exec_and_args(),
                    Some(("/bin/runner".to_string(), vec![want, "run".to_string()])),
                    "template {template:?}, value {value:?}"
                );
            }
        }
    }

    /// An array joined into a single `exec` string yields one argv entry
    /// per element, each element intact.
    #[test]
    fn interpolate_exec_array_elements_stay_whole() {
        let schema: args::ArgsSpec = toml::from_str("files = \"Array string\"").unwrap();
        let task = mfile::Task {
            action: mfile::TaskAction::exec_from_str("runner %{std.string.join \" \" files} done"),
            args: schema,
            ..Default::default()
        };
        let mut argv = Vec::new();
        for v in HOSTILE {
            argv.extend(["--files", v]);
        }
        let parsed = task.args.parse_argv_named("task", argv).unwrap();
        let resolved = interpolate_task_strings(&task, Some(&parsed)).unwrap();
        let mut want: Vec<String> = HOSTILE.iter().map(|v| v.to_string()).collect();
        want.push("done".to_string());
        assert_eq!(
            resolved.exec_and_args(),
            Some(("/bin/runner".to_string(), want))
        );
    }

    /// Runs `script` the way a `bash` action runs — `bash -c` with the
    /// task's argument environment — in a fresh directory holding a
    /// `victim` file, and returns its stdout. Fails if the script created
    /// `pwned` or removed `victim`, which only a value run as code would do.
    fn run_bash_action(task: &mfile::Task, parsed: &args::ArgsSet) -> String {
        let resolved = interpolate_task_strings(task, Some(parsed)).unwrap();
        let mfile::TaskAction::Bash(script) = &resolved.action else {
            panic!("expected a bash action");
        };
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("victim"), "").unwrap();
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(script)
            .envs(task_arg_env(Some(parsed)).unwrap())
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "script {script:?} failed: {out:?}");
        assert!(
            !dir.path().join("pwned").exists(),
            "script {script:?} ran a value as code"
        );
        assert!(
            dir.path().join("victim").exists(),
            "script {script:?} ran a value as code"
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// A `bash` script never carries a value, only a reference to the
    /// variable holding it, so no value runs as code in any quoting
    /// context. Double-quoted, the value arrives whole; unquoted, it is
    /// word-split like any unquoted variable; single-quoted, the reference
    /// itself is printed.
    #[test]
    fn interpolate_bash_value_never_runs_as_code() {
        let schema: args::ArgsSpec = toml::from_str("name = \"string\"").unwrap();
        for value in HOSTILE {
            let split: String = match value.split_whitespace().collect::<Vec<_>>() {
                words if words.is_empty() => "[]\n".to_string(),
                words => words.iter().map(|w| format!("[{w}]\n")).collect(),
            };
            for (script, want) in [
                ("printf '[%s]\\n' \"%{name}\"", format!("[{value}]\n")),
                (
                    "printf '[%s]\\n' \"Hello %{name}!\"",
                    format!("[Hello {value}!]\n"),
                ),
                ("printf '[%s]\\n' %{name}", split),
                (
                    "printf '[%s]\\n' '%{name}'",
                    "[${MIN_ARG_NAME}]\n".to_string(),
                ),
            ] {
                let task = mfile::Task {
                    action: mfile::TaskAction::Bash(script.to_string()),
                    args: schema.clone(),
                    ..Default::default()
                };
                let parsed = name_arg(&task, value);
                assert_eq!(
                    run_bash_action(&task, &parsed),
                    want,
                    "script {script:?}, value {value:?}"
                );
            }
        }
    }

    /// Array arguments bind one variable per element plus a count, and an
    /// element reference expands to its own variable.
    #[test]
    fn interpolate_bash_array_elements_bind_one_variable_each() {
        let schema: args::ArgsSpec = toml::from_str("files = \"Array string\"").unwrap();
        let task = mfile::Task {
            action: mfile::TaskAction::Bash(
                "printf '[%s]\\n' \"$MIN_ARG_FILES_COUNT\" \"%{std.array.at 2 files}\" \
                 \"%{std.array.at 3 files}\""
                    .to_string(),
            ),
            args: schema,
            ..Default::default()
        };
        let mut argv = Vec::new();
        for v in HOSTILE {
            argv.extend(["--files", v]);
        }
        let parsed = task.args.parse_argv_named("task", argv).unwrap();
        assert_eq!(
            run_bash_action(&task, &parsed),
            format!("[{}]\n[{}]\n[{}]\n", HOSTILE.len(), HOSTILE[2], HOSTILE[3])
        );
    }

    /// Two argument names that map to the same variable are refused rather
    /// than letting one value shadow the other.
    #[test]
    fn interpolate_bash_refuses_colliding_arg_variables() {
        let schema: args::ArgsSpec = toml::from_str("a-b = \"string\"\na_b = \"string\"").unwrap();
        let task = mfile::Task {
            action: mfile::TaskAction::Bash("echo \"%{a_b}\"".to_string()),
            args: schema,
            ..Default::default()
        };
        let parsed = task
            .args
            .parse_argv_named("task", vec!["--a-b", "x", "--a_b", "y"])
            .unwrap();
        let err = interpolate_task_strings(&task, Some(&parsed)).expect_err("names collide");
        assert!(
            format!("{err}").contains("MIN_ARG_A_B"),
            "error should name the variable, got: {err}"
        );
        assert!(task_arg_env(Some(&parsed)).is_err());
    }

    /// An enum value is one of the author's permitted values, so a Nickel
    /// expression sees the real value and takes the branch it selects, in
    /// `exec` and in `bash`; `bash` still binds `MIN_ARG_<NAME>` for it.
    #[test]
    fn interpolate_enum_value_reaches_nickel_expressions() {
        let schema: args::ArgsSpec = toml::from_str("profile = \"[debug, release]\"").unwrap();
        let branch = "%{if profile == \"release\" then \"--release\" else \"--debug\"}";
        for (value, want) in [("release", "--release"), ("debug", "--debug")] {
            let exec = mfile::Task {
                action: mfile::TaskAction::exec_from_str(&format!("runner {branch} done")),
                args: schema.clone(),
                ..Default::default()
            };
            let parsed = exec
                .args
                .parse_argv_named("task", vec!["--profile", value])
                .unwrap();
            let resolved = interpolate_task_strings(&exec, Some(&parsed)).unwrap();
            assert_eq!(
                resolved.exec_and_args(),
                Some((
                    "/bin/runner".to_string(),
                    vec![want.to_string(), "done".to_string()]
                )),
                "exec, profile {value:?}"
            );

            let bash = mfile::Task {
                action: mfile::TaskAction::Bash(format!(
                    "printf '[%s]\\n' {branch} \"$MIN_ARG_PROFILE\""
                )),
                args: schema.clone(),
                ..Default::default()
            };
            assert_eq!(
                run_bash_action(&bash, &parsed),
                format!("[{want}]\n[{value}]\n"),
                "bash, profile {value:?}"
            );
        }
    }

    /// `echo` runs no shell, so the value is printed verbatim.
    #[test]
    fn interpolate_echo_value_is_verbatim() {
        let schema: args::ArgsSpec = toml::from_str("name = \"string\"").unwrap();
        for value in HOSTILE {
            let task = mfile::Task {
                action: mfile::TaskAction::Echo("Hello %{name}!".to_string()),
                args: schema.clone(),
                ..Default::default()
            };
            let parsed = name_arg(&task, value);
            let resolved = interpolate_task_strings(&task, Some(&parsed)).unwrap();
            assert_eq!(
                resolved.action.as_echo(),
                Some(format!("Hello {value}!").as_str())
            );
        }
    }

    /// The invocation a task resolved to through `op::TaskEnv` in a sandbox,
    /// for every action but `cmdcmd`.
    fn sandbox_invocation(task: &mfile::Task, parsed: Option<&args::ArgsSet>) -> Invocation {
        let mapped = interpolate_task_strings(task, parsed).unwrap();
        let (executable, args) = mapped.exec_and_args().unwrap();
        let envs = if matches!(task.action, mfile::TaskAction::Bash(_)) {
            task_arg_env(parsed).unwrap().into_iter().collect()
        } else {
            HashMap::new()
        };
        Invocation {
            executable,
            args,
            envs,
        }
    }

    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    /// Every action form resolves without a sandbox to the argv and
    /// variables the sandbox lane ran, with and without arguments.
    #[test]
    fn a_run_command_is_the_invocation_the_sandbox_resolved() {
        let schema: args::ArgsSpec = toml::from_str("name = \"string\"").unwrap();
        let exec_list =
            |words: &[&str]| mfile::TaskAction::Exec(mfile::StrOrList::Multiple(strings(words)));
        type Case<'a> = (
            mfile::TaskAction,
            &'a [&'a str],
            Vec<String>,
            Vec<(&'a str, &'a str)>,
        );
        let cases: Vec<Case> = vec![
            (
                mfile::TaskAction::exec_from_str("make check"),
                &[],
                strings(&["/bin/make", "check"]),
                vec![],
            ),
            (
                mfile::TaskAction::exec_from_str("runner \"%{name}\" run"),
                &["--name", "two words"],
                strings(&["/bin/runner", "two words", "run"]),
                vec![],
            ),
            (
                mfile::TaskAction::exec_from_str("./script.sh --flag"),
                &[],
                strings(&["./script.sh", "--flag"]),
                vec![],
            ),
            (
                mfile::TaskAction::exec_from_str("/usr/bin/env"),
                &[],
                strings(&["/usr/bin/env"]),
                vec![],
            ),
            (
                mfile::TaskAction::exec_from_str("curl -w \"%{\"%\"}{http_code}\""),
                &[],
                strings(&["/bin/curl", "-w", "%{http_code}"]),
                vec![],
            ),
            (
                exec_list(&["runner", "%{name}", "x y"]),
                &["--name", "$(touch pwned)"],
                strings(&["/bin/runner", "$(touch pwned)", "x y"]),
                vec![],
            ),
            (exec_list(&["true"]), &[], strings(&["/bin/true"]), vec![]),
            (
                mfile::TaskAction::Bash("echo \"%{name}\"".to_string()),
                &["--name", "it's"],
                strings(&["/bin/bash", "-c", "echo \"${MIN_ARG_NAME}\""]),
                vec![("MIN_ARG_NAME", "it's")],
            ),
            (
                mfile::TaskAction::Bash("echo hi".to_string()),
                &[],
                strings(&["/bin/bash", "-c", "echo hi"]),
                vec![],
            ),
            (
                mfile::TaskAction::Echo("Hello %{name}!".to_string()),
                &["--name", "x; y"],
                strings(&["/bin/echo", "Hello x; y!"]),
                vec![],
            ),
        ];
        for (action, words, argv, env) in cases {
            let task = mfile::Task {
                action: action.clone(),
                args: if words.is_empty() {
                    Default::default()
                } else {
                    schema.clone()
                },
                ..Default::default()
            };
            let words = strings(words);
            let command = task_run_command(&task, "min task run", "t", &words)
                .unwrap_or_else(|e| panic!("{action:?}: {e:?}"));
            let want = RunCommand {
                argv,
                env: env
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            };
            assert_eq!(command, want, "{action:?}");

            let parsed = (!task.args.is_empty())
                .then(|| task.args.parse_argv_named("task", &words).unwrap());
            let invocation = command.into_invocation();
            let sandboxed = sandbox_invocation(&task, parsed.as_ref());
            assert_eq!(
                (invocation.executable, invocation.args, invocation.envs),
                (sandboxed.executable, sandboxed.args, sandboxed.envs),
                "{action:?}"
            );
        }
    }

    /// A list-form `exec` keeps each element as one argv word, its control
    /// characters and spaces included, in the author's text and in a value.
    #[test]
    fn a_run_command_keeps_control_characters_and_spaces_in_a_list_exec() {
        let schema: args::ArgsSpec =
            toml::from_str("word = \"string\"\nphrase = \"string\"").unwrap();
        let task = mfile::Task {
            action: mfile::TaskAction::Exec(mfile::StrOrList::Multiple(strings(&[
                "printf",
                "[%s]\n",
                "%{word}",
                "%{phrase}",
                "\n\ttab\r\u{1b}[0m\n\n",
                "  two  words  ",
            ]))),
            args: schema,
            ..Default::default()
        };
        let words = strings(&["--word", "a\r\nb", "--phrase", " b c\n"]);
        let command = task_run_command(&task, "min task run", "t", &words).unwrap();
        assert_eq!(
            command.argv,
            strings(&[
                "/bin/printf",
                "[%s]\n",
                "a\r\nb",
                " b c\n",
                "\n\ttab\r\u{1b}[0m\n\n",
                "  two  words  ",
            ])
        );
    }

    /// A reserved character in an `exec` string is refused, as the sandbox
    /// lane refused it.
    #[test]
    fn a_run_command_refuses_a_reserved_character() {
        let task = mfile::Task {
            action: mfile::TaskAction::exec_from_str("runner \u{E000}"),
            ..Default::default()
        };
        let Err(RunCommandError::Other(err)) = task_run_command(&task, "min task run", "t", &[])
        else {
            panic!("a reserved character must be refused");
        };
        assert!(
            format!("{err}").contains("reserved character"),
            "got: {err}"
        );
    }

    /// Words given to a task with no `args` schema are ignored.
    #[test]
    fn a_run_command_ignores_words_for_a_task_with_no_args() {
        let task = mfile::Task {
            action: mfile::TaskAction::exec_from_str("make"),
            ..Default::default()
        };
        let command =
            task_run_command(&task, "min task run", "build", &strings(&["--fast", "x"])).unwrap();
        assert_eq!(command.argv, ["/bin/make"]);
        assert!(command.env.is_empty());
    }

    /// An argument that does not match the schema gives the usage error in
    /// both renders, named after the verb and task, each followed by the
    /// refusal line.
    #[test]
    fn a_run_command_usage_error_has_a_plain_and_a_styled_render() {
        let schema: args::ArgsSpec = toml::from_str("name = \"string\"").unwrap();
        let task = mfile::Task {
            action: mfile::TaskAction::exec_from_str("echo %{name}"),
            args: schema,
            ..Default::default()
        };
        let Err(RunCommandError::Usage { plain, ansi }) =
            task_run_command(&task, "min box run", "greet", &strings(&["--bad"]))
        else {
            panic!("an unknown flag must be a usage error");
        };
        assert_eq!(
            plain,
            "error: unexpected argument '--bad' found\n\n\
             Usage: min box run greet --name <name>\n\n\
             For more information, try '--help'.\n\
             error: failed parsing arguments for task"
        );
        assert!(
            ansi.contains("\u{1b}["),
            "the styled render has no styling: {ansi:?}"
        );
        assert_eq!(
            ansi.lines().last(),
            Some("error: failed parsing arguments for task")
        );
    }

    #[test]
    fn a_run_command_refuses_cmdcmd() {
        let task = mfile::Task {
            action: mfile::TaskAction::CmdCmd(strings(&["/bin/gen-steps"])),
            ..Default::default()
        };
        assert!(matches!(
            task_run_command(&task, "min task run", "t", &[]),
            Err(RunCommandError::Steps)
        ));
    }

    #[test]
    fn a_run_command_refuses_an_empty_exec() {
        for action in [
            mfile::TaskAction::exec_from_str(""),
            mfile::TaskAction::exec_from_str("   "),
            mfile::TaskAction::Exec(mfile::StrOrList::Multiple(vec![])),
        ] {
            let task = mfile::Task {
                action: action.clone(),
                ..Default::default()
            };
            assert!(
                matches!(
                    task_run_command(&task, "min task run", "t", &[]),
                    Err(RunCommandError::NoCommand)
                ),
                "{action:?}"
            );
        }
    }

    /// Helper: build a Context and Graph from the fakerepo test data,
    /// matching the pattern used in lib.rs tests.
    fn setup_ctx_and_graph() -> (TempDir, Context, Graph) {
        let state = tempdir().unwrap();
        let manifest_dir =
            std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).to_path_buf();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(manifest_dir.join("testdata").join("fakerepo"))
            .with_stdlib_dir(manifest_dir.join("../stdlib/minimal-ncl"))
            .with_no_fetch(true)
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();
        let mut graph = ctx.graph_from_all_packages().unwrap();
        graph.top_levels = vec![];
        (state, ctx, graph)
    }

    /// Helper: read all available lines from a UnixStream reader.
    fn read_lines(stream: &std::os::unix::net::UnixStream) -> Vec<String> {
        stream
            .set_nonblocking(true)
            .expect("set_nonblocking failed");
        let reader = BufReader::new(stream);
        reader.lines().map_while(|l| l.ok()).collect()
    }

    /// A stand-in for `mip`'s user-policy gate (which lives in `mip`, behind
    /// the [`crate::TaskPatchGate`] hook): it refuses a task that declares
    /// the entry `deny`, drops the entry `ignore`, and lets the rest through.
    #[derive(Debug)]
    struct TestGate {
        deny: &'static str,
        ignore: &'static str,
    }

    impl crate::TaskPatchGate for TestGate {
        fn gate(
            &self,
            _ctx: &Context,
            task_name: &str,
            mut task: mfile::Task,
        ) -> Result<crate::GatedTask, Error> {
            let declares =
                |p: &EnvPatches, e: &str| p.dir.contains_key(e) || p.file.contains_key(e);
            if declares(&task.patch, self.deny) {
                return Err(Error::Other(anyhow::anyhow!(
                    "task `{task_name}` declares `{}`: policy denied it (test gate)",
                    self.deny
                )));
            }
            let mut ignored = Vec::new();
            if declares(&task.patch, self.ignore) {
                task.patch.dir.remove(self.ignore);
                task.patch.file.remove(self.ignore);
                ignored.push(self.ignore.to_owned());
            }
            Ok(crate::GatedTask { task, ignored })
        }
    }

    /// The fixture's denied entry, which task `peek-denied` declares.
    const DENIED: &str = "/min-test-1128-denied";

    /// A [`TestGate`] that denies `deny` and ignores `ignore`.
    fn test_gate(deny: &'static str, ignore: &'static str) -> TaskPatchPolicy {
        TaskPatchPolicy::Gated(std::sync::Arc::new(TestGate { deny, ignore }))
    }

    /// Helper: a Context over the `patchrepo` fixture, whose task
    /// `peek-denied` declares `patch.dir."/min-test-1128-denied"`, built with
    /// `policy` (inbox#1128). Returns the state dir, which must outlive the
    /// context.
    fn setup_patchrepo_ctx(policy: TaskPatchPolicy) -> (TempDir, Context) {
        let state = tempdir().unwrap();
        let manifest_dir =
            std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).to_path_buf();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(manifest_dir.join("testdata").join("patchrepo"))
            .with_stdlib_dir(manifest_dir.join("../stdlib/minimal-ncl"))
            .with_no_fetch(true)
            .with_task_patch_policy(policy)
            .build()
            .unwrap();
        (state, Context::new(config).unwrap())
    }

    /// The nested-run path to inbox#1128: a sandbox sends `run%<task>` over
    /// `/run/minenv_sock` for a project task whose patch the context's gate
    /// refuses. The channel passes the task through the same hook `mip run
    /// <task>` does and reports the refusal, before any environment is built
    /// for it. `mip`'s tests cover the user-policy gate itself.
    #[test]
    fn env_channel_nested_run_refuses_a_denied_patch() {
        let (state_dir, mut ctx) = setup_patchrepo_ctx(test_gate(DENIED, ""));
        let mut graph = ctx.graph_from_all_packages().unwrap();
        graph.top_levels = vec![];
        let mut chan = EnvChannel {
            graph: &mut graph,
            ctx: &mut ctx,
            task_name: "outer".to_string(),
            state_dir: state_dir.path().to_path_buf(),
            has_packages: HashSet::new(),
            ot: None,
            daemon_id: None,
        };

        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let rootfs = tempdir().unwrap();
        chan.handle(&mut ours, "run%peek-denied", rootfs.path());
        drop(ours);

        let lines = read_lines(&theirs);
        let text = lines.join("\n");
        assert!(
            text.contains("policy denied"),
            "unexpected output: {lines:?}"
        );
        assert!(text.contains(DENIED), "unexpected output: {lines:?}");
        assert!(
            lines.last().is_some_and(|l| l.starts_with("error:")),
            "the channel reports a failure: {lines:?}"
        );
    }

    /// The hook both paths call: under the daemon's default, `Ungated`, the
    /// task comes back with its patches as declared (inbox#602 is the
    /// daemon's); under `Gated` the context's gate decides, refusing an entry
    /// or dropping one as ignored. A task without patches passes either way,
    /// without reaching the gate.
    #[test]
    fn the_task_patch_gate_follows_the_context_policy() {
        for (policy, refused) in [
            (TaskPatchPolicy::Ungated, false),
            (test_gate(DENIED, ""), true),
        ] {
            let (_state, mut ctx) = setup_patchrepo_ctx(policy.clone());
            let graph = ctx.graph_from_all_packages().unwrap();
            let (task, graph) = ctx.task(graph, "peek-denied").unwrap().unwrap();
            let declared = task.patch.clone();
            match crate::gate_task_patches(&ctx, "peek-denied", task) {
                Ok(gated) => {
                    assert!(!refused, "{policy:?} let a denied patch through");
                    assert_eq!(gated.task.patch, declared);
                    assert!(gated.ignored.is_empty());
                }
                Err(e) => {
                    assert!(refused, "{policy:?} refused: {e}");
                    assert!(format!("{e}").contains("policy denied"), "{e}");
                }
            }
            let (task, _) = ctx.task(graph, "no-patches").unwrap().unwrap();
            let gated = crate::gate_task_patches(&ctx, "no-patches", task).unwrap();
            assert!(gated.task.patch.dir.is_empty() && gated.task.patch.file.is_empty());
        }

        // An entry the gate ignores is dropped from the task and reported.
        let (_state, mut ctx) = setup_patchrepo_ctx(test_gate("", DENIED));
        let graph = ctx.graph_from_all_packages().unwrap();
        let (task, _) = ctx.task(graph, "peek-denied").unwrap().unwrap();
        let gated = crate::gate_task_patches(&ctx, "peek-denied", task).unwrap();
        assert!(!gated.task.patch.dir.contains_key(DENIED));
        assert_eq!(gated.ignored, vec![DENIED.to_owned()]);
        let notice = gated.ignored_notice("peek-denied").unwrap();
        assert!(notice.contains(DENIED), "{notice}");
    }

    #[test]
    fn env_channel_errs_unknown_command() {
        let (state_dir, mut ctx, mut graph) = setup_ctx_and_graph();
        let mut chan = EnvChannel {
            graph: &mut graph,
            ctx: &mut ctx,
            task_name: "test-task".to_string(),
            state_dir: state_dir.path().to_path_buf(),
            has_packages: HashSet::new(),
            ot: None,
            daemon_id: None,
        };

        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let rootfs = tempdir().unwrap();
        chan.handle(&mut ours, "garbage-input", rootfs.path());
        drop(ours);

        let lines = read_lines(&theirs);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].contains("error: unhandled input 'garbage-input'"),
            "unexpected output: {:?}",
            lines
        );
    }

    #[test]
    fn env_channel_search() {
        let (state_dir, mut ctx, mut graph) = setup_ctx_and_graph();
        let mut chan = EnvChannel {
            graph: &mut graph,
            ctx: &mut ctx,
            task_name: "test-task".to_string(),
            state_dir: state_dir.path().to_path_buf(),
            has_packages: HashSet::new(),
            ot: None,
            daemon_id: None,
        };

        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let rootfs = tempdir().unwrap();
        // "uroot" is a known package in the fakerepo fixture
        chan.handle(&mut ours, "search%uroot", rootfs.path());
        drop(ours);

        let lines = read_lines(&theirs);
        assert!(
            lines.iter().any(|l| l.contains("uroot")),
            "expected 'uroot' in search results, got: {:?}",
            lines
        );
    }

    #[test]
    fn env_channel_add_session_errs_unknown_pkg() {
        let (state_dir, mut ctx, mut graph) = setup_ctx_and_graph();
        let mut chan = EnvChannel {
            graph: &mut graph,
            ctx: &mut ctx,
            task_name: "test-task".to_string(),
            state_dir: state_dir.path().to_path_buf(),
            has_packages: HashSet::new(),
            ot: None,
            daemon_id: None,
        };

        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let rootfs = tempdir().unwrap();
        chan.handle(&mut ours, "add-session%nonexistent-pkg-xyz", rootfs.path());
        drop(ours);

        let lines = read_lines(&theirs);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].contains("error: no such package"),
            "unexpected output: {:?}",
            lines
        );
    }

    #[test]
    fn env_channel_add_session() {
        let (state_dir, mut ctx, mut graph) = setup_ctx_and_graph();
        let rootfs = ctx.daemon.cache.temp_dir().unwrap();
        let mut chan = EnvChannel {
            graph: &mut graph,
            ctx: &mut ctx,
            task_name: "test-task".to_string(),
            state_dir: state_dir.path().to_path_buf(),
            has_packages: HashSet::new(),
            ot: None,
            daemon_id: None,
        };

        assert!(!std::fs::exists(rootfs.path().join("bin")).unwrap());

        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        chan.handle(&mut ours, "add-session%uroot", rootfs.path());
        drop(ours);

        let lines = read_lines(&theirs);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].contains("msg:Installed uroot"),
            "unexpected output: {:?}",
            lines
        );
        assert_eq!(
            chan.has_packages,
            HashSet::from_iter([*chan.graph.by_name("uroot").unwrap()])
        );
        assert!(std::fs::exists(rootfs.path().join("bin")).unwrap());
    }

    /// A `set_env:` line hands the helper a variable name that began as
    /// package metadata. Bash evaluates the name of a `declare`d variable
    /// for array subscripts, so a crafted one — `X[$(touch /tmp/pwned)]` —
    /// runs the command in the user's live shell. The helper must refuse
    /// such a name without evaluating it, while still exporting the valid
    /// names around it. The minimald helper has the same guard with the
    /// same test; this is mctx's copy.
    #[cfg(unix)]
    #[test]
    fn a_set_env_line_with_a_crafted_name_is_refused_not_evaluated() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempdir().unwrap();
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
    /// The minimald helper has the same test.
    #[cfg(unix)]
    #[test]
    fn a_set_env_line_writes_the_global_even_when_a_local_shares_its_name() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempdir().unwrap();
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

    /// #4284: a SIGINT, SIGTERM or SIGHUP sent to the nested `min task run`
    /// alone, and not to its socat, ends socat too, so the connection to
    /// the daemon closes, and the command exits with 128 + signal. Nothing
    /// stops the nested task when that connection closes yet: this proves
    /// only the helper's half. The minimald helper has the same test.
    #[cfg(target_os = "linux")]
    #[test]
    fn min_helper_run_interrupted_alone_ends_its_socat() {
        use std::os::unix::fs::PermissionsExt as _;

        // Whether process `pid` still runs: it exists and is no zombie.
        let runs = |pid: u32| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    stat.rsplit_once(')')
                        .and_then(|(_, rest)| rest.split_whitespace().next().map(|s| s != "Z"))
                })
                .unwrap_or(false)
        };
        let signal = |signal: &str, pid: u32| {
            std::process::Command::new("bash")
                .arg("-c")
                .arg(format!("kill -{signal} {pid}"))
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        };

        let tmp = tempdir().unwrap();
        let helper = tmp.path().join("min_helper.sh");
        std::fs::write(&helper, MIN_SCRIPT).unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let pidfile = tmp.path().join("socat.pid");
        // A socat stand-in that reads the request and then waits, as the
        // real one does while the task runs. `exec` keeps its pid.
        let socat = bin.join("socat");
        std::fs::write(
            &socat,
            format!(
                "#!/bin/sh\necho $$ > '{}'\nIFS= read -r line\nexec sleep 600\n",
                pidfile.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        // Waits up to ten seconds for `child` to exit. `None` when it
        // still runs.
        let wait_within = |child: &mut std::process::Child| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    return Some(status);
                }
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        };

        for (name, code) in [("TERM", 143), ("INT", 130), ("HUP", 129)] {
            let _ = std::fs::remove_file(&pidfile);
            // Files, not pipes: a socat the helper leaves behind would hold
            // a pipe open, and the test would wait for it instead of
            // failing.
            let stderr_path = tmp.path().join(format!("stderr-{name}"));
            let Ok(mut child) = std::process::Command::new("bash")
                .arg(&helper)
                .args(["task", "run", "slow"])
                .env("PATH", &path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::fs::File::create(&stderr_path).unwrap())
                .spawn()
            else {
                eprintln!("no bash to run the min helper with — skipping");
                return;
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let socat_pid: u32 = loop {
                if let Some(pid) = std::fs::read_to_string(&pidfile)
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                {
                    break pid;
                }
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("SIG{name}: no socat");
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            // Ends the fixture's processes, so a failure leaves none.
            let end_fixture = |child: &mut std::process::Child| {
                let _ = child.kill();
                let _ = child.wait();
                signal("KILL", socat_pid);
            };
            // Let the helper reach its read of the daemon's answer.
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(signal(name, child.id()), "SIG{name}: kill");
            let status = wait_within(&mut child);
            let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            let Some(status) = status else {
                end_fixture(&mut child);
                panic!("SIG{name}: the helper did not exit: {stderr}");
            };
            if status.code() != Some(code) {
                end_fixture(&mut child);
            }
            assert_eq!(status.code(), Some(code), "SIG{name}: {stderr}");
            assert!(stderr.is_empty(), "SIG{name}: {stderr}");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while runs(socat_pid) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if runs(socat_pid) {
                signal("KILL", socat_pid);
                panic!("SIG{name}: socat still runs, so the connection stays open");
            }
        }
    }

    /// #4284: a signal that reaches a nested `run` after it started socat
    /// and before it recorded socat's pid is held back, and acted on once
    /// the pid is known: socat is ended, and the command exits with 128 +
    /// signal. That window is in the shell, between a fork and an
    /// assignment, and no stand-in can hold it open, so this drives the two
    /// steps the helper takes around it, with the signal sent inside. The
    /// minimald helper has the same test.
    #[cfg(target_os = "linux")]
    #[test]
    fn min_helper_run_acts_on_a_signal_held_back_while_socat_starts() {
        let tmp = tempdir().unwrap();
        let helper = tmp.path().join("min_helper.sh");
        std::fs::write(&helper, MIN_SCRIPT).unwrap();
        let pidfile = tmp.path().join("socat.pid");
        let alive = |pid: u32| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    stat.rsplit_once(')')
                        .and_then(|(_, rest)| rest.split_whitespace().next().map(|s| s != "Z"))
                })
                .unwrap_or(false)
        };
        let kill = |pid: u32| {
            let _ = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!("kill -KILL {pid}"))
                .status();
        };
        for (name, code) in [("INT", 130), ("TERM", 143), ("HUP", 129)] {
            let _ = std::fs::remove_file(&pidfile);
            let Ok(mut child) = std::process::Command::new("bash")
                .arg("-c")
                .arg(format!(
                    ". '{}'; f() {{ local __min_pending='' sock_pid=''; __min_defer_signals; \
                     kill -{name} $$; sleep 600 & sock_pid=$!; echo \"$sock_pid\" > '{}'; \
                     __min_arm_signals; echo NOT-ENDED; }}; f",
                    helper.display(),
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
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let status = loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break Some(status);
                }
                if std::time::Instant::now() >= deadline {
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            let socat: Option<u32> = std::fs::read_to_string(&pidfile)
                .ok()
                .and_then(|s| s.trim().parse().ok());
            let end_fixture = |child: &mut std::process::Child| {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(pid) = socat {
                    kill(pid);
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
            while alive(pid) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if alive(pid) {
                end_fixture(&mut child);
                panic!("SIG{name}: the held-back signal left socat running");
            }
        }
    }

    /// A nested `min task run` whose connection fails says so and exits
    /// non-zero. The daemon sends no end line for a run, so socat's own
    /// status is the only sign. A run that ends well prints nothing extra.
    #[test]
    fn min_helper_run_reports_a_failed_connection() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempdir().unwrap();
        let helper = tmp.path().join("min_helper.sh");
        std::fs::write(&helper, MIN_SCRIPT).unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let socat = bin.join("socat");
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        for (stand_in, want_code, want_stdout, want_stderr) in [
            (
                "#!/bin/sh\necho 'socat[1] E connect(5, AF=1 \"/run/minenv_sock\", 18): No such file or directory' >&2\nexit 1\n",
                1,
                "",
                "No such file or directory",
            ),
            (
                "#!/bin/sh\nIFS= read -r line\necho 'msg:task output'\n",
                0,
                "task output\n",
                "",
            ),
        ] {
            std::fs::write(&socat, stand_in).unwrap();
            std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
            let Ok(out) = std::process::Command::new("bash")
                .arg(&helper)
                .args(["task", "run", "build"])
                .env("PATH", &path)
                .stdin(std::process::Stdio::null())
                .output()
            else {
                eprintln!("no bash to run the min helper with — skipping");
                return;
            };
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(want_code), "{stand_in}: {stderr}");
            assert_eq!(stdout, want_stdout, "{stand_in}");
            if want_stderr.is_empty() {
                assert!(stderr.is_empty(), "{stand_in}: {stderr}");
            } else {
                assert!(stderr.contains(want_stderr), "{stand_in}: {stderr}");
            }
        }
    }
}
