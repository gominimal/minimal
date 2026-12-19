use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::Permissions,
    io::Write,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
};

use crate::commands::{self, BoxKind, InBoxCommand, TaskRunArgs, TaskRunRequest};
use crate::{AddDepMode, Context, Error, TaskAttachmentPolicy};
use futures::stream::StreamExt;
use graph::{BuildSpecRef, Graph, SetupForPackages, Transitives, TransitivesDep};
use mfile::{EnvAttachments, EnvVarValue};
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
    fn install(
        &mut self,
        pkgs: &Vec<(&str, BuildSpecRef)>,
        stream: &mut UnixStream,
        rootfs: &Path,
    ) {
        let names: Vec<&str> = pkgs.iter().map(|t| t.0).collect();
        if pkgs
            .iter()
            .all(|(_n, bsr)| self.graph.top_levels.contains(bsr))
        {
            writeln!(stream, "{}", already_installed(&names)).ok();
            return;
        }

        let mut new_graph = self.graph.clone();
        pkgs.iter().for_each(|(_n, bsr)| {
            if !new_graph.top_levels.contains(bsr) {
                new_graph.top_levels.push(*bsr);
            }
        });
        let transitives = Transitives::for_toplevels(
            &new_graph,
            pkgs.iter().map(|(_n, bsr)| *bsr).collect(),
            false,
        );
        let setup = match SetupForPackages::build(
            &new_graph,
            transitives
                .keys()
                .filter(|bsr| !self.has_packages.contains(bsr)),
        ) {
            Ok(setup) => setup,
            Err(e) => {
                writeln!(stream, "{}", install_failed(&names, &e)).ok();
                return;
            }
        };
        if let Some(refusal) = host_attachment_refusal(&names, &setup) {
            for line in refusal {
                writeln!(stream, "{line}").ok();
            }
            return;
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        if let Err(e) = rt.block_on(self.ctx.build_graph(&new_graph, false, None)) {
            writeln!(stream, "{}", install_failed(&names, &e)).ok();
            return;
        };

        for want_dir in setup.state_dirs {
            if let Err(e) = std::fs::create_dir_all(self.state_dir.join(want_dir)) {
                writeln!(stream, "{}", install_failed(&names, &e)).ok();
                return;
            }
        }
        let env_vars = setup.env_vars;
        for bsr in transitives.keys() {
            if !self.has_packages.insert(*bsr) {
                continue;
            }
            let dir = match self.ctx.daemon.cache.read_dir(&new_graph.spec_hash(bsr)) {
                Ok(entry) => entry.path().to_path_buf(),
                Err(e) => {
                    writeln!(stream, "{}", install_failed(&names, &e)).ok();
                    return;
                }
            };
            if let Err(e) = common::hardlink_dir_contents(&dir, rootfs) {
                let error = format!("hardlinking: {e}");
                writeln!(stream, "{}", install_failed(&names, &error)).ok();
                return;
            }
        }
        for (k, v) in &env_vars {
            let line = set_env_line(k, v).unwrap_or_else(|refusal| refusal);
            writeln!(stream, "{line}").ok();
        }
        writeln!(stream, "{}", installed(&names)).ok();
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

    fn run_check(&mut self, stream: &mut UnixStream, _rootfs: &Path, args: &str) {
        let args = match CheckArgs::parse(args) {
            Ok(args) => args,
            Err(refusal) => {
                write_error_end(stream, &refusal.to_string());
                return;
            }
        };
        let mut check_ctx = match self.ctx.cloned_reinit() {
            Err(e) => return write_check_end(stream, false, &e.to_string()),
            Ok(ctx) => ctx,
        };
        let Some(upstream_dir) = check_ctx.minimal_file().dir_path().map(Path::to_path_buf) else {
            return write_check_end(stream, false, CHECK_NO_PROJECT);
        };
        let graph = match check_ctx.graph_from_all_packages() {
            Err(e) => return write_check_end(stream, false, &e.to_string()),
            Ok(g) => g,
        };

        let checks_stream = check::run_checks(
            args.packages.then(|| upstream_dir.join("packages")),
            args.stacks.then(|| upstream_dir.join("stacks")),
            check::CheckCtx::new(
                args.names,
                vec![],
                args.fix,
                Some(std::sync::Arc::new(tokio::sync::RwLock::new(graph))),
                check_ctx.stdlib_dir().to_path_buf(),
                check_ctx.local_cache(),
                self.ot.clone(),
                self.daemon_id.clone(),
            ),
        );
        let mut checks_stream = match checks_stream {
            Err(e) => return write_check_end(stream, false, &check_failed(&e)),
            Ok(res_stream) => res_stream,
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = rt.block_on(async {
            let mut failed = false;
            while let Some((object, result)) = checks_stream.next().await {
                let results = result?;
                failed |= results
                    .iter()
                    .any(|r| matches!(r.verdict, check::CheckVerdict::Fail));
                write_msg_lines(stream, check_object_lines(&object, &results));
            }
            Ok::<bool, check::Error>(failed)
        });
        match outcome {
            Ok(false) => write_check_end(stream, true, CHECK_PASSED),
            Ok(true) => write_check_end(stream, false, CHECK_SOME_FAILED),
            Err(e) => write_check_end(stream, false, &check_failed(&e)),
        }
    }

    fn run_patched_pkg(&mut self, stream: &mut UnixStream, _rootfs: &Path, pkg_name: &str) {
        let mut build_ctx = match self.ctx.cloned_reinit() {
            Err(e) => return commands::write_error_tagged(&e, stream, "msg"),
            Ok(ctx) => ctx,
        };
        let graph = match build_ctx.graph_from_package_names([pkg_name]) {
            Err(e) => return commands::write_error_tagged(&e, stream, "msg"),
            Ok(g) => g,
        };

        let bsr = graph.top_levels[0];
        // In a box, a patched build's spec is one the box can change, so it runs in a build box
        // on the box's own rules and looks up nothing, as the daemon's patched build does. With
        // no build boxes, as on the client, it stays the caller's own traffic.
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
                // The error names no flag, because the in-sandbox `min` helper takes none.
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
            writeln!(
                stream,
                "{}",
                patched_build_failed(pkg_name, &format!("{e:#}"))
            )
            .ok();
            return;
        };
        writeln!(
            stream,
            "{}",
            patched_build_written(&graph.spec_hash(&bsr).patched_slot().0)
        )
        .ok();
    }

    /// Runs a task from the project for the in-box `min task run`, and ends
    /// with an `exit:` line that carries its exit code, as every kind of box
    /// does.
    fn run_task(&mut self, stream: &mut UnixStream, request: TaskRunRequest) {
        let task_name = request.task.as_str();
        let relays = request.relays_exit();
        // A relaying helper prints `err:` lines on stderr, and an older one
        // prints only `msg:` lines.
        let note_tag = if relays { "err" } else { "msg" };
        let refuse = |stream: &mut UnixStream, e: &Error| {
            commands::write_error_tagged(e, stream, note_tag);
            commands::relay_refusal_exit(stream, relays, task_name, commands::refusal_exit_code(e));
        };
        let refuse_usage = |stream: &mut UnixStream, line: &str| {
            writeln!(stream, "{line}").ok();
            commands::relay_refusal_exit(stream, relays, task_name, commands::EXIT_USAGE);
        };

        let mut build_ctx = match self.ctx.cloned_reinit() {
            Err(e) => return refuse(stream, &e),
            Ok(ctx) => ctx,
        };

        // An `echo` task carries its whole output in its declaration, so it needs no package
        // graph or sandbox. Only mfile-local tasks are matched here. A stack-provided echo task
        // takes the sandboxed path below.
        if let Some(task) = build_ctx.minimal_file().task(task_name)
            && task.action.as_echo().is_some()
        {
            if relays && request.invalid_arg {
                return refuse_usage(stream, &commands::invalid_arg_refusal(task_name));
            }
            let parsed_args = if task.args.is_empty() {
                None
            } else {
                match parse_run_args(&task.args, task_name, &request.args) {
                    Err(lines) => {
                        for line in lines {
                            writeln!(stream, "{note_tag}:{line}").ok();
                        }
                        return refuse_usage(stream, "error: failed parsing arguments for task");
                    }
                    Ok(args) => Some(args),
                }
            };
            match crate::interpolate_task_strings(&task, parsed_args.as_ref()) {
                Err(e) => refuse(stream, &e),
                // `msg:` framing matches how task stdout lines reach the client.
                Ok(t) => {
                    writeln!(stream, "msg:{}", t.action.as_echo().unwrap_or_default()).ok();
                    commands::end_task_run(stream, relays, note_tag, task_name, Ok(true), None);
                }
            }
            return;
        }

        let graph = match build_ctx.graph_from_all_packages() {
            Err(e) => return refuse(stream, &e),
            Ok(g) => g,
        };
        let task = match build_ctx.task(graph, task_name) {
            Err(e) => return refuse(stream, &e),
            Ok(v) => v,
        };
        let (task, mut graph) = match task {
            None => {
                writeln!(stream, "{}", commands::no_such_task(task_name)).ok();
                return commands::relay_refusal_exit(
                    stream,
                    relays,
                    task_name,
                    commands::EXIT_NOT_FOUND,
                );
            }
            Some((t, g)) => (t, g),
        };
        // The same `[patches]` gate `mip run <task>` applies, before the task's attachments reach
        // `make_env`. A nested `run` is another way to run a project task by name, so without
        // the gate it would get past the policy.
        let mut task = match crate::gate_task_attachments(&build_ctx, task_name, task) {
            Err(e) => return refuse(stream, &e),
            Ok(gated) => {
                if let Some(notice) = gated.ignored_notice(task_name) {
                    writeln!(stream, "{note_tag}:{notice}").ok();
                }
                gated.task
            }
        };
        // Checked once the task is found, so a missing task is refused as
        // missing whatever its arguments hold.
        if relays && request.invalid_arg {
            return refuse_usage(stream, &commands::invalid_arg_refusal(task_name));
        }
        let parsed_args = if !task.args.is_empty() {
            Some(match parse_run_args(&task.args, task_name, &request.args) {
                Err(lines) => {
                    for line in lines {
                        writeln!(stream, "{note_tag}:{line}").ok();
                    }
                    return refuse_usage(stream, "error: failed parsing arguments for task");
                }
                Ok(args) => args,
            })
        } else {
            None
        };
        // The caller's own values fill the task's `inherit` variables, as in
        // every kind of box.
        if relays
            && let Err(name) =
                commands::inherit_from_caller(&mut task.vars, &request.env, &request.invalid_env)
        {
            return refuse_usage(stream, &commands::inherit_refusal(task_name, &name));
        }
        let start_dir = if task.inherit_cwd {
            let root = std::env::current_dir().ok();
            match (root, request.cwd.as_deref()) {
                (Some(root), Some(cwd)) => match start_dir_in_task_box(cwd, &root) {
                    Ok(dir) => Some(dir),
                    Err(notice) => {
                        writeln!(stream, "{note_tag}:{notice}").ok();
                        Some(root)
                    }
                },
                (root, _) => root,
            }
        } else {
            None
        };
        let forward_stdin = relays && request.stdin;
        tracing::info!(
            task = %task_name,
            stdin_forwarded = forward_stdin,
            "in-box task run starts",
        );
        let started: StartedStdin = std::sync::Arc::new(std::sync::Mutex::new(None));

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let result: Result<bool, Error> = rt.block_on(async {
            let mut env = build_ctx
                .make_env(
                    task_name,
                    &mut graph,
                    start_dir,
                    task.state_key.as_ref(),
                    Some(&task.attachment),
                    Some(&task.vars),
                    task.packages.clone(),
                    // A nested `min task` inside a bound-dir sandbox: paths are mirrored
                    // one-for-one and `sandbox` gave this process the outer environment's
                    // `HOME`, so the ambient home is the outer home.
                    AttachmentHome::Ambient,
                )
                .await?;

            let (interactive, invocations) =
                env.task_invocations(&task, parsed_args.as_ref()).await?;
            if interactive {
                refuse_usage(
                    stream,
                    "error: cannot run interactive tasks from within an environment",
                );
                return Ok(false);
            }

            let options = sandbox::RunOptions {
                stdin: if forward_stdin {
                    Some(forwarded_stdin_slot(stream, started.clone())?)
                } else {
                    None
                },
                ..sandbox::RunOptions::default()
            };
            let (mut stdout_writer, mut stderr_writer) =
                StreamWriter::pair_tagged(stream, note_tag);
            let ran = env
                .run_with_options(
                    invocations,
                    Some(&mut stdout_writer),
                    Some(&mut stderr_writer),
                    options,
                )
                .await;
            stdout_writer.finish_line();
            stderr_writer.finish_line();
            ran.map(|()| true)
        });

        let mut forwarded = match started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            Some(Ok(stdin)) => {
                // The task ended, so a read of the forwarded stdin that
                // fails now does not fail the run.
                stdin.task_ended();
                Some(stdin)
            }
            Some(Err(e)) => {
                let result = Err(commands::forwarded_stdin_error(&e));
                return commands::end_task_run(stream, relays, note_tag, task_name, result, None);
            }
            None => None,
        };
        commands::end_task_run(
            stream,
            relays,
            note_tag,
            task_name,
            result,
            forwarded.as_mut(),
        );
        if let Some(forwarded) = forwarded {
            forwarded.finish(commands::FORWARDED_STDIN_CLOSE_WAIT);
        }
    }
}

impl sandbox::Channel for EnvChannel<'_> {
    fn handle(&mut self, stream: &mut UnixStream, line: &str, rootfs: &Path) {
        self.handle_raw(stream, line, None, rootfs);
    }

    fn handle_lossy(&mut self, stream: &mut UnixStream, line: &str, raw: &[u8], rootfs: &Path) {
        self.handle_raw(stream, line, Some(raw), rootfs);
    }
}

impl EnvChannel<'_> {
    /// Answers one request line. `raw` is the line as the box sent it, when
    /// `line` is its lossy decode.
    fn handle_raw(
        &mut self,
        stream: &mut UnixStream,
        line: &str,
        raw: Option<&[u8]>,
        rootfs: &Path,
    ) {
        // A box of a task records no telemetry of its own, so the prefix is
        // only removed.
        let line = InBoxRequest::split(line).request;
        let (command, data) = match commands::parse(line, BoxKind::Task) {
            Ok(request) => request,
            Err(refusal) => {
                writeln!(stream, "{refusal}").ok();
                return;
            }
        };
        let add_dep = match command {
            InBoxCommand::AddSession => match self.parse_pkgs_line(data) {
                Err(n) => {
                    writeln!(stream, "{}", no_such_package(n)).ok();
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream, rootfs);
                    Some((AddDepMode::SessionPackages, pkgs))
                }
            },
            InBoxCommand::AddBuild => match self.parse_pkgs_line(data) {
                Err(n) => {
                    writeln!(stream, "{}", no_such_package(n)).ok();
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream, rootfs);
                    Some((AddDepMode::BuildPackages, pkgs))
                }
            },
            InBoxCommand::AddRuntime => match self.parse_pkgs_line(data) {
                Err(n) => {
                    writeln!(stream, "{}", no_such_package(n)).ok();
                    None
                }
                Ok(pkgs) => {
                    self.install(&pkgs, stream, rootfs);
                    Some((AddDepMode::RuntimePackages, pkgs))
                }
            },
            InBoxCommand::AddTask => match self.parse_pkgs_line(data) {
                Err(n) => {
                    writeln!(stream, "{}", no_such_package(n)).ok();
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
            InBoxCommand::Search => {
                write_search(self.graph, data, stream);
                None
            }
            InBoxCommand::Check => {
                self.run_check(stream, rootfs, data);

                None
            }
            InBoxCommand::PatchedPkg => {
                self.run_patched_pkg(stream, rootfs, data);

                None
            }
            InBoxCommand::Run => {
                let mut request = TaskRunRequest::parse(data);
                if let Some(data) = raw
                    .map(request_bytes)
                    .and_then(|raw| raw.splitn(2, |b| *b == b'%').nth(1))
                {
                    request.mark_invalid_bytes(data);
                }
                self.run_task(stream, request);
                None
            }
            InBoxCommand::AddTransient
            | InBoxCommand::Build
            | InBoxCommand::Materialize
            | InBoxCommand::NetExpose
            | InBoxCommand::NetExposePublic => {
                writeln!(stream, "{}", commands::unknown_command(line, BoxKind::Task)).ok();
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
            write_error_end(stream, &e.to_string());
        }
    }
}

/// How the sandbox's working directory is laid out.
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

/// Retargets a mapping inside `home` or `working` to the matching path under its mount. The
/// longer of the two bases wins when one is nested in the other.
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
    pub attachments: Option<&'a EnvAttachments>,
    /// The home directory `~/`-rooted attachment paths expand against, and that
    /// the sandbox reports as `$HOME`.
    pub home: AttachmentHome,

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

/// Places the sandbox `config` in `leaf`, the classifier leaf of the box a task runs for. The
/// sandbox's pre-exec closure joins every invocation to the leaf, so the task gets its box's
/// egress. With no leaf, `config` is unchanged.
pub(crate) fn place_in_classifier_leaf(
    config: sandbox::config::Config,
    leaf: Option<sandbox::config::ClassifierLeaf>,
) -> sandbox::config::Config {
    match leaf {
        Some(leaf) => config.with_classifier_leaf(leaf),
        None => config,
    }
}

/// Returns a clone of `task` with every action string interpolated against its parameters,
/// `task_packages` plus any `parsed_args`.
///
/// Argument values are data, never code:
///
/// - An `exec` single string is split into argv words first, with every string value standing
///   in as an opaque token, and each value then fills in the one word its reference sits in. A
///   value never adds, removes or splits a word, however the reference is quoted. The result is
///   a list-form `exec`, so no shell runs.
/// - A `bash` script never has a value spliced into it. A string reference expands to the shell
///   variable `${MIN_ARG_<NAME>}`, which [`task_arg_env`] binds in the action's environment.
/// - `echo`, list-form `exec` and `cmdcmd` actions take values verbatim, because their runners
///   start no shell.
///
/// Numbers, booleans and enum values keep their real values in every action, because number and
/// boolean text cannot carry shell syntax and an enum value is one the author permits. Only
/// string values stand in as a token or a variable reference while the Nickel expression
/// evaluates, so an expression that compares, measures or parses a string argument does not see
/// its value.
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
    /// The command as one sandbox invocation.
    #[must_use]
    pub fn into_invocation(self) -> Invocation {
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
    match task_command(task, parsed.as_ref()).map_err(RunCommandError::Other)? {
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

/// The interpolated argv of `task` for arguments already parsed, with a
/// `bash` action's argument variables. `None` for `cmdcmd`. An empty program
/// is returned as is.
///
/// # Errors
///
/// The action's strings do not evaluate, or its argument variables collide.
pub fn task_command(
    task: &mfile::Task,
    parsed_args: Option<&args::ArgsSet>,
) -> Result<Option<RunCommand>, Error> {
    let mapped = interpolate_task_strings(task, parsed_args)?;
    let Some((program, args)) = mapped.exec_and_args() else {
        return Ok(None);
    };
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

/// Names the package that declared an attachment path, or the task when the path came from the task's
/// own `attachment` table.
fn declared_by(packages: &BTreeMap<String, String>, declared: &str, task: &str) -> String {
    match packages.get(declared) {
        Some(p) => format!("package `{p}`"),
        None => format!("task `{task}`"),
    }
}

/// The mappings in `attachment`, the packages' own set, each with the package
/// that declared it, directory entries first, for a context's gate
/// ([`crate::TaskAttachmentGate::gate_package_mappings`]).
fn package_mappings<'a>(
    attachment: &'a EnvAttachments,
    packages: &'a BTreeMap<String, String>,
) -> Vec<crate::PackageMapping<'a>> {
    let dirs = attachment.dir.keys().map(|key| (key, false));
    let files = attachment.file.keys().map(|key| (key, true));
    dirs.chain(files)
        .map(|(key, is_file)| crate::PackageMapping {
            declared: key.as_str(),
            is_file,
            package: packages.get(key).map_or("", String::as_str),
        })
        .collect()
}

/// Refuses a session environment whose attachment set, the packages' mappings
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
fn refuse_session_attachments_outside_home(
    attachment: &EnvAttachments,
    packages: &BTreeMap<String, String>,
    task: &str,
) -> Result<(), Error> {
    let dirs = attachment.dir.keys().map(|key| (key.as_str(), "directory"));
    let files = attachment.file.keys().map(|key| (key.as_str(), "file"));
    let Some((entry, kind)) = dirs.chain(files).find(|(key, _)| !key.starts_with("~/")) else {
        return Ok(());
    };
    let by = declared_by(packages, entry, task);
    tracing::warn!(task, attachment = entry, %by, "refusing an attachment outside the session home");
    Err(Error::Other(anyhow::anyhow!(
        "refused task '{task}': {by} maps in the {kind} `{entry}`, which is not under `~/`, the \
         session's home, and in a session an attachment may name only paths there",
        task = task.escape_debug(),
        entry = entry.escape_debug(),
    )))
}

/// An attachment path in the session home that passes through a symbolic link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SymlinkedAttachment {
    /// The link, relative to the home: the attachment path itself or a parent.
    pub(crate) link: PathBuf,
    /// Where the link points, when it could be read.
    pub(crate) target: Option<PathBuf>,
}

/// Why an attachment path in the session home is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnsafeAttachment {
    ParentDir,
    Symlink(SymlinkedAttachment),
}

/// Finds why the attachment at `path` cannot be mounted from the session `home`,
/// or `None` when nothing on it is unsafe.
///
/// A path with a `..` component is refused wherever it points. The link walk
/// in [`find_symlinked_attachment`] checks the path as written and stops at the
/// first missing component, while the sandbox creates that component and the
/// kernel then resolves the `..` after it, and any link beyond, itself.
pub(crate) fn find_unsafe_attachment(
    home: &Path,
    path: &Path,
) -> std::io::Result<Option<UnsafeAttachment>> {
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Ok(Some(UnsafeAttachment::ParentDir));
    }
    Ok(find_symlinked_attachment(home, path)?.map(UnsafeAttachment::Symlink))
}

/// Finds the first symbolic link on `path` below `home`, walking one component at a time
/// without following any link. `path` has no `..` component, because [`find_unsafe_attachment`]
/// refuses one first.
///
/// A link that stays inside the home is refused too, because the sandbox resolves the mount
/// point through it against a different root than the bind source. A path outside `home` is not
/// the box's to change and is not checked. The walk stops at the first component that does not
/// exist, since a read-write attachment creates the rest. It stops too at a component below a regular
/// file, and the sandbox then fails that attachment with an error that names who declared it.
///
/// The check runs before the sandbox mounts, so it does not catch a link the box makes between
/// this walk and the mount.
pub(crate) fn find_symlinked_attachment(
    home: &Path,
    path: &Path,
) -> std::io::Result<Option<SymlinkedAttachment>> {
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
                return Ok(Some(SymlinkedAttachment {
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

/// The refusal for an attachment through a symbolic link. The box chose the link target, so its
/// control characters are escaped.
pub(crate) fn symlinked_attachment_refusal(
    found: &SymlinkedAttachment,
    declared: &str,
    by: &str,
) -> String {
    let link = found.link.display();
    let target = found
        .target
        .as_ref()
        .map(|t| format!(" to `{}`", printable(&t.to_string_lossy())))
        .unwrap_or_default();
    format!(
        "refused the attachment `{declared}` from {by}: `~/{link}` in the session's home is a \
         symbolic link{target}. An attachment is never mounted through a symbolic link. Replace \
         `~/{link}` in the session with a real directory or file."
    )
}

pub(crate) fn parent_dir_attachment_refusal(declared: &str, by: &str) -> String {
    format!(
        "refused the attachment `{declared}` from {by}: the path contains `..`. An attachment path \
         cannot contain `..`. Declare the attachment without `..`."
    )
}

/// The directory a nested task with `inherit_cwd` starts in, when the caller
/// ran it from `cwd`. Paths in a task box are the host's own, and the start
/// directory is bound read-write into the nested sandbox. So `cwd` is accepted
/// only when it resolves to a directory under `root`, the directory this box
/// runs in. A symlink the box made can point out of `root`, so both paths are
/// resolved before the check.
///
/// # Errors
///
/// Returns the notice to print when `cwd` is not a directory under `root`.
/// The task then starts in `root`.
fn start_dir_in_task_box(cwd: &str, root: &Path) -> Result<PathBuf, String> {
    let notice = || {
        format!(
            "{} is not a directory under {}, so the task runs in {}.",
            printable(cwd),
            printable(&root.to_string_lossy()),
            printable(&root.to_string_lossy()),
        )
    };
    match (root.canonicalize(), Path::new(cwd).canonicalize()) {
        (Ok(root_dir), Ok(dir)) if dir.starts_with(&root_dir) && dir.is_dir() => Ok(dir),
        _ => Err(notice()),
    }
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

/// Refuses the first attachment whose path in the session home has a `..`
/// component or passes through a symbolic link, naming the attachment as it was
/// declared.
fn refuse_unsafe_attachments(
    home: &Path,
    fs_mappings: &[common::FsMapping],
    declarations: &BTreeMap<String, Vec<DeclaredMapping<'_>>>,
    packages: &BTreeMap<String, String>,
    task: &str,
) -> Result<(), Error> {
    for mapping in fs_mappings {
        let path = Path::new(&mapping.host_path);
        let found = find_unsafe_attachment(home, path).map_err(|e| {
            Error::IO(
                "checking an attachment path for symbolic links",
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
            UnsafeAttachment::ParentDir => {
                tracing::warn!(
                    task,
                    attachment = declared,
                    "refusing an attachment path with `..`"
                );
                parent_dir_attachment_refusal(declared, &by)
            }
            UnsafeAttachment::Symlink(link) => {
                tracing::warn!(
                    task,
                    attachment = declared,
                    link = %link.link.display(),
                    "refusing an attachment through a symbolic link in the session home"
                );
                symlinked_attachment_refusal(link, declared, &by)
            }
        };
        return Err(Error::Other(anyhow::anyhow!("{refusal}")));
    }
    Ok(())
}

/// One declared attachment entry, among possibly several that expand to the same host path.
///
/// A directory mapping and a file mapping can expand to the same path. `Config::validate`
/// processes directories first, so a missing read-write directory is created there and a later
/// file mapping at the same path fails as "directory mapped as a file". `is_file` and
/// `read_only` let [`attribute_fs_mapping_error`] pick the entry that caused a given failure.
struct DeclaredMapping<'a> {
    declared: &'a String,
    is_file: bool,
    read_only: bool,
}

/// Expanded path → the declaration(s) of `attachment` behind it, with `~/`
/// expanded against `home`. A declaration that does not expand is left out.
fn attachment_declarations<'a>(
    attachment: &'a EnvAttachments,
    home: Option<&Path>,
) -> BTreeMap<String, Vec<DeclaredMapping<'a>>> {
    attachment
        .dir
        .iter()
        .map(|(declared, setting)| (declared, false, setting))
        .chain(
            attachment
                .file
                .iter()
                .map(|(declared, setting)| (declared, true, setting)),
        )
        .filter_map(|(declared, is_file, setting)| {
            Some((
                EnvAttachments::expand_home(declared, home).ok()?,
                DeclaredMapping {
                    declared,
                    is_file,
                    read_only: matches!(setting, mfile::AttachmentSetting::ReadOnly),
                },
            ))
        })
        .fold(BTreeMap::new(), |mut declarations, (expanded, mapping)| {
            declarations.entry(expanded).or_default().push(mapping);
            declarations
        })
}

/// The mappings of task `task`'s own `attachment` table for a box in the session
/// layout, as [`Env::build`] mounts them for a task it runs there: `~/`
/// expands against the box's `home`, and a mapping inside `home` or
/// `working` lands at the matching path under `/home` or `/workbench`. A
/// attachment path with a `..` component or through a symbolic link in the home
/// is refused, as there.
///
/// # Errors
///
/// A path that does not expand, or one that is refused, named as declared.
pub fn session_attachment_mappings(
    task: &str,
    attachment: &EnvAttachments,
    home: &Path,
    working: &Path,
) -> Result<Vec<common::FsMapping>, Error> {
    let none = BTreeMap::new();
    let fs_mappings = attachment.to_fs_mappings(Some(home)).map_err(|e| {
        Error::Other(anyhow::anyhow!(
            "{e} (declared by {})",
            declared_by(&none, &e.declared, task)
        ))
    })?;
    let declarations = attachment_declarations(attachment, Some(home));
    refuse_unsafe_attachments(home, &fs_mappings, &declarations, &none, task)?;
    Ok(fs_mappings
        .into_iter()
        .map(|m| session_mapping(m, home, working))
        .collect())
}

/// Attributes a sandbox build failure `e` to the entry of task `task`'s own
/// `attachment` table behind it, as [`Env::build`] does: a missing read-only
/// source names the entry as declared. `None` when no entry is behind it.
pub fn session_attachment_error(
    e: &sandbox::Error,
    task: &str,
    attachment: &EnvAttachments,
    home: &Path,
) -> Option<Error> {
    let declarations = attachment_declarations(attachment, Some(home));
    attribute_fs_mapping_error(e, &declarations, &BTreeMap::new(), task)
}

/// Attributes a sandbox fs-mapping failure to the declaration behind the expanded path it
/// names. A read-only mapping is never created, so a missing source surfaces as `"fs mapping"`
/// and gets its own message.
///
/// When several declarations expand to the same path, the match is narrowed by mirroring the
/// check in `Config::validate` that produced `op`, falling back to the first declaration.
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
            format!(
                "{e}; read-only attachment source `{declared}` does not exist (declared by {by})"
            )
        }
        _ => format!("{e}; mapped in by {by}, which declares it as `{declared}`"),
    };
    Some(Error::Other(anyhow::anyhow!(msg)))
}

/// The home directory this environment's `~/`-rooted attachment paths expand against, and that its
/// sandbox reports as `$HOME`.
///
/// The ambient home is wrong inside the guest, where `minimald` is pid 1 with `HOME=/`.
/// Expanding against it puts package-declared files at the root of a read-only rootfs, failing
/// with `EROFS`. So the caller names the home.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AttachmentHome {
    /// The home of the process building the environment (`$HOME`).
    ///
    /// The sandbox mirrors host paths one-for-one (`WdSetup::BoundDir`), so the home a package
    /// means by `~` is the invoking user's, and `sandbox` synthesizes the same home into the
    /// sandbox's passwd. An unset `HOME` leaves no home at all, which is an error for a
    /// `~/`-rooted mapping and fine for anything else.
    #[default]
    Ambient,
    /// The home directory of the `minimald` session this environment belongs to, in the
    /// daemon's filesystem view.
    Session(paths::DaemonAbsPath),
}

impl AttachmentHome {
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
    pub async fn build(
        ctx: &'a mut Context,
        graph: &'a mut Graph,
        args: EnvArgs<'a>,
    ) -> Result<Self, Error> {
        let base_dir = ctx.daemon.config.task_base_dir();

        let SetupForPackages {
            fs_mappings: mut attachment,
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
        if matches!(args.home, AttachmentHome::Ambient)
            && let TaskAttachmentPolicy::Gated(gate) = ctx.daemon.config.task_attachment_policy()
        {
            let mappings = package_mappings(&attachment, &fs_mapping_packages);
            if !mappings.is_empty() {
                gate.gate_package_mappings(args.name, &mappings)?;
            }
        }
        if let Some(p) = args.attachments {
            attachment.union(p);
        }
        if matches!(args.home, AttachmentHome::Session(_)) {
            refuse_session_attachments_outside_home(&attachment, &fs_mapping_packages, args.name)?;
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

        // `~/`-rooted attachment paths expand against the home the caller named (see [`AttachmentHome`]),
        // and the same home goes on to the sandbox as `$HOME` so a mapped-in `~/.claude.json`
        // lands where the process will look for it. A home that cannot hold the file, notably
        // `/` for `minimald` as pid 1 in the guest, is refused with the package named instead of
        // landing the file at the root of a read-only rootfs.
        let home = args.home.resolve();
        let fs_mappings = attachment.to_fs_mappings(home.as_deref()).map_err(|e| {
            Error::Other(anyhow::anyhow!(
                "{e} (declared by {})",
                declared_by(&fs_mapping_packages, &e.declared, args.name)
            ))
        })?;
        // `sandbox` sees only the expanded path, so its fs-mapping failures name a path nobody
        // wrote down. Every declaration at a path is kept, from the merged attachment set including
        // the task's own `attachment` table, for [`attribute_fs_mapping_error`] to name the declared
        // form.
        let declarations = attachment_declarations(&attachment, home.as_deref());

        // A box owns its home, so code it runs can turn any path there into a symbolic link. The
        // sandbox follows such a link for the bind source and resolves the mount point through it
        // as well, so an attachment through a link is mounted somewhere other than where it was
        // declared, or the task fails to start with nothing said. A `..` in an attachment path is
        // refused too, since the walk cannot see past it. Only a session home is the box's. An
        // ambient home is the invoking user's own.
        if matches!(args.home, AttachmentHome::Session(_))
            && let Some(home) = home.as_deref()
        {
            refuse_unsafe_attachments(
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

    /// Ties `dirs` to this env, so they are removed along with it.
    pub(crate) fn associate_tempdirs<I: IntoIterator<Item = TempDir>>(&mut self, dirs: I) {
        self.temp_dirs.extend(dirs);
    }

    /// Resolves the invocations to run for the given task using [`op::TaskEnv`], as well
    /// as whether they need to be in an interactive environment or not.
    pub async fn task_invocations(
        &mut self,
        task: &mfile::Task,
        parsed_args: Option<&args::ArgsSet>,
    ) -> Result<(bool, Vec<Invocation>), Error> {
        if let Some(command) = task_command(task, parsed_args)? {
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

    std::fs::write(
        usr_bin.join("min"),
        min_helper(BoxKind::Task, mfile::legacy::this_release()),
    )?;
    std::fs::set_permissions(
        rootfs.join("usr").join("bin").join("min"),
        Permissions::from_mode(0o0755),
    )?;

    let etc = rootfs.join("etc");
    std::fs::create_dir_all(&etc)?;

    Ok(())
}

/// The line of the `min` helper that [`min_helper`] fills in with the kind of box.
const BOX_KIND_LINE: &str = "__min_box_kind=__MIN_BOX_KIND__\n";

/// The `min` helper script for a box of `kind`, as `release` installs it.
#[must_use]
pub fn min_helper(kind: BoxKind, release: &str) -> String {
    let kind = match kind {
        BoxKind::Session => "session",
        BoxKind::Task => "task",
    };
    commands::helper_for_release(commands::MIN_HELPER, release).replacen(
        BOX_KIND_LINE,
        &format!("__min_box_kind={kind}\n"),
        1,
    )
}

/// One request line from the `min` helper, split from the telemetry prefix
/// the helper may write before it.
///
/// The helper writes `otel%<value>%<method>%<data>` when the box has
/// `MINIMAL_OTEL=off`, else `traceparent%<context>%<method>%<data>` when the
/// box has a `TRACEPARENT`, else the bare `<method>%<data>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InBoxRequest<'a> {
    /// The W3C trace context of a `traceparent%` prefix.
    pub traceparent: Option<&'a str>,
    /// The value of an `otel%` prefix.
    pub otel: Option<&'a str>,
    /// The `<method>%<data>` request after the prefix.
    pub request: &'a str,
}

impl<'a> InBoxRequest<'a> {
    /// Splits `line` into its telemetry prefix and its request.
    #[must_use]
    pub fn split(line: &'a str) -> Self {
        let bare = Self {
            traceparent: None,
            otel: None,
            request: line,
        };
        let Some((name, rest)) = line.split_once('%') else {
            return bare;
        };
        if name != "traceparent" && name != "otel" {
            return bare;
        }
        let Some((value, request)) = rest.split_once('%') else {
            return Self {
                request: rest,
                ..bare
            };
        };
        if name == "traceparent" {
            Self {
                traceparent: Some(value),
                request,
                ..bare
            }
        } else {
            Self {
                otel: Some(value),
                request,
                ..bare
            }
        }
    }
}

/// The `<method>%<data>` bytes of a raw request line, after the prefix that
/// [`InBoxRequest::split`] removes.
#[must_use]
pub fn request_bytes(raw: &[u8]) -> &[u8] {
    let split = |bytes: &'_ [u8]| -> Option<(usize, usize)> {
        let at = bytes.iter().position(|b| *b == b'%')?;
        Some((at, at + 1))
    };
    let Some((name_end, rest_at)) = split(raw) else {
        return raw;
    };
    let name = &raw[..name_end];
    if name != b"traceparent" && name != b"otel" {
        return raw;
    }
    let rest = &raw[rest_at..];
    match split(rest) {
        Some((_, request_at)) => &rest[request_at..],
        None => rest,
    }
}

/// The line an in-box `min add` sends back for a package name the project
/// does not have.
#[must_use]
pub fn no_such_package(name: &str) -> String {
    format!("error: no such package '{name}'")
}

/// The line an in-box `min add` sends when every package of `names` is
/// already in the box.
#[must_use]
pub fn already_installed(names: &[&str]) -> String {
    format!("msg:Already installed: {}", names.join(", "))
}

/// The line an in-box `min add` sends once it has installed `names`.
#[must_use]
pub fn installed(names: &[&str]) -> String {
    format!("msg:Installed {}", names.join(", "))
}

/// The line that ends an in-box `min add` whose install of `names` stopped on
/// `error`. The helper exits 1 on it.
#[must_use]
pub fn install_failed(names: &[&str], error: &dyn std::fmt::Display) -> String {
    error_end_lines(&format!("could not install {}: {error}", names.join(", "))).join("\n")
}

/// The lines an in-box `min add` of `names` sends instead of installing them,
/// when `setup` needs files attached from the host. A running box cannot gain
/// an attachment, so the install stops before it links anything. The last
/// line is an [`install_failed`] line, so the helper exits 1. Returns `None`
/// when `setup` needs no attachment.
#[must_use]
pub fn host_attachment_refusal(names: &[&str], setup: &SetupForPackages) -> Option<Vec<String>> {
    if setup.fs_mappings.dir.is_empty() && setup.fs_mappings.file.is_empty() {
        return None;
    }
    Some(vec![
        "msg:Error: A package needed for this install requires files from your host to be attached,".to_string(),
        "msg:which cannot be performed within a running box.".to_string(),
        "msg:".to_string(),
        format!(
            "msg:Exit the box, run min add {} in the project, and then start the box again.",
            names.join(" ")
        ),
        install_failed(names, &"it needs files attached from the host"),
    ])
}

/// The line an in-box `min add` sends to set `key` to `value` in the box's
/// shell.
///
/// # Errors
///
/// Returns the `msg:` line that refuses the variable. Bash evaluates the
/// subscript of a declared name, so a name that is not a plain variable name
/// runs commands in the shell. The helper refuses a value that starts with
/// `(`, because the shell reads it as an array.
pub fn set_env_line(key: &str, value: &str) -> Result<String, String> {
    if !graph::is_valid_env_var_name(key) {
        return Err(format!(
            "msg:min: refusing to export environment variable with an invalid name: {}",
            commands::one_line(key)
        ));
    }
    if value.starts_with('(') {
        return Err(format!(
            "msg:min: refusing to export {key}: a value starting with ( would be read as an array"
        ));
    }
    Ok(format!("set_env:{key}:{value}"))
}

/// The line an in-box `min package patched-build` sends once the patched
/// build is in the cache under `hash`.
#[must_use]
pub fn patched_build_written(hash: &dyn std::fmt::Display) -> String {
    format!("msg:Written to cache with hash {hash}")
}

/// The line that ends an in-box `min package patched-build` of `package`
/// that stopped on `error`. The helper exits 1 on it.
#[must_use]
pub fn patched_build_failed(package: &str, error: &dyn std::fmt::Display) -> String {
    error_end_lines(&format!("could not build {package}: {error}")).join("\n")
}

/// Writes the answer to an in-box `min package search <term>`: the eight
/// packages whose names are closest to `term`.
pub fn write_search(graph: &Graph, term: &str, stream: &mut impl Write) {
    for (bsr, m) in graph.fuzzy_name_search(term, 8).iter() {
        let Some(b) = graph.get(bsr) else {
            continue;
        };
        let name = &b.name;
        if name.ends_with(" (prebuilt)") {
            continue;
        }
        let mut line = format!("msg: * {name}");
        if let Some(v) = b.upstream_version() {
            line.push_str(&format!(" (version {v})"));
        }
        if !m.outputs.is_empty() {
            let outputs = m.outputs.keys().cloned().collect::<Vec<_>>().join(",");
            line.push_str(&format!(" [provides {outputs}]"));
        }
        writeln!(stream, "{line}").ok();
    }
}

/// What an in-box `min check` checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckArgs {
    /// Check the project's packages.
    pub packages: bool,
    /// Check the project's stacks.
    pub stacks: bool,
    /// Fix what a checker can fix.
    pub fix: bool,
    /// The packages and stacks to check. Empty checks every one.
    pub names: Vec<String>,
}

impl CheckArgs {
    /// Reads the arguments of `min check`. With neither `--packages` nor
    /// `--stacks`, both are checked.
    ///
    /// # Errors
    ///
    /// Returns the refusal, without its `error: ` tag, for an argument that
    /// starts with `-` and is not a flag of `min check`. As a name it would
    /// match nothing, and the check would pass without checking anything.
    pub fn parse(args: &str) -> Result<Self, String> {
        let mut parsed = Self {
            packages: false,
            stacks: false,
            fix: false,
            names: Vec::new(),
        };
        for token in args.split_whitespace() {
            match token {
                "--packages" => parsed.packages = true,
                "--stacks" => parsed.stacks = true,
                "--fix" => parsed.fix = true,
                flag if flag.starts_with('-') => {
                    return Err(format!(
                        "min check has no flag '{}'. Run min check --help to see its flags.",
                        flag.escape_debug()
                    ));
                }
                name => parsed.names.push(name.to_string()),
            }
        }
        if !parsed.packages && !parsed.stacks {
            parsed.packages = true;
            parsed.stacks = true;
        }
        Ok(parsed)
    }
}

/// The last line of an in-box `min check` that checked everything and found
/// no failure.
pub const CHECK_PASSED: &str = "check finished";
/// The last line of an in-box `min check` that found a failing check.
pub const CHECK_SOME_FAILED: &str = "some checks failed";
/// The last line of an in-box `min check` in a project with no `minimal.toml`.
pub const CHECK_NO_PROJECT: &str = "no minimal.toml in workbench";

/// The last line of an in-box `min check` that stopped on `error`.
#[must_use]
pub fn check_failed(error: &dyn std::fmt::Display) -> String {
    format!("check failed: {error}")
}

/// The lines an in-box `min check` prints for one checked package or stack:
/// a blank line, the object, then each check with its verdict and errors.
#[must_use]
pub fn check_object_lines(
    object: &dyn std::fmt::Display,
    results: &[check::CheckResult],
) -> Vec<String> {
    let mut lines = vec![String::new(), object.to_string()];
    for result in results {
        lines.push(format!("{}...{}", result.check, result.verdict));
        lines.extend(result.err.iter().map(|err| format!("\t{err}")));
    }
    lines
}

/// Sends `lines` to the `min` helper, which prints each one on stdout.
pub fn write_msg_lines<S: std::fmt::Display>(
    stream: &mut impl Write,
    lines: impl IntoIterator<Item = S>,
) {
    for line in lines {
        writeln!(stream, "msg:{line}").ok();
    }
}

/// Sends the last line of an in-box `min check`. A run that is not `ok` ends
/// with an `error:` line, so the helper exits 1.
pub fn write_check_end(stream: &mut impl Write, ok: bool, message: &str) {
    if ok {
        write_msg_lines(stream, message.lines());
    } else {
        write_error_end(stream, message);
    }
}

/// Sends the lines that end an in-box command on the error `message`, so the
/// helper prints every line of it to stderr and exits 1.
pub fn write_error_end(stream: &mut impl Write, message: &str) {
    for line in error_end_lines(message) {
        writeln!(stream, "{line}").ok();
    }
}

/// The lines that end an in-box command on the error `message`. The helper
/// stops reading at its first `error:` line, so each line of `message` after
/// the first is sent before it as an `err:` line, which the helper prints to
/// stderr, and the first line is the `error:` line that comes last.
#[must_use]
pub fn error_end_lines(message: &str) -> Vec<String> {
    let mut lines = message.lines();
    let headline = lines.next().unwrap_or_default();
    let mut sent: Vec<String> = lines.map(|line| format!("err:{line}")).collect();
    sent.push(format!("error: {headline}"));
    sent
}

/// Where the stdin slot of a run leaves the forwarded stdin it started, or
/// the error that stopped it.
type StartedStdin =
    std::sync::Arc<std::sync::Mutex<Option<std::io::Result<commands::ForwardedStdin>>>>;

/// The stdin slot of a run whose helper forwards its stdin. The slot gets
/// the first invocation's stdin pipe, starts the copy of the forwarded stdin
/// to it, and sends the helper `stdin:`. The helper sends its stdin only
/// after this line, so the request line the channel read is all it read.
fn forwarded_stdin_slot(
    stream: &UnixStream,
    started: StartedStdin,
) -> Result<sandbox::StdinSlot, Error> {
    let connection = stream
        .try_clone()
        .map_err(|e| Error::IO("creating writers", Default::default(), e))?;
    Ok(Box::new(move |pipe: std::fs::File| {
        let result = commands::ForwardedStdin::start(&connection, pipe);
        let failure = result.as_ref().err().map(ToString::to_string);
        if result.is_ok() {
            // The sandbox reads no output of the task before the slot
            // returns, so no output line comes before this one.
            writeln!(&connection, "stdin:").ok();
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

/// Parses a `run` request's arguments against the arguments a task declares.
/// An error comes back as the lines of its report.
fn parse_run_args(
    declared: &args::ArgsSpec,
    task_name: &str,
    args: &TaskRunArgs,
) -> Result<args::ArgsSet, Vec<String>> {
    match args {
        TaskRunArgs::Line(line) => declared.parse(line),
        TaskRunArgs::Argv(argv) => {
            declared.parse_argv_named(&format!("min task run {task_name}"), argv.iter())
        }
    }
    .map_err(|e| {
        format!("{}", e.render().ansi())
            .lines()
            .map(str::to_string)
            .collect()
    })
}

/// An [`tokio::io::AsyncWrite`] implementation that writes complete lines
/// as `<tag>:` prefixed messages to a [`UnixStream`].
///
/// A pair shares one stream behind a mutex, so stdout and stderr lines do not interleave.
struct StreamWriter {
    stream: std::sync::Arc<std::sync::Mutex<UnixStream>>,
    buf: Vec<u8>,
    tag: &'static str,
}

impl StreamWriter {
    /// A stdout and a stderr writer that both send `msg:` lines.
    fn pair(stream: &UnixStream) -> (Self, Self) {
        Self::pair_tagged(stream, "msg")
    }

    /// A stdout writer that sends `msg:` lines, and a stderr writer that
    /// sends `<err_tag>:` lines.
    fn pair_tagged(stream: &UnixStream, err_tag: &'static str) -> (Self, Self) {
        let shared = std::sync::Arc::new(std::sync::Mutex::new(stream.try_clone().unwrap()));
        (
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
        )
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
            writeln!(self.stream.lock().unwrap(), "{}:{}", self.tag, line).ok();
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
    use crate::{ConfigBuilder, TaskAttachmentPolicy};
    use sandbox::Channel;
    use std::io::{BufRead, BufReader};
    use tempfile::tempdir;

    #[test]
    fn a_task_box_run_starts_only_under_its_own_directory() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("project");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let canon = |p: &Path| p.canonicalize().unwrap();

        assert_eq!(
            start_dir_in_task_box(sub.to_str().unwrap(), &root),
            Ok(canon(&sub))
        );
        assert_eq!(
            start_dir_in_task_box(root.to_str().unwrap(), &root),
            Ok(canon(&root))
        );
        for refused in [
            outside.clone(),
            root.join("link"),
            sub.join("../../outside"),
            root.join("missing"),
            PathBuf::from("/"),
        ] {
            let notice = start_dir_in_task_box(refused.to_str().unwrap(), &root).unwrap_err();
            assert!(notice.contains("so the task runs in"), "{notice}");
        }
    }

    /// The daemon's ambient home is `/` in the guest, where `~/.claude.json` would land on a
    /// read-only rootfs. A session home expands, and `/` is still refused.
    #[test]
    fn a_session_home_expands_where_the_ambient_one_is_refused() {
        let attachments = EnvAttachments {
            file: [(
                "~/.claude.json".to_string(),
                mfile::AttachmentSetting::ReadWrite,
            )]
            .into(),
            ..Default::default()
        };

        let session = AttachmentHome::Session(
            paths::DaemonAbsPath::try_new("/var/lib/minimal/sessions/s1/home").unwrap(),
        );
        let home = session.resolve().expect("a session always has a home");
        assert_eq!(
            attachments.to_fs_mappings(Some(&home)).unwrap()[0].host_path,
            "/var/lib/minimal/sessions/s1/home/.claude.json",
        );

        assert!(
            attachments.to_fs_mappings(Some(Path::new("/"))).is_err(),
            "a pid-1 daemon with no session home to offer must still refuse `/`"
        );
    }

    /// A home with a plain directory, a final link, a link through a parent
    /// and a link that stays inside the home.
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
    fn a_plain_directory_attachment_is_not_refused() {
        let home = linked_home();
        let h = home.path();
        assert_eq!(
            find_symlinked_attachment(h, &h.join("plain")).unwrap(),
            None
        );
        assert_eq!(
            find_symlinked_attachment(h, &h.join("plain/inner")).unwrap(),
            None
        );
        assert_eq!(
            find_symlinked_attachment(h, &h.join("plain/missing/deeper")).unwrap(),
            None,
            "a path that does not exist yet has no link on it"
        );
        assert_eq!(
            find_symlinked_attachment(h, Path::new("/etc/hostname")).unwrap(),
            None,
            "a path outside the home is not the box's and is not checked"
        );
    }

    #[test]
    fn a_final_component_symlink_is_refused() {
        let home = linked_home();
        let h = home.path();
        assert_eq!(
            find_symlinked_attachment(h, &h.join("e810")).unwrap(),
            Some(SymlinkedAttachment {
                link: "e810".into(),
                target: Some("/etc".into())
            })
        );
    }

    #[test]
    fn a_symlinked_parent_is_refused() {
        let home = linked_home();
        let h = home.path();
        let found = find_symlinked_attachment(h, &h.join("l810/out810p-1")).unwrap();
        assert_eq!(
            found,
            Some(SymlinkedAttachment {
                link: "l810".into(),
                target: Some("/tmp".into())
            }),
            "the link named is the parent, not the attachment path"
        );
    }

    #[test]
    fn a_symlink_inside_the_home_is_still_refused() {
        let home = linked_home();
        let h = home.path();
        let found = find_symlinked_attachment(h, &h.join("h810")).unwrap();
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
            find_unsafe_attachment(h, &h.join("new810/../l810/out810p-2")).unwrap(),
            Some(UnsafeAttachment::ParentDir),
            "`new810` is missing, so the walk alone would stop before `l810`"
        );
        assert!(!h.join("new810").exists(), "the check creates nothing");
        assert_eq!(
            find_unsafe_attachment(h, &h.join("plain/../plain")).unwrap(),
            Some(UnsafeAttachment::ParentDir),
            "`..` is refused even where it resolves to a plain directory"
        );
        assert_eq!(
            find_unsafe_attachment(h, &h.join("l810/out")).unwrap(),
            Some(UnsafeAttachment::Symlink(SymlinkedAttachment {
                link: "l810".into(),
                target: Some("/tmp".into())
            }))
        );
        assert_eq!(find_unsafe_attachment(h, &h.join("plain")).unwrap(), None);
    }

    #[test]
    fn the_refusal_names_the_attachment_and_the_link() {
        let found = SymlinkedAttachment {
            link: "l810".into(),
            target: Some("/tmp".into()),
        };
        assert_eq!(
            symlinked_attachment_refusal(&found, "~/l810/out810p-1", "task `parent`"),
            "refused the attachment `~/l810/out810p-1` from task `parent`: `~/l810` in the session's \
             home is a symbolic link to `/tmp`. An attachment is never mounted through a symbolic \
             link. Replace `~/l810` in the session with a real directory or file."
        );
    }

    #[test]
    fn refuse_unsafe_attachments_names_the_declaration() {
        let home = linked_home();
        let h = home.path();
        let attachments = EnvAttachments {
            dir: [
                ("~/plain".to_string(), mfile::AttachmentSetting::ReadOnly),
                (
                    "~/l810/out810p-1".to_string(),
                    mfile::AttachmentSetting::ReadWrite,
                ),
            ]
            .into(),
            ..Default::default()
        };
        let mappings = attachments.to_fs_mappings(Some(h)).unwrap();
        let declared = "~/l810/out810p-1".to_string();
        let declarations = BTreeMap::from([(
            format!("{}/l810/out810p-1", h.display()),
            vec![DeclaredMapping {
                declared: &declared,
                is_file: false,
                read_only: false,
            }],
        )]);
        let err =
            refuse_unsafe_attachments(h, &mappings, &declarations, &BTreeMap::new(), "parent")
                .unwrap_err()
                .to_string();
        assert!(
            err.contains("refused the attachment `~/l810/out810p-1` from task `parent`")
                && err.contains("`~/l810`")
                && err.contains("symbolic link"),
            "got: {err}"
        );
    }

    #[test]
    fn session_attachment_mappings_land_under_the_box_home() {
        let home = linked_home();
        let h = home.path();
        let working = tempdir().unwrap();
        let attachments = EnvAttachments {
            file: [(
                "~/.e2e-p-attachment".to_string(),
                mfile::AttachmentSetting::ReadWrite,
            )]
            .into(),
            ..Default::default()
        };
        assert_eq!(
            session_attachment_mappings("e2e-p-attachment", &attachments, h, working.path())
                .unwrap(),
            vec![common::FsMapping {
                host_path: format!("{}/.e2e-p-attachment", h.display()),
                sandbox_path: Some("/home/.e2e-p-attachment".to_string()),
                read_only: false,
                is_file: true,
                create_if_missing: true,
            }]
        );

        let linked = EnvAttachments {
            dir: [("~/l810/x".to_string(), mfile::AttachmentSetting::ReadWrite)].into(),
            ..Default::default()
        };
        let err = session_attachment_mappings("peek", &linked, h, working.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("refused the attachment `~/l810/x` from task `peek`"),
            "got: {err}"
        );
    }

    #[test]
    fn the_refusal_escapes_control_characters_in_the_link_target() {
        let found = SymlinkedAttachment {
            link: "l810".into(),
            target: Some("/tmp/\u{1b}[2J\nfake".into()),
        };
        let refusal = symlinked_attachment_refusal(&found, "~/l810/out", "task `parent`");
        assert!(
            refusal.contains("to `/tmp/\\u{1b}[2J\\nfake`"),
            "got: {refusal}"
        );
        assert!(!refusal.chars().any(char::is_control), "got: {refusal:?}");
    }

    /// An attachment below a regular file is left to the sandbox, whose error
    /// names who declared it, rather than failing the walk unattributed.
    #[test]
    fn an_attachment_below_a_regular_file_is_not_a_walk_error() {
        let home = linked_home();
        let h = home.path();
        std::fs::write(h.join("file810"), "").unwrap();
        assert_eq!(
            find_symlinked_attachment(h, &h.join("file810/sub")).unwrap(),
            None
        );
        let attachments = EnvAttachments {
            dir: [(
                "~/file810/sub".to_string(),
                mfile::AttachmentSetting::ReadWrite,
            )]
            .into(),
            ..Default::default()
        };
        let mappings = attachments.to_fs_mappings(Some(h)).unwrap();
        refuse_unsafe_attachments(h, &mappings, &BTreeMap::new(), &BTreeMap::new(), "parent")
            .unwrap();
    }

    #[test]
    fn refuse_unsafe_attachments_refuses_a_parent_dir() {
        let home = linked_home();
        let h = home.path();
        let attachments = EnvAttachments {
            dir: [(
                "~/new810/../l810/out810p-2".to_string(),
                mfile::AttachmentSetting::ReadWrite,
            )]
            .into(),
            ..Default::default()
        };
        let mappings = attachments.to_fs_mappings(Some(h)).unwrap();
        let err =
            refuse_unsafe_attachments(h, &mappings, &BTreeMap::new(), &BTreeMap::new(), "parent")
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
        let outside = EnvAttachments {
            dir: [
                ("~/.probe".to_string(), mfile::AttachmentSetting::ReadWrite),
                (
                    "/var/tmp/marker".to_string(),
                    mfile::AttachmentSetting::ReadWrite,
                ),
            ]
            .into(),
            ..Default::default()
        };
        let err = refuse_session_attachments_outside_home(&outside, &packages, "peek")
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            "refused task 'peek': package `probe` maps in the directory `/var/tmp/marker`, which \
             is not under `~/`, the session's home, and in a session an attachment may name only paths \
             there"
        );

        let file = EnvAttachments {
            file: [(
                "relative/name".to_string(),
                mfile::AttachmentSetting::ReadOnly,
            )]
            .into(),
            ..Default::default()
        };
        let err = refuse_session_attachments_outside_home(&file, &BTreeMap::new(), "peek")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("task `peek` maps in the file `relative/name`"),
            "got: {err}"
        );

        let inside = EnvAttachments {
            dir: [("~/.probe".to_string(), mfile::AttachmentSetting::ReadWrite)].into(),
            file: [(
                "~/.probe.json".to_string(),
                mfile::AttachmentSetting::ReadOnly,
            )]
            .into(),
        };
        refuse_session_attachments_outside_home(&inside, &packages, "peek").unwrap();
    }

    /// A context's gate is given each package mapping as declared, with its
    /// package, directory entries first.
    #[test]
    fn package_mappings_name_each_entry_and_its_package() {
        let packages = BTreeMap::from([
            ("~/.codex".to_string(), "codex".to_string()),
            ("~/.toolrc".to_string(), "tool".to_string()),
        ]);
        let attachment = EnvAttachments {
            dir: [("~/.codex".to_string(), mfile::AttachmentSetting::ReadWrite)].into(),
            file: [("~/.toolrc".to_string(), mfile::AttachmentSetting::ReadOnly)].into(),
        };
        assert_eq!(
            package_mappings(&attachment, &packages),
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
        assert!(package_mappings(&EnvAttachments::default(), &packages).is_empty());
    }

    /// A `~/` entry that climbs out with `..` passes the home rule and is
    /// refused by the `..` rule that follows it in `Env::build`.
    #[test]
    fn a_session_mapping_that_climbs_out_of_home_is_refused() {
        let home = linked_home();
        let h = home.path();
        let packages = BTreeMap::from([("~/../escape810".to_string(), "probe".to_string())]);
        let attachments = EnvAttachments {
            dir: [(
                "~/../escape810".to_string(),
                mfile::AttachmentSetting::ReadWrite,
            )]
            .into(),
            ..Default::default()
        };
        refuse_session_attachments_outside_home(&attachments, &packages, "peek").unwrap();
        let mappings = attachments.to_fs_mappings(Some(h)).unwrap();
        let declarations = attachment_declarations(&attachments, Some(h));
        let err = refuse_unsafe_attachments(h, &mappings, &declarations, &packages, "peek")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("`~/../escape810` from package `probe`") && err.contains("`..`"),
            "got: {err}"
        );
    }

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
            "a path no package declared came from the task's own attachment table"
        );
    }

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
            msg.contains("read-only attachment source `~/.aws` does not exist"),
            "missing read-only source must be named, got: {msg}"
        );
        assert!(
            msg.contains("declared by task `deploy`"),
            "task-own attachment entry must be attributed to the task, got: {msg}"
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

    /// `Config::validate` reports "directory mapped as a file" against the *file* mapping, so
    /// the message must name the file declaration, not the directory one.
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

    /// `./victim` and `pwned` are relative, so a value that ran as code would act inside the
    /// test's own temporary directory.
    const HOSTILE: &[&str] = &[
        "harmless",
        "two words",
        "x; rm -rf ./victim",
        "$(touch pwned)",
        "`touch pwned`",
        "it's \"quoted\"",
        "",
    ];

    fn name_arg(task: &mfile::Task, value: &str) -> args::ArgsSet {
        task.args
            .parse_argv_named("task", vec!["--name", value])
            .unwrap()
    }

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

    /// Runs `script` as a `bash` action runs, in a fresh directory holding a `victim` file, and
    /// returns its stdout. Fails if the script created `pwned` or removed `victim`, which only
    /// a value run as code would do.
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

    /// A context whose project file is a copy in a temporary directory, for a
    /// request that records packages in it.
    fn setup_writable_ctx_and_graph() -> (TempDir, TempDir, Context, Graph) {
        let state = tempdir().unwrap();
        let project = tempdir().unwrap();
        let manifest_dir =
            std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).to_path_buf();
        std::fs::write(
            project.path().join("minimal.toml"),
            format!(
                "[upstream]\ndir = \"{}\"\n",
                manifest_dir.join("testdata").join("fakepkgs").display()
            ),
        )
        .unwrap();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(project.path().to_path_buf())
            .with_stdlib_dir(manifest_dir.join("../stdlib/minimal-ncl"))
            .with_no_fetch(true)
            .build()
            .unwrap();

        let mut ctx = Context::new(config).unwrap();
        let mut graph = ctx.graph_from_all_packages().unwrap();
        graph.top_levels = vec![];
        (state, project, ctx, graph)
    }

    fn read_lines(stream: &std::os::unix::net::UnixStream) -> Vec<String> {
        stream
            .set_nonblocking(true)
            .expect("set_nonblocking failed");
        let reader = BufReader::new(stream);
        reader.lines().map_while(|l| l.ok()).collect()
    }

    /// A stand-in for `mip`'s user-policy gate: it refuses a task that declares the entry
    /// `deny`, drops the entry `ignore`, and lets the rest through.
    #[derive(Debug)]
    struct TestGate {
        deny: &'static str,
        ignore: &'static str,
    }

    impl crate::TaskAttachmentGate for TestGate {
        fn gate(
            &self,
            _ctx: &Context,
            task_name: &str,
            mut task: mfile::Task,
        ) -> Result<crate::GatedTask, Error> {
            let declares =
                |p: &EnvAttachments, e: &str| p.dir.contains_key(e) || p.file.contains_key(e);
            if declares(&task.attachment, self.deny) {
                return Err(Error::Other(anyhow::anyhow!(
                    "task `{task_name}` declares `{}`: policy denied it (test gate)",
                    self.deny
                )));
            }
            let mut ignored = Vec::new();
            if declares(&task.attachment, self.ignore) {
                task.attachment.dir.remove(self.ignore);
                task.attachment.file.remove(self.ignore);
                ignored.push(self.ignore.to_owned());
            }
            Ok(crate::GatedTask { task, ignored })
        }
    }

    /// The fixture's denied entry, which task `peek-denied` declares.
    const DENIED: &str = "/min-test-1128-denied";

    fn test_gate(deny: &'static str, ignore: &'static str) -> TaskAttachmentPolicy {
        TaskAttachmentPolicy::Gated(std::sync::Arc::new(TestGate { deny, ignore }))
    }

    /// A Context over the `patchrepo` fixture built with `policy`. Returns the state dir, which
    /// must outlive the context.
    fn setup_patchrepo_ctx(policy: TaskAttachmentPolicy) -> (TempDir, Context) {
        let state = tempdir().unwrap();
        let manifest_dir =
            std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).to_path_buf();
        let config = ConfigBuilder::new()
            .with_state_dir(state.path().to_path_buf())
            .with_repo_dir(manifest_dir.join("testdata").join("patchrepo"))
            .with_stdlib_dir(manifest_dir.join("../stdlib/minimal-ncl"))
            .with_no_fetch(true)
            .with_task_attachment_policy(policy)
            .build()
            .unwrap();
        (state, Context::new(config).unwrap())
    }

    #[test]
    fn env_channel_nested_run_refuses_a_denied_attachment() {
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

    /// A `run` request in the argv form ends with an `exit:` line, as the
    /// session box's channel sends it: 4 for a task the project does not
    /// declare.
    #[test]
    fn env_channel_run_of_a_missing_task_ends_with_its_exit_code() {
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
        chan.handle(&mut ours, "run%/tmp\u{1e}no-such\u{1e}", rootfs.path());
        drop(ours);

        assert_eq!(
            read_lines(&theirs),
            [
                commands::no_such_task("no-such"),
                format!("exit:{}", commands::EXIT_NOT_FOUND)
            ]
        );

        // An argument that is not valid UTF-8 does not change the refusal
        // of a missing task, as in a session box.
        let raw = b"run%/tmp\x1eno-such\x1fbad\xff\x1e";
        let line = String::from_utf8_lossy(raw).into_owned();
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        chan.handle_raw(&mut ours, &line, Some(raw), rootfs.path());
        drop(ours);

        assert_eq!(
            read_lines(&theirs),
            [
                commands::no_such_task("no-such"),
                format!("exit:{}", commands::EXIT_NOT_FOUND)
            ]
        );
    }

    #[test]
    fn the_task_attachment_gate_follows_the_context_policy() {
        for (policy, refused) in [
            (TaskAttachmentPolicy::Ungated, false),
            (test_gate(DENIED, ""), true),
        ] {
            let (_state, mut ctx) = setup_patchrepo_ctx(policy.clone());
            let graph = ctx.graph_from_all_packages().unwrap();
            let (task, graph) = ctx.task(graph, "peek-denied").unwrap().unwrap();
            let declared = task.attachment.clone();
            match crate::gate_task_attachments(&ctx, "peek-denied", task) {
                Ok(gated) => {
                    assert!(!refused, "{policy:?} let a denied attachment through");
                    assert_eq!(gated.task.attachment, declared);
                    assert!(gated.ignored.is_empty());
                }
                Err(e) => {
                    assert!(refused, "{policy:?} refused: {e}");
                    assert!(format!("{e}").contains("policy denied"), "{e}");
                }
            }
            let (task, _) = ctx.task(graph, "no-attachments").unwrap().unwrap();
            let gated = crate::gate_task_attachments(&ctx, "no-attachments", task).unwrap();
            assert!(gated.task.attachment.dir.is_empty() && gated.task.attachment.file.is_empty());
        }

        let (_state, mut ctx) = setup_patchrepo_ctx(test_gate("", DENIED));
        let graph = ctx.graph_from_all_packages().unwrap();
        let (task, _) = ctx.task(graph, "peek-denied").unwrap().unwrap();
        let gated = crate::gate_task_attachments(&ctx, "peek-denied", task).unwrap();
        assert!(!gated.task.attachment.dir.contains_key(DENIED));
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
            lines[0].starts_with("error: this box has no min command for 'garbage-input'."),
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
        let (state_dir, project, mut ctx, mut graph) = setup_writable_ctx_and_graph();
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
        let recorded = std::fs::read_to_string(project.path().join("minimal.toml")).unwrap();
        assert!(
            recorded.contains("[defaults.session]\npackages = [\"uroot\"]"),
            "{recorded}"
        );
    }

    #[test]
    fn task_box_serves_every_listed_command() {
        let (state_dir, _project, mut ctx, mut graph) = setup_writable_ctx_and_graph();
        let mut chan = EnvChannel {
            graph: &mut graph,
            ctx: &mut ctx,
            task_name: "test-task".to_string(),
            state_dir: state_dir.path().to_path_buf(),
            has_packages: HashSet::new(),
            ot: None,
            daemon_id: None,
        };
        let rootfs = tempdir().unwrap();

        let mut served = 0;
        for method in commands::methods(BoxKind::Task) {
            let line = format!("{method}%");
            let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
            chan.handle(&mut ours, &line, rootfs.path());
            drop(ours);
            let reply = read_lines(&theirs);
            assert!(
                !reply.iter().any(|l| l.contains("has no min command")),
                "the task box refused '{line}', which the list offers it: {reply:?}"
            );
            served += 1;
        }
        assert!(served > 0);

        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        chan.handle(&mut ours, "net-expose%8080", rootfs.path());
        drop(ours);
        assert_eq!(
            read_lines(&theirs),
            [commands::unknown_command("net-expose%8080", BoxKind::Task)]
        );
    }

    /// Runs the task box's `min` helper with `args` and a `socat` stand-in
    /// that answers `reply`. Returns stdout, stderr and the exit code, or
    /// `None` when the host has no bash.
    fn run_task_helper(args: &[&str], reply: &[String]) -> Option<(String, String, i32)> {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempdir().unwrap();
        let helper = tmp.path().join("min");
        std::fs::write(
            &helper,
            min_helper(BoxKind::Task, mfile::legacy::this_release()),
        )
        .unwrap();
        let reply_file = tmp.path().join("reply");
        let mut text = reply.join("\n");
        text.push('\n');
        std::fs::write(&reply_file, text).unwrap();
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let socat = bin.join("socat");
        std::fs::write(
            &socat,
            format!(
                "#!/bin/sh\ncat >/dev/null\ncat '{}'\n",
                reply_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&socat, Permissions::from_mode(0o755)).unwrap();
        let out = std::process::Command::new("bash")
            .arg(&helper)
            .args(args)
            .env_remove("TRACEPARENT")
            .env_remove("MINIMAL_OTEL")
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .output()
            .map_err(|e| eprintln!("no bash to run the min helper with, skipping: {e}"))
            .ok()?;
        Some((
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            out.status.code().unwrap_or(-1),
        ))
    }

    /// The helper script carries the line that [`min_helper`] fills in, so
    /// each kind of box gets a script that names its own kind.
    #[test]
    fn min_helper_fills_in_the_box_kind() {
        let release = mfile::legacy::this_release();
        assert!(
            commands::helper_for_release(commands::MIN_HELPER, release).contains(BOX_KIND_LINE)
        );
        for (kind, name) in [(BoxKind::Session, "session"), (BoxKind::Task, "task")] {
            let script = min_helper(kind, release);
            assert!(!script.contains("__MIN_BOX_KIND__"), "{name}");
            assert!(
                script.contains(&format!("\n__min_box_kind={name}\n")),
                "{name}"
            );
        }
    }

    /// The shared in-box commands answer through the shared lines, and the
    /// task box's `min` exits 0 for an answer that ends well and 1 for one
    /// that ends with an `error:` line.
    #[cfg(unix)]
    #[test]
    fn shared_commands_keep_their_exit_codes() {
        let (state_dir, _project, mut ctx, mut graph) = setup_writable_ctx_and_graph();
        let mut chan = EnvChannel {
            graph: &mut graph,
            ctx: &mut ctx,
            task_name: "test-task".to_string(),
            state_dir: state_dir.path().to_path_buf(),
            has_packages: HashSet::new(),
            ot: None,
            daemon_id: None,
        };
        let rootfs = tempdir().unwrap();
        let answer = |chan: &mut EnvChannel<'_>, line: &str| {
            let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
            chan.handle(&mut ours, line, rootfs.path());
            drop(ours);
            read_lines(&theirs)
        };

        let refused = answer(&mut chan, "check%--bogus");
        assert_eq!(
            refused,
            error_end_lines(&CheckArgs::parse("--bogus").unwrap_err().to_string())
        );

        let checked = answer(&mut chan, "check%");
        let last = checked.last().expect("min check sends a last line");
        assert!(
            [
                format!("msg:{CHECK_PASSED}"),
                format!("error: {CHECK_SOME_FAILED}")
            ]
            .contains(last)
                || last.starts_with("error: check failed: "),
            "{checked:?}"
        );

        let searched = answer(&mut chan, "search%uroot");
        let mut expected = Vec::new();
        write_search(chan.graph, "uroot", &mut expected);
        assert_eq!(
            searched.join("\n") + "\n",
            String::from_utf8(expected).unwrap()
        );
        assert_eq!(
            answer(
                &mut chan,
                "traceparent%00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01%search%uroot"
            ),
            searched,
            "a request with a trace prefix is answered as the bare request"
        );
        assert_eq!(answer(&mut chan, "otel%off%search%uroot"), searched);

        let missing = answer(&mut chan, "add-session%nonexistent-pkg-xyz");
        assert_eq!(missing, [no_such_package("nonexistent-pkg-xyz")]);

        let uroot = *chan.graph.by_name("uroot").expect("fakerepo has uroot");
        chan.graph.top_levels = vec![uroot];
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        chan.install(&vec![("uroot", uroot)], &mut ours, rootfs.path());
        drop(ours);
        let already = read_lines(&theirs);
        assert_eq!(already, [already_installed(&["uroot"])]);

        let unbuilt = answer(&mut chan, "patched-pkg%nonexistent-pkg-xyz");
        assert_eq!(
            unbuilt.last().map(String::as_str),
            Some("error: sandbox command failed."),
            "{unbuilt:?}"
        );

        let passed = vec![format!("msg:{CHECK_PASSED}")];
        let failed = vec![format!("error: {CHECK_SOME_FAILED}")];
        let install_refused = vec![install_failed(&["uroot"], &"no space left")];
        let written = vec![patched_build_written(&"0123abcd")];
        let build_failed = vec![patched_build_failed("uroot", &"no space left")];
        let detailed = error_end_lines(&check_failed(
            &"the project has errors\n  packages/a.ncl: bad",
        ));
        assert_eq!(
            detailed,
            [
                "err:  packages/a.ncl: bad".to_string(),
                "error: check failed: the project has errors".to_string()
            ]
        );
        let cases: [(&[&str], &[String], i32); 12] = [
            (&["check"], &detailed, 1),
            (&["check", "--bogus"], &refused, 1),
            (&["check"], &passed, 0),
            (&["check"], &failed, 1),
            (&["check"], &checked, i32::from(last.starts_with("error:"))),
            (&["package", "search", "uroot"], &searched, 0),
            (&["add", "nonexistent-pkg-xyz"], &missing, 1),
            (&["add", "uroot"], &already, 0),
            (&["add", "uroot"], &install_refused, 1),
            (
                &["package", "patched-build", "nonexistent-pkg-xyz"],
                &unbuilt,
                1,
            ),
            (&["package", "patched-build", "uroot"], &written, 0),
            (&["package", "patched-build", "uroot"], &build_failed, 1),
        ];
        for (args, reply, code) in cases {
            let Some((out, err, exit)) = run_task_helper(args, reply) else {
                return;
            };
            assert_eq!(exit, code, "min {args:?} answered {reply:?}: {out} {err}");
        }
        let Some((out, err, _)) = run_task_helper(&["check"], &failed) else {
            return;
        };
        assert_eq!(
            (out.as_str(), err.as_str()),
            ("", "error: some checks failed\n")
        );
        let Some((out, err, _)) = run_task_helper(&["check"], &detailed) else {
            return;
        };
        assert_eq!(
            (out.as_str(), err.as_str()),
            (
                "",
                "  packages/a.ncl: bad\nerror: check failed: the project has errors\n"
            )
        );
    }

    /// From release 0.9.0 the task box's `min add --session` prints the `min add --box` command
    /// to run, exits 2, and sends no request, as the session box's helper does.
    #[cfg(unix)]
    #[test]
    fn task_box_refuses_add_session_from_0_9() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempdir().unwrap();
        let helper = tmp.path().join("min_helper.sh");
        std::fs::write(&helper, min_helper(BoxKind::Task, "0.9.0")).unwrap();
        let sent = tmp.path().join("sent");
        let bin = tmp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let socat = bin.join("socat");
        std::fs::write(
            &socat,
            format!("#!/bin/sh\ncat > '{}'\nprintf 'done:\\n'\n", sent.display()),
        )
        .unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );

        let out = std::process::Command::new("bash")
            .arg(&helper)
            .args(["add", "--session", "jq", "ripgrep"])
            .env("PATH", &path)
            .output();
        let Ok(out) = out else {
            eprintln!("no bash to run the min helper with — skipping");
            return;
        };
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "min add --session is now --box. Run min add --box jq ripgrep\n"
        );
        assert!(!sent.exists(), "the helper sent a request");
    }

    /// A `set_env:` variable name began as package metadata. Bash evaluates the name of a
    /// `declare`d variable for array subscripts, so a crafted one such as
    /// `X[$(touch /tmp/pwned)]` would run in the user's live shell.
    #[cfg(unix)]
    #[test]
    fn a_set_env_line_with_a_crafted_name_is_refused_not_evaluated() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempdir().unwrap();
        let helper = tmp.path().join("min_helper.sh");
        std::fs::write(
            &helper,
            min_helper(BoxKind::Task, mfile::legacy::this_release()),
        )
        .unwrap();

        // The crafted name would `touch` this if bash evaluated the subscript.
        let marker = tmp.path().join("pwned");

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

    /// A valid name can still match a local of `__min_rpc` or of its caller, and an assignment
    /// by name writes that local, not the shell's variable. `declare` also reads a value opening
    /// with `(` as an array list when the global is an array. The protocol reader's own `line`
    /// is one such local.
    #[cfg(unix)]
    #[test]
    fn a_set_env_line_writes_the_global_even_when_a_local_shares_its_name() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempdir().unwrap();
        let helper = tmp.path().join("min_helper.sh");
        std::fs::write(
            &helper,
            min_helper(BoxKind::Task, mfile::legacy::this_release()),
        )
        .unwrap();

        // Created only if the parenthesised value were expanded.
        let marker = tmp.path().join("ran");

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
        std::fs::write(
            &helper,
            min_helper(BoxKind::Task, mfile::legacy::this_release()),
        )
        .unwrap();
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
        std::fs::write(
            &helper,
            min_helper(BoxKind::Task, mfile::legacy::this_release()),
        )
        .unwrap();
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

    /// A stand-in for socat that fails to connect, as socat does when the
    /// host socket is missing. It exits without reading the request.
    const SOCAT_CONNECT_FAILS: &str = "#!/bin/sh\necho 'socat[1] E connect(5, AF=1 \"/run/minenv_sock\", 18): No such file or directory' >&2\nexit 1\n";

    /// Runs `min task run build` with `args` through the helper with
    /// `stand_in` as socat and stdin from /dev/null, and returns its exit
    /// code, stdout and stderr, or `None` when there is no bash to run it
    /// with.
    fn run_helper_with_socat(
        dir: &std::path::Path,
        stand_in: &str,
        args: &[&str],
    ) -> Option<(Option<i32>, String, String)> {
        use std::os::unix::fs::PermissionsExt as _;

        let helper = dir.join("min_helper.sh");
        std::fs::write(
            &helper,
            min_helper(BoxKind::Task, mfile::legacy::this_release()),
        )
        .unwrap();
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let socat = bin.join("socat");
        std::fs::write(&socat, stand_in).unwrap();
        std::fs::set_permissions(&socat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = std::process::Command::new("bash")
            .arg(&helper)
            .args(["task", "run", "build"])
            .args(args)
            .env("PATH", &path)
            .stdin(std::process::Stdio::null())
            .output()
            .ok()?;
        Some((
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }

    /// A nested `min task run` whose connection fails before the `exit:`
    /// line says so and exits 125, as in a session box. A run that ends with
    /// its `exit:` line prints nothing extra.
    #[test]
    fn min_helper_run_reports_a_failed_connection() {
        let tmp = tempdir().unwrap();
        for (stand_in, want_code, want_stdout, want_stderr) in [
            (
                SOCAT_CONNECT_FAILS,
                125,
                "",
                "error: the connection closed before the task reported its exit status",
            ),
            (
                "#!/bin/sh\nIFS= read -r line\necho 'msg:task output'\necho 'exit:0'\n",
                0,
                "task output\n",
                "",
            ),
        ] {
            let Some((code, stdout, stderr)) = run_helper_with_socat(tmp.path(), stand_in, &[])
            else {
                eprintln!("no bash to run the min helper with — skipping");
                return;
            };
            assert_eq!(code, Some(want_code), "{stand_in}: {stderr}");
            assert_eq!(stdout, want_stdout, "{stand_in}");
            if want_stderr.is_empty() {
                assert!(stderr.is_empty(), "{stand_in}: {stderr}");
            } else {
                assert!(stderr.contains(want_stderr), "{stand_in}: {stderr}");
            }
        }
    }

    /// A request write that finds socat gone reports the closed connection
    /// and exits 125 on every run, and never dies from SIGPIPE. The request
    /// carries an argument larger than a pipe buffer (64 KiB on Linux), so
    /// the write blocks until the stand-in exits without reading and then
    /// fails, whichever process the scheduler runs first.
    #[test]
    fn min_helper_run_reports_a_failed_connection_on_every_run() {
        let tmp = tempdir().unwrap();
        let large = "x".repeat(100_000);
        for run in 0..200 {
            let Some((code, stdout, stderr)) =
                run_helper_with_socat(tmp.path(), SOCAT_CONNECT_FAILS, &[&large])
            else {
                eprintln!("no bash to run the min helper with — skipping");
                return;
            };
            assert_eq!(code, Some(125), "run {run}: {stderr}");
            assert_eq!(stdout, "", "run {run}");
            assert!(
                stderr.contains(
                    "error: the connection closed before the task reported its exit status"
                ),
                "run {run}: {stderr}"
            );
        }
    }
}
