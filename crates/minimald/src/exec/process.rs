//! The [`Exec`] and [`Process`] implementations: what a request runs
//! (a task, a box shell or argv, a host process) and the handles that
//! wait on and signal it.

use super::*;

/// An [`Exec`] that relays the run of a task box's command, its
/// entrypoint (T43).
#[derive(Debug, Clone)]
pub struct TaskExec {
    pub task: String,
    /// The task's `env_vars`, already resolved against the invoking shell
    /// by the client and carried on the channel environment (see
    /// [`minimald_rpc::taskenv`]). They go to the launch that starts the
    /// entrypoint.
    pub env: BTreeMap<String, String>,
    /// Names the client's `[vars] ignore` policy matched. The launch that
    /// starts the entrypoint leaves them out.
    pub drop_env: BTreeSet<String>,
    /// The client's invocation directory relative to the uploaded tree,
    /// already refused by [`minimald_rpc::exec::ExecRequest::parse`] if it
    /// is absolute or holds a `..`. A task that declares `inherit_cwd`
    /// starts there (see [`task_start_dir`]); empty means the root.
    pub cwd: String,
}

/// Where a task starts inside its session-layout sandbox, when not at the
/// default `/workbench`.
///
/// `Ok(Some(dir))` is `/workbench/<cwd>` for a task that declares
/// `inherit_cwd` when `<cwd>` is a directory of the uploaded tree at
/// `working`. `Ok(None)` keeps the default: the task does not inherit, or
/// the client ran from the root. `Err(notice)` also keeps the default, with
/// the one-line notice to show on the task's stderr: the directory is not in
/// the uploaded tree (an upload that was skipped, or a path the upload
/// excluded).
pub(super) fn task_start_dir(
    inherit_cwd: bool,
    cwd: &str,
    working: &std::path::Path,
) -> Result<Option<String>, String> {
    if !inherit_cwd || cwd.is_empty() {
        return Ok(None);
    }
    if working.join(cwd).is_dir() {
        Ok(Some(format!("/{}/{cwd}", sandbox::SESSION_DEFAULT_WD)))
    } else {
        Err(format!(
            "minimal: {cwd} is not in the uploaded tree; running the task at /{}\n",
            sandbox::SESSION_DEFAULT_WD
        ))
    }
}

impl Exec for TaskExec {
    type Process = TaskProcess;

    // The run relays the box's entrypoint and does not own it: a stop of
    // the run leaves the entrypoint running, and the run returns the exit
    // code the box's record keeps.
    const ENDED_BY_BOX_DESTROY: bool = false;

    fn exec(self, session: BoxHandle) -> BoxStream<'static, io::Result<Self::Process>> {
        // T43: a task box runs its task as its entrypoint, and the run
        // relays that entrypoint. Only a `min` of an older build asks to
        // run a task in a box whose entrypoint is not that task.
        stream::once(async move {
            match task_entrypoint_box(&self.task, &session).await {
                Ok(Some(run)) => run.start(self, session).await,
                // A box whose settings cannot be read is not a skew: the
                // run says only that the task did not start.
                Err(error) => {
                    tracing::warn!(
                        task = %self.task,
                        %error,
                        "task run refused: the box's settings cannot be read"
                    );
                    Ok(TaskProcess::Refused(RefusedProcess::with_code(
                        &task_box_unreadable_refusal(&self.task),
                        RUN_START_FAILED_EXIT,
                    )))
                }
                Ok(None) => {
                    tracing::warn!(
                        task = %self.task,
                        "task run refused: the box does not run this task as its entrypoint"
                    );
                    Ok(TaskProcess::Refused(RefusedProcess::new(
                        &minimald_rpc::older_client_skew_message(version::VERSION),
                    )))
                }
            }
        })
        .boxed()
    }
}

/// The network a task gets: the provider for its session's mode (017-005),
/// carrying the session's *effective* egress (NET-074) — a task in an
/// own-address session runs under whatever the session's own gate enforces:
/// the deny-all default in force, allow-all behind the opt-out — and none of
/// its ingress. A task started from inside the session
/// (`env::BoxChannel::run_task`) takes it.
///
/// The mode, not the identity: an own-IP task is a second PTask beside the
/// session's, on the same switch at the same time, so it registers under its
/// own name and carries none of the session's ingress — forwards a task
/// applied would come down again at its teardown. It carries no registry
/// handle either: a task owns no proxy route of its own, so no lease is ever
/// reported for it. `phase` is the rollout phase to resolve the egress under
/// — the in-box run passes [`boxes::EGRESS_DEFAULT_PHASE`], the phase this
/// build ships, while the tests pass the phase by name so each arm's posture
/// stays proven — and `deny_all_opt_out` is the daemon's opt-out (NET-077),
/// read through the session handle so a task resolves its egress exactly as
/// the launcher did.
///
/// This is the network of a task with no box leaf. A task of a host-address
/// box that the host placed in a leaf takes [`task_network_in_box_leaf`].
///
/// A gate is attached only where that egress has rules to enforce: the
/// deny-all section the in-force default resolves an absent declaration to,
/// or the box's own declaration. An absent section — the allow-all the
/// opt-out (or the announced phase) leaves in place — passes `None`, as
/// every task did before the deny-all default: a gate with no ingress
/// declaration blocks a task's *inbound* too (`allowed`/`udp_allowed` empty),
/// so attaching one where nothing needs gating would change behaviour the
/// opt-out exists to keep.
#[cfg(test)]
pub(crate) fn task_network(
    record: &boxes::Record,
    switch: &std::sync::Arc<tokio::sync::Mutex<crate::net::SwitchClient>>,
    phase: boxes::EgressDefaultPhase,
    deny_all_opt_out: bool,
) -> std::sync::Arc<dyn sandbox::Network> {
    task_network_in_box_leaf(record, switch, phase, deny_all_opt_out, None)
}

/// [`task_network`] for a task that runs in `box_leaf`, the classifier leaf
/// of its box (NET-079). A host-address task joins the existing leaf of its
/// box, so its plan follows the verdict of that leaf, not the plan of a task
/// with no leaf. The leaf names the verdict the box launch decided. A deny
/// leaf also gives the decision the launch planned over, with the carve-out
/// its tree records now ([`crate::net::classifier::task_box_decision`]). So
/// the plan of the task refuses a stale carve-out, the same as the launch.
/// `None`, or any mode but `host_ip`, is the plain [`task_network`].
pub(crate) fn task_network_in_box_leaf(
    record: &boxes::Record,
    switch: &std::sync::Arc<tokio::sync::Mutex<crate::net::SwitchClient>>,
    phase: boxes::EgressDefaultPhase,
    deny_all_opt_out: bool,
    box_leaf: Option<&sandbox::config::ClassifierLeaf>,
) -> std::sync::Arc<dyn sandbox::Network> {
    let placed = crate::net::classifier::task_box_leaf(record.network, box_leaf);
    let box_decision = placed
        .as_ref()
        .and_then(|(leaf, _)| crate::net::classifier::task_box_decision(leaf));
    let box_verdict = placed.map(|(_, verdict)| verdict);
    let id = record.id.to_string();
    let session = record.name.as_deref().unwrap_or(&id);
    let egress = crate::box_actor::effective_egress_section(
        &record.policy,
        record.network,
        phase,
        deny_all_opt_out,
    );
    crate::net::provider::task_network_for(
        record.network,
        switch,
        &format!("{session}-task"),
        egress.map(|section| boxes::BoxPolicy::new(Some(section), None)),
        // Never the record's handed box addresses (T66): the task's sandbox
        // is not the box the registration named — attaching it at the
        // session box's address would key its frames to the session's row.
        // A task attaches at one of the task addresses the same
        // registration filed with the box (NET-138), each a host-side row
        // carrying the box's id and egress, so no daemon-side draw happens
        // once a control socket exists. A native daemon, whose record holds
        // none, draws from its reserve (`crate::net::self_allocation_run`);
        // an in-VM one refuses the draw (`SwitchClient::attach`).
        record.task_addresses.clone(),
        box_verdict,
        box_decision,
    )
}

/// Refuses a task run of a registered box whose host-side row is not its
/// own any more (NET-138): a task attaches at one of the task addresses
/// filed with the box's row, and those task rows stand exactly as long as
/// the box's row, so the run asks the VM host daemon whether the row of
/// the box's id still stands at its switch address before it attaches. A
/// row the host handed another box at that address answers no, so the run
/// never attaches under another box's row. A record that names no box id,
/// and a host that cannot be asked, read as no row: fail-closed. A box the
/// host registered nothing for (a native host, a `host_ip` or `none` box)
/// asks nothing.
pub(crate) async fn ensure_task_rows_stand(
    record: &boxes::Record,
    switch: &tokio::sync::Mutex<crate::net::SwitchClient>,
) -> io::Result<()> {
    let Some(addresses) = record.box_addresses else {
        return Ok(());
    };
    let standing = match record.box_id {
        Some(box_id) => {
            let control = crate::box_actor::switch_control_of(switch).await;
            crate::net::listeners::host_row_standing(&control, addresses.switch_address, box_id)
                .await
                == Some(true)
        }
        None => false,
    };
    if standing {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "the VM host daemon could not confirm session {}'s network addresses, so \
             the task was not run; remove the session with `min box rm --force <box>`, \
             then start it again with `min session start`",
            record.name.as_deref().unwrap_or("(unnamed)")
        )))
    }
}

/// The [`Process`] produced by a [`TaskExec`]: the relay of the box's
/// entrypoint ([`EntrypointProcess`]), or a refusal ([`RefusedProcess`]).
///
/// Stdio is boxed so the variants' differing handle types unify behind one
/// associated type; the bridge only ever sees `dyn AsyncRead`/`AsyncWrite`.
pub enum TaskProcess {
    Entrypoint(Box<EntrypointProcess>),
    Refused(RefusedProcess),
}

impl Process for TaskProcess {
    type Stdin = std::pin::Pin<Box<dyn AsyncWrite + Send + Unpin>>;
    type Stdout = std::pin::Pin<Box<dyn AsyncRead + Send + Unpin>>;
    type Stderr = std::pin::Pin<Box<dyn AsyncRead + Send + Unpin>>;

    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
        match self {
            TaskProcess::Entrypoint(p) => p.take_stdio(),
            TaskProcess::Refused(p) => p.take_stdio(),
        }
    }

    async fn wait(&mut self) -> io::Result<Option<i32>> {
        match self {
            TaskProcess::Entrypoint(p) => p.wait().await,
            TaskProcess::Refused(p) => p.wait().await,
        }
    }

    fn start_kill(&mut self) -> io::Result<()> {
        match self {
            TaskProcess::Entrypoint(p) => p.start_kill(),
            TaskProcess::Refused(p) => p.start_kill(),
        }
    }

    fn exit_notice(&mut self) -> Option<String> {
        match self {
            TaskProcess::Entrypoint(p) => p.exit_notice(),
            TaskProcess::Refused(p) => p.exit_notice(),
        }
    }
}

/// A task box whose entrypoint a task run relays (T43), as
/// [`task_entrypoint_box`] finds it.
pub(super) struct TaskEntrypointBox {
    record: boxes::Record,
    dir: boxes::store::BoxDir,
}

/// The task box a run of `task` relays, when its entrypoint is the task
/// ([`runs_task_as_entrypoint`]). `Ok(None)` for a box whose spec says
/// otherwise, and for a box with no stored spec: only a `min` of an older
/// build asks for such a run.
///
/// # Errors
///
/// The box's paths, record or stored spec cannot be read, or the spec
/// cannot be parsed.
pub(super) async fn task_entrypoint_box(
    task: &str,
    session: &BoxHandle,
) -> io::Result<Option<TaskEntrypointBox>> {
    let paths = session.paths().await?;
    // A box whose tree is not in a box directory has no stored spec.
    let Some(dir) = boxes::store::BoxDir::for_tree(&paths.working) else {
        return Ok(None);
    };
    let record = session.record().await?;
    let spec_file = paths
        .home
        .as_utf8_path()
        .parent()
        .ok_or_else(|| io::Error::other("the box's home has no parent directory"))?
        .join(boxes::store::SPEC_FILE);
    let bytes = match std::fs::read(spec_file) {
        Ok(bytes) => bytes,
        // A box created with no spec does not run a task as its
        // entrypoint.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let spec = crate::box_runtime::stored_spec(&bytes)?;
    Ok(runs_task_as_entrypoint(&spec, task).then_some(TaskEntrypointBox { record, dir }))
}

/// Whether a box of `spec` runs `task` as its entrypoint, so a run of the
/// task relays it: the spec sets `lifetime = "until_complete"`, names an
/// argv as its entrypoint and this task as its entry. The spec's settings
/// decide, never its Box Type.
///
/// A `min` of an older build stored the in-box helper `min task run
/// <task>` as the entrypoint, which ran the task in a sandbox nested in the
/// box. That box does not run the task as its entrypoint, so the client
/// that created it gets the version-skew refusal.
pub(crate) fn runs_task_as_entrypoint(spec: &mfile::spec::BoxSpec, task: &str) -> bool {
    if crate::box_actor::entry_run_as_entrypoint(spec) != Some(task) {
        return false;
    }
    let mfile::spec::Entrypoint::Exec(argv) = &spec.entrypoint else {
        return false;
    };
    let helper = ["min", "task", "run", task];
    !(argv.len() >= helper.len() && argv.iter().zip(helper).all(|(word, h)| word == h))
}

/// The refusal of a task run whose box's settings cannot be read. The
/// reason goes to the log.
pub(crate) fn task_box_unreadable_refusal(task: &str) -> String {
    format!("Task {task} did not start, because the settings of its box cannot be read.")
}

/// The refusal of a task run whose box's entrypoint another run relays:
/// the host hands the entrypoint's streams to one run at a time
/// ([`crate::box_runtime::EntrypointIoTake::Relayed`]).
pub(crate) fn entrypoint_relayed_refusal(task: &str, box_name: &str) -> String {
    format!(
        "Task {task} is already running in box {box_name}, and another min task run shows its \
         output. Only one run at a time can show a task's output."
    )
}

/// The refusal of a task run whose box could not launch its entrypoint.
/// A package that did not build is named with the build's own reason, and
/// a state key that gives no state directory with the state directory's.
/// A patch entry of the task that is not under `~/` is refused in the
/// words of [`crate::task_patches::refuse_patches_outside_home`]. A box
/// whose network addresses the VM host released keeps that refusal's
/// text, which tells the user to run the command again (NET-138).
/// Any other failure says only that the box could not start the command;
/// the launcher's detail goes to the log.
pub(crate) fn entrypoint_launch_refusal(
    task: &str,
    box_name: &str,
    error: &crate::box_actor::AttachError,
) -> String {
    if let crate::box_actor::AttachError::BoxHostRowEnded = error {
        return format!("Task {task} did not start in box {box_name}, because {error}.");
    }
    let spawn = match error {
        crate::box_actor::AttachError::SpawnFailed(err) => Some(err),
        _ => None,
    };
    if let Some(refused) = spawn.and_then(crate::box_runtime::TaskPatchRefused::of) {
        return format!("error: {refused}");
    }
    if let Some(state) = spawn.and_then(crate::box_runtime::StateDirRefused::of) {
        return format!("Task {task} did not start in box {box_name}, because {state}.");
    }
    let built = spawn
        .and_then(crate::env::PackageNotBuilt::of)
        .and_then(crate::env::PackageNotBuilt::package);
    match built {
        Some((package, reason)) => format!(
            "Task {task} did not start in box {box_name}, because package {package} did not \
             build: {reason}"
        ),
        None => format!(
            "Task {task} did not start in box {box_name}, because the box could not start its \
             command."
        ),
    }
}

/// The exit code of a task run refused by [`entrypoint_launch_refusal`]: 3
/// for a patch entry that is not under `~/`, a refusal for the project's
/// configuration; else [`RUN_START_FAILED_EXIT`]. For a launch that
/// failed the box's actor set the record to `stopped`, and the box stays.
pub(crate) fn entrypoint_launch_exit(error: &crate::box_actor::AttachError) -> i32 {
    match error {
        crate::box_actor::AttachError::SpawnFailed(err)
            if crate::box_runtime::TaskPatchRefused::of(err).is_some() =>
        {
            i32::from(crate::env::EXIT_CONFIG)
        }
        _ => RUN_START_FAILED_EXIT,
    }
}

/// The exit code of a run whose box could not start its first process for
/// a reason other than the program itself: 125, a box runtime failure.
pub(crate) const RUN_START_FAILED_EXIT: i32 = 125;

/// How often a task run checks whether its box's entrypoint ended, and
/// whether the box's record keeps the end.
const ENTRYPOINT_POLL: Duration = Duration::from_millis(100);

/// How long the run waits for the box's actor to write the ended record
/// after the entrypoint's host ends.
const ENTRYPOINT_RECORD_WAIT: Duration = Duration::from_secs(30);

impl TaskEntrypointBox {
    /// Starts the box's entrypoint, or joins it when it already runs, and
    /// relays its stdin, stdout and stderr. The task's resolved variables
    /// go to the launch that starts the entrypoint (see
    /// [`crate::box_actor::entrypoint_env`]).
    async fn start(self, exec: TaskExec, session: BoxHandle) -> io::Result<TaskProcess> {
        let box_id = self.record.id;
        let box_name = self
            .record
            .name
            .clone()
            .unwrap_or_else(|| box_id.to_string());
        let span = tracing::info_span!(
            "task_run",
            box_id = %box_id,
            box_name = %box_name,
            task = %exec.task,
            stdin = tracing::field::Empty,
        );
        // `inherit_cwd`: the client sends a directory only for a task that
        // declares it. The entrypoint starts there. A directory that is not
        // in the uploaded tree starts the entrypoint at the root, with a
        // notice.
        let working = session.paths().await?.working;
        let (start_dir, start_notice) =
            match task_start_dir(true, &exec.cwd, working.as_utf8_path().as_std_path()) {
                Ok(dir) => (dir, None),
                Err(notice) => (None, Some(notice)),
            };
        crate::box_actor::entrypoint_env::stage(
            box_id,
            exec.env.into_iter().collect(),
            start_dir.clone(),
            exec.drop_env.clone(),
        );
        let username = self
            .record
            .username
            .clone()
            .unwrap_or_else(|| "user".to_string());
        let ensured = session.ensure_host(username).instrument(span.clone()).await;
        if ensured.is_err() {
            // An `ensure_host` that failed before the box's actor took the
            // staged values leaves them staged. Nothing launches for this
            // run, so no later launch of the box may take them.
            drop(crate::box_actor::entrypoint_env::take(&box_id));
        }
        let host = match ensured {
            Ok(host) => host,
            // The box's actor refused the start. The run says so in plain
            // words, without the spawn-failure prefix, and exits 1.
            Err(error) if crate::box_actor::EntrypointBehindHookShell::is(&error) => {
                span.in_scope(|| {
                    tracing::info!("task box: the entrypoint did not start behind a hook shell");
                });
                return Ok(TaskProcess::Refused(RefusedProcess::new(&format!(
                    "Task {task} did not start in box {box_name}. {why}",
                    task = exec.task,
                    why = crate::box_actor::ENTRYPOINT_BEHIND_HOOK_SHELL,
                ))));
            }
            // A refused resume is not a launch failure: its text names the
            // box's state (exited, stopped), which the user needs as is.
            Err(crate::box_actor::AttachError::ResumeRefused(error, _)) => {
                return Ok(TaskProcess::Refused(RefusedProcess::new(
                    &error.to_string(),
                )));
            }
            Err(error) => {
                span.in_scope(|| {
                    tracing::warn!(%error, "task box: the entrypoint did not launch");
                });
                return Ok(TaskProcess::Refused(RefusedProcess::with_code(
                    &entrypoint_launch_refusal(&exec.task, &box_name, &error),
                    entrypoint_launch_exit(&error),
                )));
            }
        };
        // The box runs its entrypoint on three pipes (T43): the run's stdin
        // goes to the entrypoint's stdin, and its stdout and stderr come
        // back as two streams.
        let io = match host.take_entrypoint_io().await {
            crate::box_runtime::EntrypointIoTake::Taken(io) => io,
            crate::box_runtime::EntrypointIoTake::OnTerminal => {
                span.in_scope(|| {
                    tracing::warn!(
                        "task box: the entrypoint has a terminal, so the run cannot relay it"
                    );
                });
                return Err(io::Error::other(
                    "The task's box runs its command on a terminal, so the run cannot pass its \
                     input and output.",
                ));
            }
            crate::box_runtime::EntrypointIoTake::Relayed => {
                // The run that started the entrypoint, or one that took its
                // place, still reads it. That run keeps the output and the
                // exit code. This run takes nothing, and its staged values
                // went with the join (see `ensure_host`).
                span.in_scope(|| {
                    tracing::info!("task box: another run relays the entrypoint; refused the run");
                });
                return Ok(TaskProcess::Refused(RefusedProcess::with_code(
                    &entrypoint_relayed_refusal(&exec.task, &box_name),
                    2,
                )));
            }
            crate::box_runtime::EntrypointIoTake::HostGone => {
                span.in_scope(|| {
                    tracing::warn!(
                        "task box: the box's host ended before the run took the entrypoint's \
                         streams"
                    );
                });
                return Err(io::Error::other(format!(
                    "Box {box_name} ended before the run connected to the task's input and \
                     output. The run cannot show the task's output."
                )));
            }
        };
        // Whether this run passes its stdin to the entrypoint.
        span.record("stdin", io.stdin.is_some());
        span.in_scope(|| {
            tracing::info!(
                drop_env = exec.drop_env.len(),
                start_dir = ?start_dir,
                stdin = io.stdin.is_some(),
                "task box: the run relays the box's entrypoint"
            );
        });

        // `None` for a run that joins an entrypoint another run started:
        // that run has the entrypoint's stdin.
        let stdin = io
            .stdin
            .map(tokio::net::unix::pipe::Sender::from_file)
            .transpose()?;
        let (stdout, stdout_writer) = tokio::io::duplex(64 * 1024);
        let (stderr, mut stderr_writer) = tokio::io::duplex(64 * 1024);
        if let Some(notice) = start_notice {
            stderr_writer.write_all(notice.as_bytes()).await?;
        }
        let relays = vec![
            spawn(relay_entrypoint_stream(io.stdout, stdout_writer).instrument(span.clone())),
            spawn(relay_entrypoint_stream(io.stderr, stderr_writer).instrument(span.clone())),
        ];
        Ok(TaskProcess::Entrypoint(Box::new(EntrypointProcess {
            host,
            record_dir: self.dir.clone(),
            box_id,
            box_name,
            task: exec.task,
            span,
            stdio: Some((stdin, stdout, stderr)),
            relays,
            released: false,
        })))
    }
}

/// Copies one output stream of the box's entrypoint to `out` until the
/// host ends the stream, then closes `out`. A pipe is no terminal, so the
/// bytes are the entrypoint's own.
async fn relay_entrypoint_stream(
    mut chunks: tokio::sync::mpsc::Receiver<Vec<u8>>,
    mut out: tokio::io::DuplexStream,
) {
    while let Some(chunk) = chunks.recv().await {
        if out.write_all(&chunk).await.is_err() {
            // Nobody reads the run any more. The entrypoint runs on, and
            // its output goes on to the box's log.
            return;
        }
    }
    let _ = out.shutdown().await;
}

/// The stdin that the in-box `min task run` forwards over its minenv
/// connection, as it goes to the task's stdin pipe (T123).
///
/// A thread copies the connection to the pipe and closes the pipe at the
/// connection's EOF, so the task reads EOF. When the task closes its stdin
/// or ends first, the thread reads on and drops the rest until the helper
/// closes its side. So the helper's writes never fail, and the run's last
/// lines (its `exit:` line among them) reach it.
pub(crate) struct ForwardedStdin {
    connection: std::os::unix::net::UnixStream,
    done: std::sync::mpsc::Receiver<io::Result<()>>,
    ended: bool,
    task_ended: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ForwardedStdin {
    /// Starts the copy of `connection` to `task_stdin`.
    pub(crate) fn start(
        connection: &std::os::unix::net::UnixStream,
        task_stdin: impl io::Write + Send + 'static,
    ) -> io::Result<Self> {
        let reader = connection.try_clone()?;
        let connection = connection.try_clone()?;
        let (tx, done) = std::sync::mpsc::channel();
        let task_ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ended_flag = task_ended.clone();
        std::thread::Builder::new()
            .name("task-stdin".to_string())
            .spawn(move || {
                let _ = tx.send(copy_forwarded_stdin(reader, task_stdin, &ended_flag));
            })?;
        Ok(Self {
            connection,
            done,
            ended: false,
            task_ended,
        })
    }

    /// Records that the task ended. A read of the connection that fails
    /// after this is not an error: the task no longer reads its stdin.
    pub(crate) fn task_ended(&self) {
        self.task_ended
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Waits for the copy to end, and keeps its result for [`Self::failure`].
    #[cfg(test)]
    pub(crate) fn wait_for_copy_end(&mut self) {
        let result = self.done.recv().unwrap_or(Ok(()));
        let (tx, done) = std::sync::mpsc::channel();
        let _ = tx.send(result);
        self.done = done;
    }

    /// The error that stopped the copy while the task still read its
    /// stdin, if the copy ended with one. Does not wait.
    pub(crate) fn failure(&mut self) -> Option<io::Error> {
        match self.done.try_recv() {
            Ok(Err(error)) => {
                self.ended = true;
                Some(error)
            }
            Ok(Ok(())) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                self.ended = true;
                None
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => None,
        }
    }

    /// Waits, up to `wait`, for the helper to close its side once the run
    /// sent its last line. Past `wait`, the connection's read side closes
    /// and the copy ends. Blocks, so call it off the runtime.
    pub(crate) fn finish(self, wait: Duration) {
        if self.ended {
            return;
        }
        if self.done.recv_timeout(wait).is_err() {
            tracing::warn!(
                wait_secs = wait.as_secs(),
                "the in-box min task run did not close its forwarded stdin; closed it"
            );
            let _ = self.connection.shutdown(std::net::Shutdown::Read);
            let _ = self.done.recv();
        }
    }
}

/// Copies `from` to `to` until `from` ends, and closes `to` then. A write
/// that fails means the task closed its stdin or ended. The copy then
/// drops the rest of `from` and reads on to its end. Only a read that
/// fails while the task reads its stdin is an error. A read that fails
/// once `task_ended` is set is not.
fn copy_forwarded_stdin(
    mut from: impl io::Read,
    to: impl io::Write,
    task_ended: &std::sync::atomic::AtomicBool,
) -> io::Result<()> {
    let mut to = Some(to);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if to.is_some() && !task_ended.load(std::sync::atomic::Ordering::SeqCst) => {
                return Err(e);
            }
            Err(_) => return Ok(()),
        };
        if let Some(pipe) = to.as_mut()
            && pipe
                .write_all(&buf[..n])
                .and_then(|()| pipe.flush())
                .is_err()
        {
            to = None;
        }
    }
}

/// The [`Process`] of a task run whose task is its box's entrypoint (T43).
/// Its stdin, stdout and stderr are the entrypoint's, through the pipes it
/// runs on, and its exit code is the one the box's record keeps when the
/// entrypoint returns.
///
/// The run does not own the entrypoint. A client that goes away, or a
/// kill of the run, stops the relay, and the box runs on (BOX-015). The
/// box ends when its entrypoint returns (BOX-038), and keeps its record.
pub struct EntrypointProcess {
    /// The entrypoint's host. The run reads the exit code once it ends.
    host: crate::box_runtime::HostHandle,
    /// Where the box's record is read from once the entrypoint ends: the
    /// box's actor stops with the box, so its handle answers no more.
    record_dir: boxes::store::BoxDir,
    box_id: SessionId,
    box_name: String,
    task: String,
    span: tracing::Span,
    stdio: Option<(
        Option<tokio::net::unix::pipe::Sender>,
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
    )>,
    /// The copies of the entrypoint's stdout and stderr to the run.
    relays: Vec<JoinHandle<()>>,
    released: bool,
}

/// The exit code a task run returns for the end its box's record keeps,
/// as `min` gives it for each end. `None` while the record keeps no end.
fn entrypoint_end_code(state: boxes::core::record::RecordState) -> Option<i32> {
    use boxes::core::record::{ExitEnding, RecordState, StopEnding};
    match state {
        RecordState::Exited(ExitEnding::Exit { exit_code })
        | RecordState::Stopped(StopEnding::ExitedFirst { exit_code }) => Some(exit_code),
        // 124 for a run past its timeout, and the 137 the record keeps for
        // an OOM kill (BOX-011).
        RecordState::Exited(ExitEnding::Timeout) => Some(124),
        RecordState::Exited(ExitEnding::Oom) => Some(137),
        // A stop by a signal borrows the shell's 128 + signal, so a `min
        // box stop` (SIGTERM) gives 143. A box the daemon found running at
        // its start was killed with it, as SIGKILL ends a process: 137.
        RecordState::Stopped(StopEnding::Signalled { signal }) => Some(128 + signal),
        RecordState::Stopped(StopEnding::AtDaemonStart) => Some(137),
        _ => None,
    }
}

impl EntrypointProcess {
    /// The exit code for the end the box's record keeps once its
    /// entrypoint ended ([`entrypoint_end_code`]).
    async fn recorded_code(&self) -> io::Result<Option<i32>> {
        let deadline = tokio::time::Instant::now() + ENTRYPOINT_RECORD_WAIT;
        loop {
            let dir = self.record_dir.clone();
            let record = crate::traced::spawn_blocking(move || dir.record())
                .await
                .map_err(io::Error::other)??;
            if let Some(code) = record.state().ok().and_then(entrypoint_end_code) {
                return Ok(Some(code));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::other(
                    "the task box's entrypoint ended, and its record keeps no exit code",
                ));
            }
            tokio::time::sleep(ENTRYPOINT_POLL).await;
        }
    }
}

impl Process for EntrypointProcess {
    type Stdin = std::pin::Pin<Box<dyn AsyncWrite + Send + Unpin>>;
    type Stdout = std::pin::Pin<Box<dyn AsyncRead + Send + Unpin>>;
    type Stderr = std::pin::Pin<Box<dyn AsyncRead + Send + Unpin>>;

    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
        // The client's stdin goes to the entrypoint's stdin, and the
        // bridge closes it at the client's EOF. Stdout and stderr are the
        // entrypoint's, as two streams.
        let (stdin, stdout, stderr) = self.stdio.take()?;
        let stdin: Self::Stdin = match stdin {
            Some(stdin) => Box::pin(stdin),
            None => Box::pin(tokio::io::sink()),
        };
        Some((stdin, Box::pin(stdout), Box::pin(stderr)))
    }

    async fn wait(&mut self) -> io::Result<Option<i32>> {
        if self.released {
            return Ok(None);
        }
        // One at a time, and each removed once it ended: the bridge can
        // drop this future and poll `wait` again.
        while let Some(relay) = self.relays.first_mut() {
            let _ = relay.await;
            self.relays.remove(0);
        }
        // A relay can stop before the entrypoint ends, when nobody reads
        // the run. The code comes only when the host ends, so wait for that.
        while self.host.is_alive() {
            tokio::time::sleep(ENTRYPOINT_POLL).await;
        }
        let code = self.recorded_code().await;
        let _entered = self.span.enter();
        match &code {
            Ok(code) => tracing::info!(
                box_id = %self.box_id,
                box_name = %self.box_name,
                task = %self.task,
                exit_code = ?code,
                "task run: returned the entrypoint's exit code"
            ),
            Err(error) => tracing::warn!(
                box_id = %self.box_id,
                box_name = %self.box_name,
                task = %self.task,
                %error,
                "task run: the entrypoint ended, and the run has no exit code"
            ),
        }
        code
    }

    fn start_kill(&mut self) -> io::Result<()> {
        // BOX-015: the loss of the run's client never stops the box. The
        // relay stops, and the box's entrypoint runs on.
        self.released = true;
        for relay in self.relays.drain(..) {
            relay.abort();
        }
        let _entered = self.span.enter();
        tracing::info!(
            box_id = %self.box_id,
            task = %self.task,
            "task run: the client left; the box runs on"
        );
        Ok(())
    }
}

/// A synthetic [`Process`] for a task run the daemon refused to start: it
/// writes the refusal on stderr and exits with its code, 1 unless set,
/// without spawning anything.
pub struct RefusedProcess {
    /// `Some` until `take_stdio` hands the streams out; `None` thereafter.
    stderr: Option<Vec<u8>>,
    /// The exit code the run returns.
    code: i32,
}

impl RefusedProcess {
    fn new(text: &str) -> Self {
        Self::with_code(text, 1)
    }

    /// A refusal that exits with `code`.
    fn with_code(text: &str, code: i32) -> Self {
        Self {
            stderr: Some(format!("{text}\n").into_bytes()),
            code,
        }
    }
}

impl Process for RefusedProcess {
    type Stdin = std::pin::Pin<Box<dyn AsyncWrite + Send + Unpin>>;
    type Stdout = std::pin::Pin<Box<dyn AsyncRead + Send + Unpin>>;
    type Stderr = std::pin::Pin<Box<dyn AsyncRead + Send + Unpin>>;

    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
        let bytes = self.stderr.take()?;
        Some((
            Box::pin(tokio::io::sink()),
            Box::pin(tokio::io::empty()),
            Box::pin(std::io::Cursor::new(bytes)),
        ))
    }

    async fn wait(&mut self) -> io::Result<Option<i32>> {
        Ok(Some(self.code))
    }

    fn start_kill(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Runs an unsandboxed process to service an ssh execution. See [`TaskExec`],
/// this must only be used to service specific safe invocations like `git recieve-pack`.
#[derive(Debug, Clone)]
pub struct TokioExec {
    pub argv: String,
    pub cwd: DaemonAbsPath,
    pub env: BTreeMap<String, String>,
    /// Environment variables to strip from the child process. Used to
    /// keep Git repository-location variables inherited from the daemon
    /// from redirecting `git init` / `git upload-pack` away from the
    /// session workspace.
    pub drop_env: BTreeSet<String>,
}

impl Exec for TokioExec {
    type Process = TokioProcess;

    // The process runs on the daemon's host, not in the box, so the
    // destroy's host teardown does not stop it.
    const ENDED_BY_BOX_DESTROY: bool = false;

    /// One program (`git receive-pack`, `git upload-pack`): input it leaves
    /// unread after closing its stdin has no other reader, as for a
    /// session exec.
    fn unread_stdin(&self) -> UnreadStdin {
        UnreadStdin::Discard
    }

    fn exec(self, _session: BoxHandle) -> BoxStream<'static, io::Result<Self::Process>> {
        stream::once(async move { self.spawn() }).boxed()
    }
}

impl TokioExec {
    /// Starts the command: `/bin/sh -c` the argv in `cwd`, as the leader
    /// of a process group of its own ([`TokioProcess::group`]).
    pub(super) fn spawn(&self) -> io::Result<TokioProcess> {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(&self.argv)
            .current_dir(<DaemonAbsPath as AsRef<std::path::Path>>::as_ref(&self.cwd))
            .envs(&self.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            // A group of its own, so a stop reaches what the command
            // starts: a push's post-receive hook and the git commands it
            // runs, which a stop of receive-pack alone would leave running.
            .process_group(0);
        for name in &self.drop_env {
            cmd.env_remove(name);
        }
        cmd.spawn().map(TokioProcess::group)
    }
}

/// What to run inside the session, and whether a shell stands between the
/// client's words and the process.
#[derive(Debug, Clone)]
pub enum BoxProgram {
    /// A command line for the session's shell. The client wrote a shell
    /// command, so quoting, globs, pipes and redirections are part of what it
    /// means — matching what `ssh host '...'` does everywhere else.
    Shell(String),
    /// An argv to exec directly. Nothing re-splits these words, which is the
    /// whole point: a shell in the middle would undo the quoting the client
    /// already resolved. Guaranteed non-empty by
    /// [`minimald_rpc::exec::ExecRequest::parse`].
    Argv(Vec<String>),
}

impl BoxProgram {
    /// The program and arguments to hand the session, resolving a shell
    /// command into an explicit `bash -c` argv.
    pub(super) fn argv(self) -> (String, Vec<String>) {
        match self {
            Self::Shell(cmd) => (SESSION_SHELL.to_string(), vec!["-c".to_string(), cmd]),
            Self::Argv(mut words) => {
                // Non-empty by construction; `remove(0)` cannot panic.
                let program = words.remove(0);
                (program, words)
            }
        }
    }
}

/// An [`Exec`] that runs a command *inside* the session's sandbox, joining the
/// namespaces of the running session process.
#[derive(Debug, Clone)]
pub struct BoxExec {
    pub program: BoxProgram,
    /// Variables layered over the session's own for this one process: the
    /// exec's `TRACEPARENT` on telemetry opt-in ([`minimald_rpc::taskenv::trace_env`]).
    pub extra_env: BTreeMap<String, String>,
    /// The SSH username, needed only if the session has no host running and one
    /// has to be launched to service this request.
    pub conn_username: String,
}

/// The shell a session's exec requests run under — the same absolute path the
/// session launcher execs for an interactive shell, since the generic rootfs
/// has no `/bin/bash`.
pub(super) const SESSION_SHELL: &str = "/usr/bin/bash";

impl Exec for BoxExec {
    type Process = TokioProcess;

    /// One program: input it leaves unread after closing its stdin has no
    /// other reader.
    fn unread_stdin(&self) -> UnreadStdin {
        UnreadStdin::Discard
    }

    fn exec(self, session: BoxHandle) -> BoxStream<'static, io::Result<Self::Process>> {
        stream::once(async move {
            // Launching the sandbox is part of servicing the request: an exec
            // against an idle session should work, not fail because nobody
            // happens to be holding a terminal open.
            let host = session
                .ensure_host(self.conn_username)
                .await
                .map_err(|e| io::Error::other(format!("{e}")))?;
            let (program, args) = self.program.argv();
            let command = host
                .command_in_session_env(&program, &args, self.extra_env)
                .await?;

            let mut command = Command::from(command);
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            // This spawns the shim — us, re-exec'd — not the user's command, so
            // a bare ENOENT reads as a missing shell. Name the path (#1175).
            let shim = command.as_std().get_program().to_owned();
            command.spawn().map(TokioProcess::shim).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "re-execing {} as the session-namespace shim: {e}",
                        std::path::Path::new(&shim).display()
                    ),
                )
            })
        })
        .boxed()
    }
}

/// `Process` implementation backed by [`tokio::process::Child`].
#[derive(Debug)]
pub struct TokioProcess {
    pub(super) child: Child,
    /// Whether [`Process::start_kill`] sends SIGTERM, with a SIGKILL
    /// escalation in [`Process::wait`], rather than an immediate SIGKILL.
    /// Only the injection shim handles SIGTERM by killing its whole process
    /// group; any other child gets the immediate SIGKILL.
    pub(super) graceful: bool,
    /// Whether a graceful [`Process::start_kill`] has asked the child to
    /// exit, which arms the escalation in [`Process::wait`].
    pub(super) terminating: bool,
    /// Whether the child leads a process group of its own, which
    /// [`Process::start_kill`] then SIGKILLs whole.
    pub(super) group: bool,
}

impl TokioProcess {
    /// A child that [`Process::start_kill`] SIGKILLs at once.
    pub(super) fn new(child: Child) -> Self {
        Self {
            child,
            graceful: false,
            terminating: false,
            group: false,
        }
    }

    /// A child spawned as the leader of a process group of its own, which
    /// [`Process::start_kill`] SIGKILLs whole, so nothing the child started
    /// outlives a stop ([`TokioExec`]).
    pub(super) fn group(child: Child) -> Self {
        Self {
            group: true,
            ..Self::new(child)
        }
    }

    /// The injection shim, which [`Process::start_kill`] SIGTERMs so its
    /// handler can kill the injected process's whole group.
    pub(super) fn shim(child: Child) -> Self {
        Self {
            graceful: true,
            ..Self::new(child)
        }
    }
}

impl Process for TokioProcess {
    type Stdin = ChildStdin;
    type Stdout = ChildStdout;
    type Stderr = ChildStderr;

    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
        Some((
            self.child.stdin.take()?,
            self.child.stdout.take()?,
            self.child.stderr.take()?,
        ))
    }

    async fn wait(&mut self) -> io::Result<Option<i32>> {
        // Never asked to die: a plain wait, as before.
        if !self.terminating {
            return self.child.wait().await.map(|s| s.code());
        }
        // Longer than the shim's own grace period for the group, so the shim
        // always delivers the group's SIGKILL itself; this one is the fallback
        // for a wedged shim (see `nsenter::GROUP_GRACE`).
        match tokio::time::timeout(crate::nsenter::SHIM_ESCALATION, self.child.wait()).await {
            Ok(status) => status.map(|s| s.code()),
            // The shim did not exit: escalate to SIGKILL and wait it out.
            Err(_elapsed) => {
                self.child.start_kill()?;
                self.child.wait().await.map(|s| s.code())
            }
        }
    }

    fn start_kill(&mut self) -> io::Result<()> {
        if self.group
            && let Some(pid) = self.child.id()
        {
            // SAFETY: `pid` is the live (not yet reaped) leader `Child`
            // holds, so the group it names is this child's; `killpg(2)` has
            // no Rust-side invariants.
            if unsafe { libc::killpg(pid as libc::pid_t, libc::SIGKILL) } == -1 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(err);
                }
            }
        }
        if !self.graceful {
            return self.child.start_kill();
        }
        // The shim is the direct child; SIGTERM reaches it and, through the
        // handler it installs, its whole process group, which the shim SIGKILLs
        // after its grace period. If the shim itself does not exit within
        // `SHIM_ESCALATION`, `wait` escalates to SIGKILL (above).
        // `id()` is `None` once the child has been reaped; nothing to signal.
        if let Some(pid) = self.child.id() {
            // SAFETY: `pid` is the live shim pid `Child` holds; `kill(2)` is
            // async-signal-safe and has no Rust-side invariants.
            if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } == -1 {
                let err = io::Error::last_os_error();
                // ESRCH means it already exited between `id()` and `kill`; that
                // is success, not an error the caller must handle.
                if err.raw_os_error() != Some(libc::ESRCH) {
                    return Err(err);
                }
            }
        }
        self.terminating = true;
        Ok(())
    }
}

/// Mints an exec id (BOX-149): a UUIDv7, whatever the exec's mode.
pub(crate) fn mint_exec_id() -> ExecId {
    ExecId::parse(&uuid::Uuid::now_v7().hyphenated().to_string())
        .expect("a hyphenated UUIDv7 always parses as an exec id")
}

/// The program and arguments an exec's argv runs as, with no shell between
/// the client's words and the process (BOX-149). The box host joins them to
/// the box's namespaces and cgroup ([`crate::nsenter::Injection`]).
pub(crate) fn exec_argv(argv: Vec<String>) -> (String, Vec<String>) {
    BoxProgram::Argv(argv).argv()
}

/// The box an exec runs in, as the exec's events and transcript need it.
#[derive(Debug, Clone)]
pub(crate) struct ExecBox {
    /// The box's record, for the id and parent its events carry.
    pub(crate) record: boxes::Record,
    /// The box's state directory, where its record, its events and its
    /// exec transcripts live.
    pub(crate) dir: camino::Utf8PathBuf,
}

impl ExecBox {
    /// The box `session` names, read from its live actor.
    pub(crate) async fn of(session: &BoxHandle) -> io::Result<Self> {
        let record = session.record().await?;
        let paths = session.paths().await?;
        // Every directory in `BoxPaths` sits in the box's state directory,
        // beside `record.json`.
        let dir = paths
            .home
            .as_utf8_path()
            .parent()
            .ok_or_else(|| io::Error::other("the box's home directory has no parent"))?
            .to_path_buf();
        Ok(Self { record, dir })
    }

    /// Whether the spec stored beside the box's record lets the box run
    /// commands (BOX-153). It reads only `io.exec_enabled`, as the PTY
    /// check of a resume reads `io.pty_enabled`. A box with no stored spec,
    /// or a spec without a `false` key, takes commands. The gate fails
    /// closed: a stored spec that cannot be read or does not parse refuses.
    pub(crate) fn exec_gate(&self) -> ExecGate {
        match std::fs::read(self.dir.join(boxes::store::SPEC_FILE)) {
            Ok(bytes) => match stored_spec_disables_exec(&bytes) {
                Some(true) => ExecGate::Disabled,
                Some(false) => ExecGate::Enabled,
                None => {
                    tracing::warn!(
                        box_id = %self.record.id,
                        "exec: the box's stored spec does not parse; exec refused"
                    );
                    ExecGate::SpecUnreadable
                }
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => ExecGate::Enabled,
            Err(error) => {
                tracing::warn!(
                    box_id = %self.record.id,
                    %error,
                    "exec: could not read the box's stored spec; exec refused"
                );
                ExecGate::SpecUnreadable
            }
        }
    }

    /// Writes one exec event about `id` to the box's events file
    /// (BOX-152): the exec's id, mode, PTY flag, principal and argv, and
    /// for an `exec_exited` event its exit code and reason. A failed write
    /// is logged and never ends the exec.
    pub(crate) fn write_event(
        &self,
        kind: boxes::events::BoxEventType,
        id: &ExecId,
        mode: ExecMode,
        facts: &ExecFacts,
        exit: Option<ExecExit>,
    ) {
        use boxes::events::exec_data;
        let mut event = boxes::events::BoxEvent::for_record(&self.record, kind);
        event
            .data
            .insert(exec_data::EXEC_ID.into(), id.as_str().into());
        event
            .data
            .insert(exec_data::MODE.into(), mode.name().into());
        event
            .data
            .insert(exec_data::PTY.into(), (mode == ExecMode::Tty).into());
        event
            .data
            .insert(exec_data::PRINCIPAL.into(), facts.principal.as_str().into());
        event.data.insert(
            exec_data::ARGV.into(),
            serde_json_lenient::Value::Array(
                facts.argv.iter().map(|word| word.as_str().into()).collect(),
            ),
        );
        if let Some(exit) = exit {
            event.data.insert(
                exec_data::EXIT_CODE.into(),
                exit.code
                    .map_or(serde_json_lenient::Value::Null, Into::into),
            );
            event
                .data
                .insert(exec_data::REASON.into(), exit.reason.name().into());
        }
        #[cfg(test)]
        if kind == boxes::events::BoxEventType::ExecStarted {
            stop_at_start::observe(self.record.id, id);
        }
        let path = self.dir.join(boxes::events::EVENTS_FILE);
        if let Err(error) = boxes::store::append_event_at(&path, &event) {
            tracing::warn!(
                exec_id = %id,
                event_type = kind.name(),
                %error,
                "exec: could not write the box event"
            );
        }
    }
}

/// What the stored spec says about exec (BOX-153).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecGate {
    /// The box takes commands.
    Enabled,
    /// The spec sets `io.exec_enabled = false`.
    Disabled,
    /// A stored spec exists but cannot be read or parsed, so the gate
    /// refuses.
    SpecUnreadable,
}

/// Whether the spec `bytes` set `io.exec_enabled = false` (BOX-153).
/// `None` when the bytes do not parse as a JSON object.
pub(crate) fn stored_spec_disables_exec(bytes: &[u8]) -> Option<bool> {
    let spec = serde_json_lenient::from_slice::<serde_json_lenient::Value>(bytes).ok()?;
    if !spec.is_object() {
        return None;
    }
    Some(
        spec.get("io")
            .and_then(|io| io.get("exec_enabled")?.as_bool())
            == Some(false),
    )
}

/// Who ran an exec and what it ran, as its events carry them (BOX-152).
#[derive(Debug, Clone, Default)]
pub(crate) struct ExecFacts {
    /// The user the exec request came from.
    pub(crate) principal: String,
    /// The exec's argv, as the client sent it.
    pub(crate) argv: Vec<String>,
}

/// What a tty or a detached exec needs to start (BOX-149).
#[derive(Debug)]
pub(crate) struct ManagedStart {
    pub(crate) id: ExecId,
    pub(crate) mode: ExecMode,
    pub(crate) exec_box: ExecBox,
    /// The exec's own timeout. `None` leaves it to the box's ceilings.
    pub(crate) timeout: Option<Duration>,
    /// The terminal's rows and columns, for a tty exec.
    pub(crate) winsize: (u16, u16),
    /// Who ran the exec and what it runs, for its events.
    pub(crate) facts: ExecFacts,
}

/// Starts a tty or a detached exec from `command`, which runs the exec's
/// argv in the box, and returns its entry at once. The exec then runs on
/// its own, with no client: a supervisor waits for it, ends it at its own
/// timeout, records its exit and writes its `exec_exited` event.
///
/// A detached exec gets `/dev/null` for stdin, so its stdin is closed at
/// creation, and one pipe for its stdout and stderr. A pump copies the pipe
/// to its transcript. A tty exec gets a fresh terminal for all three, and a
/// pump copies the terminal to the transcript and to every attached client.
/// The transcript holds at most [`TRANSCRIPT_CAP`] bytes, the newest.
///
/// `graceful` is true for the injection shim, which a stop SIGTERMs so it
/// can end the exec's whole process group, then SIGKILLs.
pub(crate) fn start_managed_exec(
    start: ManagedStart,
    command: std::process::Command,
    graceful: bool,
) -> io::Result<Arc<ExecEntry>> {
    start_managed_exec_within(start, command, graceful, HeldInputLimits::for_daemon())
}

/// [`start_managed_exec`], with the bounds on what a tty exec's terminal
/// holds of the input that clients type.
pub(super) fn start_managed_exec_within(
    start: ManagedStart,
    mut command: std::process::Command,
    graceful: bool,
    input_limits: HeldInputLimits,
) -> io::Result<Arc<ExecEntry>> {
    let ManagedStart {
        id,
        mode,
        exec_box,
        timeout,
        winsize,
        facts,
    } = start;
    let transcript_path = boxes::store::exec_transcript_path(&exec_box.dir, id.as_str());
    if let Some(dir) = transcript_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let transcript = CappedTranscript::create(&transcript_path)?;

    let source = match mode {
        ExecMode::Tty => {
            let (master, slave) = open_terminal(winsize)?;
            command
                .stdin(Stdio::from(slave.try_clone()?))
                .stdout(Stdio::from(slave.try_clone()?))
                .stderr(Stdio::from(slave));
            master
        }
        ExecMode::Detached | ExecMode::Attached => {
            // `std::io::pipe` makes both ends close-on-exec. The copies the
            // command gets through `dup2` are not.
            let (reader, writer) = std::io::pipe()?;
            command
                .stdin(Stdio::null())
                .stdout(Stdio::from(writer.try_clone()?))
                .stderr(Stdio::from(writer));
            std::fs::File::from(std::os::fd::OwnedFd::from(reader))
        }
    };
    // The pump and the feed wait for the descriptor in the runtime, not in a
    // blocking thread, so the supervisor can stop them. A write to a terminal
    // whose program reads nothing would otherwise hold a thread for good.
    crate::net::switch::set_nonblocking(std::os::fd::AsRawFd::as_raw_fd(&source))?;
    let mut command = Command::from(command);
    command.kill_on_drop(true);
    let child = command.spawn()?;
    // The command holds the parent's copies of the terminal's slave side or
    // the pipe's write end. Dropped now, so the pump sees the end of the
    // output when the exec ends.
    drop(command);
    let process = if graceful {
        TokioProcess::shim(child)
    } else {
        TokioProcess::new(child)
    };

    let (terminal, feed) = match mode {
        ExecMode::Tty => {
            let (terminal, input) = ExecTerminal::new(input_limits);
            let writer = source.try_clone()?;
            (Some(terminal), Some((writer, input)))
        }
        ExecMode::Detached | ExecMode::Attached => (None, None),
    };
    // The stop is registered before the entry, and both before
    // `exec_started`. A stop of the id that a follower of the events sees
    // first then finds the exec and ends it (BOX-151).
    let stop = register_stop(&id);
    let entry = Arc::new(ExecEntry::new(
        id.clone(),
        exec_box.record.id,
        mode,
        facts.argv.clone(),
        transcript_path,
        terminal,
    ));
    register_exec(Arc::clone(&entry));
    exec_box.write_event(
        boxes::events::BoxEventType::ExecStarted,
        &id,
        mode,
        &facts,
        None,
    );
    tracing::info!(
        exec_id = %id,
        mode = mode.name(),
        timeout_secs = timeout.map(|t| t.as_secs()),
        transcript = %entry.transcript,
        "exec started"
    );

    let pump = spawn(pump_output(Arc::clone(&entry), source, transcript));
    let feed = feed.map(|(writer, input)| spawn(feed_terminal(writer, input)));
    spawn(supervise_managed_exec(
        Arc::clone(&entry),
        process,
        timeout,
        pump,
        feed,
        exec_box,
        facts,
        stop,
    ));
    Ok(entry)
}

/// How long the supervisor of an exec waits, after the exec exits, for the
/// pump to copy what the terminal or the pipe still holds. A descendant that
/// keeps the terminal or the pipe open must not hold the exit back.
const TERMINAL_DRAIN: Duration = Duration::from_secs(1);

/// Waits for a managed exec, ends it at its own timeout, and records how it
/// ended: on its entry for a wait, in the daemon log, and as the box's
/// `exec_exited` event. The box itself is not touched.
#[expect(
    clippy::too_many_arguments,
    reason = "the exec's process, its helpers and its facts, from one call site"
)]
async fn supervise_managed_exec(
    entry: Arc<ExecEntry>,
    mut process: TokioProcess,
    timeout: Option<Duration>,
    mut pump: JoinHandle<()>,
    feed: Option<JoinHandle<()>>,
    exec_box: ExecBox,
    facts: ExecFacts,
    stop: CancellationToken,
) {
    let (status, reason) = wait_or_stop(&mut process, timeout, &stop, &entry.id).await;
    forget_stop(&entry.id);
    entry.close_input();
    // Nothing reads the terminal now. A feed that waits to write ends here.
    if let Some(feed) = feed {
        feed.abort();
    }
    // The pump stops at the drain, in every mode. A descendant that keeps
    // the terminal or the pipe open must not hold the pump, its descriptor
    // and its transcript file for the daemon's life. The pump waits in the
    // runtime, not in a blocking thread, so the abort ends it.
    if tokio::time::timeout(TERMINAL_DRAIN, &mut pump)
        .await
        .is_err()
    {
        tracing::info!(
            exec_id = %entry.id,
            mode = entry.mode.name(),
            "exec: output still open after the exit; the transcript stops here"
        );
        pump.abort();
    }
    let code = status.unwrap_or_else(|error| {
        tracing::warn!(exec_id = %entry.id, %error, "exec: failed to wait for the command");
        None
    });
    let exit = ExecExit { code, reason };
    exec_box.write_event(
        boxes::events::BoxEventType::ExecExited,
        &entry.id,
        entry.mode,
        &facts,
        Some(exit),
    );
    tracing::info!(
        exec_id = %entry.id,
        mode = entry.mode.name(),
        exit_code = code,
        reason = reason.name(),
        "exec ended"
    );
    entry.finish(exit);
}

/// The stop of every exec that still runs, by its id (BOX-151): a tty or a
/// detached exec, and an attached one.
/// The supervisor of the exec removes its token when the exec ends.
static STOPS: std::sync::LazyLock<std::sync::Mutex<BTreeMap<ExecId, CancellationToken>>> =
    std::sync::LazyLock::new(Default::default);

pub(crate) fn register_stop(id: &ExecId) -> CancellationToken {
    let token = CancellationToken::new();
    STOPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id.clone(), token.clone());
    token
}

pub(crate) fn forget_stop(id: &ExecId) {
    STOPS.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
}

/// How a stop of one exec ended (BOX-151).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecStopAnswer {
    /// How the exec ended.
    pub(crate) exit: ExecExit,
    /// Set when the exec had already ended before the stop, so the stop
    /// sent no signal.
    pub(crate) already_ended: bool,
}

/// Fires the stop of the exec `id` of the box `box_id` (BOX-151). Answers
/// the exec's entry, and whether a stop token was still there to fire.
/// `None` when this daemon holds no entry for that exec.
fn fire_stop(box_id: SessionId, id: &ExecId) -> Option<(Arc<ExecEntry>, bool)> {
    let entry = find_exec(box_id, id)?;
    let token = STOPS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(id)
        .cloned();
    let fired = match token {
        Some(token) => {
            tracing::info!(exec_id = %id, %box_id, "exec stop requested");
            token.cancel();
            true
        }
        None => {
            tracing::info!(exec_id = %id, %box_id, "exec stop: the exec already ended");
            false
        }
    };
    Some((entry, fired))
}

/// Stops the exec `id` of the box `box_id` and waits for its end (BOX-151):
/// SIGTERM to its process group, a wait, then SIGKILL, through
/// [`Process::start_kill`] of the injection shim. Only that exec ends. The
/// box and its other execs keep running. An exec that already ended
/// answers with its exit. `None` when this daemon holds no entry for exec
/// `id` in that box. The caller then reads the box's events for an exec
/// that a daemon before a restart started, with [`stored_exec_exit`].
pub(crate) async fn stop_exec(box_id: SessionId, id: &ExecId) -> Option<ExecStopAnswer> {
    let (entry, fired) = fire_stop(box_id, id)?;
    Some(ExecStopAnswer {
        exit: entry.wait().await,
        already_ended: !fired,
    })
}

/// A test hook that stops an exec at the earliest point its id is
/// observable: when its `exec_started` event is written (BOX-151).
#[cfg(test)]
pub(crate) mod stop_at_start {
    use super::*;

    /// The boxes whose execs the hook stops, and for each exec it saw,
    /// whether the stop found the exec and fired.
    static ARMED: std::sync::LazyLock<
        std::sync::Mutex<BTreeMap<SessionId, BTreeMap<ExecId, bool>>>,
    > = std::sync::LazyLock::new(Default::default);

    /// Stops every exec of `box_id` as its `exec_started` is written.
    pub(crate) fn arm(box_id: SessionId) {
        ARMED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(box_id, BTreeMap::new());
    }

    /// The execs of `box_id` the hook saw, and whether each stop fired.
    pub(crate) fn seen(box_id: SessionId) -> BTreeMap<ExecId, bool> {
        ARMED
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&box_id)
            .cloned()
            .unwrap_or_default()
    }

    pub(super) fn observe(box_id: SessionId, id: &ExecId) {
        let mut armed = ARMED.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(seen) = armed.get_mut(&box_id) {
            let fired = matches!(fire_stop(box_id, id), Some((_, true)));
            seen.insert(id.clone(), fired);
        }
    }
}

/// Waits for `process` as [`wait_with_timeout`] does, and ends it when
/// `stop` fires (BOX-151).
async fn wait_or_stop<P: Process>(
    process: &mut P,
    timeout: Option<Duration>,
    stop: &CancellationToken,
    id: &ExecId,
) -> (io::Result<Option<i32>>, ExecExitReason) {
    let ended = tokio::select! {
        out = wait_with_timeout(process, timeout) => Some(out),
        () = stop.cancelled() => None,
    };
    if let Some(out) = ended {
        return out;
    }
    if let Err(error) = process.start_kill() {
        tracing::warn!(exec_id = %id, %error, "exec: failed to stop the command");
    }
    let status = wait_after_stop(process).await;
    tracing::info!(exec_id = %id, "exec stopped");
    (status, ExecExitReason::Exited)
}

/// Waits for `process`, and ends it once `timeout` runs out (BOX-149):
/// [`Process::start_kill`] (for the shim, SIGTERM to the exec's process
/// group, its grace period, then SIGKILL), then a wait for the end.
pub(crate) async fn wait_with_timeout<P: Process>(
    process: &mut P,
    timeout: Option<Duration>,
) -> (io::Result<Option<i32>>, ExecExitReason) {
    let Some(timeout) = timeout else {
        return (process.wait().await, ExecExitReason::Exited);
    };
    match tokio::time::timeout(timeout, process.wait()).await {
        Ok(status) => (status, ExecExitReason::Exited),
        Err(_elapsed) => {
            tracing::info!(
                timeout_secs = timeout.as_secs(),
                "exec: the command ran past its timeout; stopping it"
            );
            if let Err(error) = process.start_kill() {
                tracing::warn!(%error, "exec: failed to stop the command at its timeout");
            }
            (wait_after_stop(process).await, ExecExitReason::Timeout)
        }
    }
}

/// How long a wait for a command lasts after its timeout asked it to stop.
/// Longer than the shim's own escalation to SIGKILL, so a command that the
/// stop reaches always ends inside it.
pub(crate) const STOP_BOUND: Duration =
    Duration::from_secs(crate::nsenter::SHIM_ESCALATION.as_secs() + 5);

/// Waits for `process` after a stop at its timeout, for at most
/// [`STOP_BOUND`]. A command that the stop did not reach, or that does not
/// end, gives an error in place of a wait that never returns, so the exec
/// still records an end.
pub(crate) async fn wait_after_stop<P: Process>(process: &mut P) -> io::Result<Option<i32>> {
    match tokio::time::timeout(STOP_BOUND, process.wait()).await {
        Ok(status) => status,
        Err(_elapsed) => {
            // A last SIGKILL; an error here changes nothing we can act on.
            let _ = process.start_kill();
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the command did not end after it was stopped at its timeout",
            ))
        }
    }
}

/// Opens a terminal pair of `rows` by `cols`, both sides close-on-exec. The
/// slave side becomes the exec's stdio through `dup2`, which clears the flag
/// on the copies the exec gets.
pub(super) fn open_terminal(
    (rows, cols): (u16, u16),
) -> io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::{FromRawFd as _, OwnedFd};

    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: valid out-pointers for both descriptors and the size, and
    // NULL for the optional name and termios.
    let ret = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &size,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openpty` succeeded, so both descriptors are open and ours.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    for fd in [&master, &slave] {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `fd` is a live descriptor this function owns.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((std::fs::File::from(master), std::fs::File::from(slave)))
}

/// Copies an exec's output to its transcript until the output ends. For a
/// tty exec, `source` is the terminal: the pump also sends each chunk to
/// every attached client, and the terminal ends with `EIO` once the last
/// slave descriptor is gone. For a detached exec, `source` is the read end
/// of its pipe, which ends when the last writer closes it.
async fn pump_output(
    entry: Arc<ExecEntry>,
    source: std::fs::File,
    mut transcript: CappedTranscript,
) {
    use std::io::Read as _;

    // SAFETY: the `AsyncFd` owns `source` for its whole life, and nothing
    // else closes or reuses the descriptor while it is registered.
    let source = match unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(source, tokio::io::Interest::READABLE)
    } {
        Ok(source) => source,
        Err(error) => {
            tracing::warn!(exec_id = %entry.id, %error, "exec: could not watch the output");
            return;
        }
    };
    let mut buf = vec![0u8; 8192];
    loop {
        let mut ready = match source.readable().await {
            Ok(ready) => ready,
            Err(error) => {
                tracing::warn!(exec_id = %entry.id, %error, "exec: output read failed");
                break;
            }
        };
        let closed = ready.ready().is_read_closed();
        match ready.try_io(|fd| fd.get_ref().read(&mut buf)) {
            // A closed state is never cleared, so a wait for it returns at
            // once: with nothing to read, the output has ended.
            Err(_would_block) if closed => break,
            Err(_would_block) => continue,
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => entry.record_output(&mut transcript, &buf[..n]),
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => break,
            Ok(Err(error)) => {
                tracing::warn!(exec_id = %entry.id, %error, "exec: output read failed");
                break;
            }
        }
    }
}

/// Writes what attached clients type to a tty exec's terminal, until the
/// exec ends: its supervisor then clears the input and stops this feed.
/// Each read releases its bytes from the held counts, so a terminal that
/// takes nothing leaves the rest held, within the bounds.
async fn feed_terminal(master: std::fs::File, mut input: HeldInputReader) {
    use std::io::Write as _;

    // SAFETY: the `AsyncFd` owns `master` for its whole life, and nothing
    // else closes or reuses the descriptor while it is registered.
    let Ok(master) = (unsafe {
        tokio::io::unix::AsyncFd::register_with_interest(master, tokio::io::Interest::WRITABLE)
    }) else {
        return;
    };
    let mut buf = vec![0u8; 8192];
    loop {
        let n = match input.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let mut rest = &buf[..n];
        while !rest.is_empty() {
            let Ok(mut ready) = master.writable().await else {
                return;
            };
            let closed = ready.ready().is_write_closed();
            match ready.try_io(|fd| fd.get_ref().write(rest)) {
                // A closed state is never cleared, so a wait for it returns
                // at once: the program is gone and nothing reads the
                // terminal. Without this the feed spins in one poll.
                Err(_would_block) if closed => return,
                Err(_would_block) => {}
                Ok(Ok(0)) => return,
                Ok(Ok(written)) => rest = &rest[written..],
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(_)) => return,
            }
        }
    }
}

/// An [`Exec`] for an attached exec with its own timeout: a [`BoxExec`]
/// whose process ends once the timeout runs out (BOX-149).
#[derive(Debug, Clone)]
pub struct TimedBoxExec {
    pub inner: BoxExec,
    pub timeout: Option<Duration>,
    /// Set when the timeout ended the exec, for its `exec_exited` reason.
    pub timed_out: Arc<AtomicBool>,
    /// Fires when a stop of the exec's id ends it (BOX-151).
    pub stop: CancellationToken,
}

impl Exec for TimedBoxExec {
    type Process = TimedProcess<TokioProcess>;

    fn unread_stdin(&self) -> UnreadStdin {
        UnreadStdin::Discard
    }

    fn exec(self, session: BoxHandle) -> BoxStream<'static, io::Result<Self::Process>> {
        let Self {
            inner,
            timeout,
            timed_out,
            stop,
        } = self;
        inner
            .exec(session)
            .map(move |spawned| {
                spawned.map(|inner| TimedProcess {
                    inner,
                    deadline: timeout_deadline(timeout),
                    timed_out: Arc::clone(&timed_out),
                    stop: stop.clone(),
                    stopped: false,
                })
            })
            .boxed()
    }
}

/// When an exec's own `timeout` runs out, from now. A timeout too far out
/// for the clock to hold is no deadline: the box's own ceilings still
/// apply, and the exec is not refused after its process started.
pub(crate) fn timeout_deadline(timeout: Option<Duration>) -> Option<tokio::time::Instant> {
    timeout.and_then(|t| tokio::time::Instant::now().checked_add(t))
}

/// A [`Process`] that [`Process::start_kill`]s itself at its deadline, or
/// when a stop of its exec fires.
#[derive(Debug)]
pub struct TimedProcess<P> {
    pub(super) inner: P,
    pub(super) deadline: Option<tokio::time::Instant>,
    pub(super) timed_out: Arc<AtomicBool>,
    pub(super) stop: CancellationToken,
    /// Set once the stop asked the process to end.
    pub(super) stopped: bool,
}

impl<P: Process> Process for TimedProcess<P> {
    type Stdin = P::Stdin;
    type Stdout = P::Stdout;
    type Stderr = P::Stderr;

    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
        self.inner.take_stdio()
    }

    // Cancel-safe: the deadline is fixed at the spawn, the inner `wait` is
    // cancel-safe, and `timed_out` and `stopped` are set before the next
    // await point.
    async fn wait(&mut self) -> io::Result<Option<i32>> {
        if !self.timed_out.load(Ordering::SeqCst) && !self.stopped {
            let deadline = self.deadline;
            let stop = self.stop.clone();
            let at_deadline = async move {
                match deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                status = self.inner.wait() => return status,
                () = at_deadline => {
                    self.timed_out.store(true, Ordering::SeqCst);
                    tracing::info!("exec: the command ran past its timeout; stopping it");
                    if let Err(error) = self.inner.start_kill() {
                        tracing::warn!(%error, "exec: failed to stop the command at its timeout");
                    }
                }
                () = stop.cancelled() => {
                    self.stopped = true;
                    tracing::info!("exec: a stop of the exec asked the command to end");
                    if let Err(error) = self.inner.start_kill() {
                        tracing::warn!(%error, "exec: failed to stop the command");
                    }
                }
            }
        }
        if self.stopped {
            let status = wait_after_stop(&mut self.inner).await;
            tracing::info!("exec stopped");
            return status;
        }
        if self.timed_out.load(Ordering::SeqCst) {
            // The timeout ended the exec, so its status is the timeout's,
            // whatever the stop left behind (BOX-149).
            if let Err(error) = wait_after_stop(&mut self.inner).await {
                tracing::warn!(%error, "exec: the command did not end after its timeout");
            }
            return Ok(Some(TIMEOUT_STATUS));
        }
        self.inner.wait().await
    }

    fn start_kill(&mut self) -> io::Result<()> {
        self.inner.start_kill()
    }
    fn exit_notice(&mut self) -> Option<String> {
        self.inner.exit_notice()
    }
}

#[cfg(test)]
mod entrypoint_end_code_tests {
    use super::entrypoint_end_code;
    use boxes::core::record::{ExitEnding, RecordState, StopEnding};

    // BOX-038, T43: a task run returns a code for every end the box's
    // record keeps. A `min box stop` of a running task sends SIGTERM, so the
    // run returns 143.
    #[test]
    fn until_complete_ends_on_entrypoint_return_without_client_maps_each_end_to_a_code() {
        let end = |state| entrypoint_end_code(state);
        assert_eq!(
            end(RecordState::Stopped(StopEnding::Signalled { signal: 15 })),
            Some(143)
        );
        assert_eq!(
            end(RecordState::Stopped(StopEnding::Signalled { signal: 9 })),
            Some(137)
        );
        assert_eq!(
            end(RecordState::Stopped(StopEnding::AtDaemonStart)),
            Some(137)
        );
        assert_eq!(
            end(RecordState::Stopped(StopEnding::ExitedFirst {
                exit_code: 3
            })),
            Some(3)
        );
        assert_eq!(
            end(RecordState::Exited(ExitEnding::Exit { exit_code: 7 })),
            Some(7)
        );
        assert_eq!(end(RecordState::Exited(ExitEnding::Timeout)), Some(124));
        assert_eq!(end(RecordState::Exited(ExitEnding::Oom)), Some(137));
        assert_eq!(end(RecordState::Running), None);
    }
}
