//! SSH `exec` request handling: Launching tasks defined in the session,
//! git recieve-pack, and launching side ops.
//!
//! Process spawning is abstracted via the [`Exec`] / [`Process`] traits
//! so the bridge logic can be exercised with a mock in tests without
//! going through `tokio::process` or russh.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use boxes::SessionId;
use futures::{
    StreamExt,
    stream::{self, BoxStream, Stream},
};
use paths::DaemonAbsPath;
use russh::{
    Channel, ChannelId,
    server::{Msg, Session},
};
use std::collections::VecDeque;
use tempfile::TempDir;
use tokio::net::unix::pipe;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command},
};
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

// Every task this module spawns carries the caller's span (TEL-022): the
// clippy `disallowed-methods` for the crate names tokio's own spawn.
use crate::traced::spawn;

use diagnostics::redact::{scrub_argv, scrub_secrets};
use minimald_rpc::exec::{ExecId, ExecMode};

use crate::{
    ChannelConfig, MINIMAL_SESSION_ID_ENV,
    box_actor::BoxHandle,
    box_manager::BoxKeyPredicate,
    connection::{ConnectionError, ConnectionHandle},
    server::ServerStateHandle,
};

mod bridge;
mod git;
mod process;
mod run;

pub(crate) use bridge::*;
use git::*;
pub use process::*;
use run::*;

/// "What to run." Turns into a [`Stream`] of one or more process
/// spawns, run back-to-back.
///
/// Modelling as a `Stream` rather than a two-trait `IntoIter`/`Iter`
/// split is a deliberate choice: some impls (notably [`TaskExec`]) need
/// stateful resources to outlive every spawned process — that state has
/// no honest home in a separate "resolution" step, so we let it live on
/// the stack frame of the impl's producer (or on the stream's state
/// directly). Trivial impls like [`TokioExec`] use [`stream::once`].
///
/// Setup errors and per-spawn errors both surface as `Err` items in the
/// stream; the bridge handles them uniformly.
pub trait Exec: Send + 'static {
    /// What the bridge does with input arriving after the current command
    /// closed its stdin: dropped for a single program, kept for the next in
    /// a sequence (the default).
    fn unread_stdin(&self) -> UnreadStdin {
        UnreadStdin::Keep
    }

    type Process: Process;

    /// Whether a destroy of the box ends this exec's process. True for a
    /// process inside the box, which the destroy's host teardown stops.
    /// False for a process outside the box — on the daemon's host, or in a
    /// task's own sandbox — which outlives it.
    const ENDED_BY_BOX_DESTROY: bool = true;

    fn exec(self, session: BoxHandle) -> BoxStream<'static, io::Result<Self::Process>>;
}

/// A handle to one spawned process: stdio plus lifecycle controls.
///
/// `wait` MUST be cancel-safe — callers poll it inside `tokio::select!`,
/// so the future may be dropped and re-awaited across loop iterations.
pub trait Process: Send + 'static {
    type Stdin: AsyncWrite + Unpin + Send + 'static;
    type Stdout: AsyncRead + Unpin + Send + 'static;
    type Stderr: AsyncRead + Unpin + Send + 'static;

    /// Returns all three stdio handles the first time it's called,
    /// `None` thereafter (per-handle `Option::take` semantics, matching
    /// `tokio::process::Child`).
    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)>;

    /// Resolves when the process exits. `Ok(None)` means the process
    /// was terminated by a signal rather than exiting with a numeric
    /// code.
    async fn wait(&mut self) -> io::Result<Option<i32>>;

    /// Request termination. Idempotent. Returns immediately — the
    /// caller is expected to follow up with `wait` for the actual exit.
    fn start_kill(&mut self) -> io::Result<()>;

    /// A line for the client's stderr about why the process ended, once
    /// `wait` has returned. `None` (the default) when the process's own
    /// output says all there is: it ran and exited, or was signalled.
    fn exit_notice(&mut self) -> Option<String> {
        None
    }
}

/// Handles a request to run a program on an SSH channel.
///
/// Looks up the target session via the `MINIMAL_SESSION_ID` env var the
/// client previously set on this channel, fetches its workspace, accepts the
/// request, and spawns an async task to take over the
/// channel for the lifetime of the conversation.
///
/// Accepted forms are:
///  * `git-receive-pack min://<session ID>` - handles a git receive-pack, routing
///    with the trailing session ID. Matched before the vocabulary below, and
///    not part of it: git speaks the pack protocol, not exec requests.
///  * `git-upload-pack min://<session ID>` - handles a git upload-pack, routing
///    with the trailing session ID the same way.
///  * a [`minimald_rpc::exec::ExecRequest`], which is where the rest of the
///    vocabulary is defined. The daemon-serviced forms — `min://task/run`,
///    `min://package/build` and `min://check` — are each routed via a
///    `MINIMAL_SESSION_ID` env var that must be set on the channel by the
///    client. `min://shell` and `min://argv` are handed to the session.
///  * anything else: a shell command for the session. Nothing about a
///    command's text routes it, so a session command can never be mistaken
///    for one of the daemon's own (gominimal/inbox#558).
pub(crate) async fn handle_exec(
    argv: &[u8],
    serv: ServerStateHandle,
    conn: ConnectionHandle,
    id: ChannelId,
    session: &mut Session,
) -> Result<(), ConnectionError> {
    let argv = match String::from_utf8(argv.to_vec()) {
        Ok(argv) => argv,
        Err(e) => {
            tracing::warn!("channel {id}: argv was not utf8: {e}");
            session.channel_failure(id)?;
            return Ok(());
        }
    };

    let mut conn_lock = conn.lock().await;
    let Some((channel, config)) = conn_lock.take(id) else {
        session.channel_failure(id)?;
        return Ok(());
    };
    let conn_username = conn_lock.ssh_username.clone().unwrap_or_default();
    drop(conn_lock);

    if let Some(ident) = argv.strip_prefix("git-receive-pack min://") {
        return handle_git_receive(ident, serv, conn, id, session, channel, config).await;
    }

    if let Some(ident) = argv.strip_prefix("git-upload-pack min://") {
        return handle_git_upload(ident, serv, conn, id, session, channel, config).await;
    }

    let Some(session_id_str) = config.env_vars.get(MINIMAL_SESSION_ID_ENV) else {
        tracing::warn!(
            "execution request rejected on channel {id}: missing {MINIMAL_SESSION_ID_ENV}",
        );
        session.channel_failure(id)?;
        return Ok(());
    };
    let Ok(session_id) = SessionId::parse_str(session_id_str) else {
        tracing::warn!(
            value = %session_id_str,
            "execution request rejected on channel {id}: {MINIMAL_SESSION_ID_ENV} is not a uuid",
        );
        session.channel_failure(id)?;
        return Ok(());
    };

    // The exec span (which adopts the client's TRACEPARENT) is opened before
    // the session lookup, so the manager's GetSession is a child of the
    // caller's trace instead of a root of its own.
    let (span, traceparent) = exec_span(&config, session_id, &argv);
    let trace_env = minimald_rpc::taskenv::trace_env(
        mlog::otel::exporting(),
        traceparent,
        minimald_rpc::trace::opted_out(&config.env_vars),
    );
    let mngr = serv.sessions_manager().await;
    let session_handle = match mngr
        .get_session(BoxKeyPredicate::Id(session_id))
        .instrument(span.clone())
        .await
    {
        Ok(Some(h)) => h,
        Ok(None) => {
            tracing::warn!(%session_id, "execution request rejected: unknown session");
            // A command for a box removed while its exec was on the way is
            // accepted and answered, so the client gets a status and its
            // channel closes (#4099). Any other form is refused at the
            // request layer: a wait or an attach answered with a status
            // would read as the exec's own end.
            if names_a_command(&argv) {
                answer_box_removed(session, id, channel)?;
            } else {
                session.channel_failure(id)?;
            }
            return Ok(());
        }
        Err(e) => {
            tracing::warn!(%session_id, error = %e, "execution request rejected: lookup failed");
            session.channel_failure(id)?;
            return Ok(());
        }
    };

    // Logged for every accepted form, before the dispatch that decides which
    // one it is: an operator reading the log should see what a client asked to
    // run, whether it was serviced by the daemon, handed to the session, or
    // refused below. The command is scrubbed so a credential passed as an
    // argument never lands in the log verbatim. For a client that opted out
    // of telemetry the line says so and carries no command at all: the log
    // exporter would otherwise ship the one record of what it ran.
    if minimald_rpc::trace::opted_out(&config.env_vars) {
        tracing::info!(%session_id, telemetry = OPT_OUT, "exec request (command not recorded)");
    } else {
        tracing::info!(%session_id, command = %logged_command(&argv), "exec request");
    }

    // Parsed, never sniffed. The vocabulary in `minimald_rpc::exec` is the only
    // way to ask for one of the daemon's own forms, so a session command can no
    // longer be mistaken for one — `min --version` names the session's `min`
    // and reaches it, where the old `strip_prefix("min ")` claimed and refused
    // it (gominimal/inbox#558).
    let request = match minimald_rpc::exec::ExecRequest::parse(&argv) {
        Ok(request) => request,
        Err(e) => {
            tracing::warn!(%session_id, error = %e, "execution request rejected");
            // Accept-then-report, as the bad-flag path does: a bare
            // `channel_failure` would reach the client as an opaque "exec
            // request failed" with none of the detail the error carries.
            session.channel_success(id)?;
            spawn(async move {
                reject_unsupported_exec(channel, e.to_string()).await;
            });
            return Ok(());
        }
    };

    use minimald_rpc::exec::ExecRequest;

    // A channel terminal serves only the forms that relay a terminal: a tty
    // exec takes its size, and an attach resumes one. Every other form has
    // pipes for stdio, as before.
    let takes_terminal = match &request {
        ExecRequest::Exec(spec) => spec.mode == ExecMode::Tty,
        ExecRequest::ExecAttach(_) => true,
        _ => false,
    };
    if config.pty.is_some() && !takes_terminal {
        tracing::warn!("channel {id}: pty requested but not yet supported",);
        session.channel_failure(id)?;
        return Ok(());
    }

    // A command for the box runs only in a running box, and every one gets
    // an exec id, whatever its mode (BOX-149). The id and the mode ride on
    // the exec span, so every record the exec emits names them.
    let mode = match &request {
        ExecRequest::Shell(_) | ExecRequest::Argv(_) => Some(ExecMode::Attached),
        ExecRequest::Exec(spec) => Some(spec.mode),
        _ => None,
    };
    let exec_id = if let Some(mode) = mode {
        let record = match session_handle.record().instrument(span.clone()).await {
            Ok(record) => record,
            Err(e) => {
                tracing::warn!(%session_id, error = %e, "execution request rejected: the box is gone");
                answer_box_removed(session, id, channel)?;
                return Ok(());
            }
        };
        if record.status != boxes::BoxState::Active {
            tracing::warn!(
                parent: &span,
                %session_id,
                state = box_state_word(record.status),
                "execution request refused: the box is not running"
            );
            let label = record
                .name
                .clone()
                .unwrap_or_else(|| session_id.to_string());
            let message = not_running_message(&label, record.status);
            session.channel_success(id)?;
            spawn(async move {
                answer_exec(channel, b"", message.as_bytes(), NOT_RUNNING_STATUS).await;
            });
            return Ok(());
        }
        // BOX-153: a box whose stored spec sets `[io] exec_enabled = false`
        // takes no command, in any mode.
        let gate = match ExecBox::of(&session_handle).instrument(span.clone()).await {
            Ok(exec_box) => exec_box.exec_gate(),
            Err(e) => {
                tracing::warn!(%session_id, error = %e, "execution request rejected: the box is gone");
                answer_box_removed(session, id, channel)?;
                return Ok(());
            }
        };
        if gate != ExecGate::Enabled {
            let label = record
                .name
                .clone()
                .unwrap_or_else(|| session_id.to_string());
            let message = if gate == ExecGate::Disabled {
                tracing::warn!(
                    parent: &span,
                    %session_id,
                    "execution request refused: the box's spec sets io.exec_enabled = false"
                );
                exec_disabled_message(&label)
            } else {
                tracing::warn!(
                    parent: &span,
                    %session_id,
                    "execution request refused: the box's stored spec cannot be read"
                );
                exec_spec_unreadable_message(&label)
            };
            session.channel_success(id)?;
            spawn(async move {
                answer_exec(channel, b"", message.as_bytes(), EXEC_DISABLED_STATUS).await;
            });
            return Ok(());
        }
        let exec_id = mint_exec_id();
        span.record("exec_id", exec_id.as_str());
        span.record("exec_mode", mode.name());
        tracing::info!(parent: &span, %session_id, %exec_id, mode = mode.name(), "exec accepted");
        Some(exec_id)
    } else {
        None
    };

    match request {
        ExecRequest::Shell(_) | ExecRequest::Argv(_) => {
            let program = match request {
                ExecRequest::Shell(cmd) => BoxProgram::Shell(cmd),
                ExecRequest::Argv(words) => BoxProgram::Argv(words),
                _ => unreachable!("the match arm admits only Shell and Argv"),
            };
            let span = span.clone();
            session.channel_success(id)?;
            spawn(
                run_in_session(
                    serv,
                    conn,
                    session_handle,
                    id,
                    channel,
                    program,
                    conn_username,
                    trace_env,
                )
                .instrument(span),
            );
        }
        ExecRequest::TaskRun {
            task,
            owns_box,
            args,
            cwd,
        } => {
            let task = task.trim().to_string();
            if task.is_empty() {
                tracing::warn!(%session_id, "execution request rejected: task/run names no task");
                session.channel_failure(id)?;
                return Ok(());
            }
            // A task's `env_vars`, resolved by the client against the invoking
            // shell and carried on the channel environment (#585). Empty from a
            // client that predates it — in which case the task path resolves
            // them the old way, daemon-side.
            // Plus the exec span's TRACEPARENT on opt-in (TEL-023):
            // a `min` the task runs joins the caller's trace.
            let task_env = minimald_rpc::taskenv::with_trace(
                minimald_rpc::taskenv::from_channel_env(&config.env_vars),
                trace_env.clone(),
            );
            let drop_env = minimald_rpc::taskenv::drops_from_channel_env(&config.env_vars);
            // `min session run` resolved them all, and says so (inbox#778).
            let client_resolved =
                minimald_rpc::taskenv::resolved_from_channel_env(&config.env_vars);
            let span = span.clone();
            session.channel_success(id)?;
            spawn(tracing::Instrument::instrument(
                async move {
                    // `ExecTask::run` consumes the server handle; the box's end
                    // needs one after the bridge returns.
                    let end_serv = serv.clone();
                    let exec_task = ExecTask {
                        conn,
                        serv,
                        session: session_handle,
                        channel_id: id,
                        exec: TaskExec {
                            args,
                            // The name stays behind for the run-box-end log line.
                            task: task.clone(),
                            env: task_env,
                            drop_env,
                            client_resolved,
                            cwd,
                        },
                    };
                    let exit_status = exec_task.run(channel).await;
                    // The exit status is on the wire and the channel closed: the
                    // run is over whether or not its client is still here, so a
                    // box created for it ends now (NET-131).
                    if owns_box {
                        end_run_box(&end_serv, session_id, &task, exit_status).await;
                    }
                },
                span,
            ));
        }
        ExecRequest::PackageBuild(args) => {
            let span = span.clone();
            session.channel_success(id)?;
            let build_args = args.trim().to_string();
            spawn(tracing::Instrument::instrument(
                async move {
                    run_build_exec(session_handle, id, channel, build_args).await;
                },
                span,
            ));
        }
        ExecRequest::Check(args) => {
            session.channel_success(id)?;
            let check_args = args.trim().to_string();
            spawn(tracing::Instrument::instrument(
                async move {
                    run_check_exec(session_handle, id, channel, check_args).await;
                },
                span,
            ));
        }
        ExecRequest::Exec(spec) => {
            let exec_id = exec_id.expect("an exec form always gets an exec id above");
            let timeout = spec.timeout_secs.map(Duration::from_secs);
            session.channel_success(id)?;
            if spec.mode == ExecMode::Attached {
                spawn(
                    run_attached_exec(
                        serv,
                        conn,
                        session_handle,
                        id,
                        channel,
                        exec_id,
                        spec.argv,
                        timeout,
                        conn_username,
                        trace_env,
                    )
                    .instrument(span),
                );
            } else {
                let winsize = config.pty.as_ref().map_or((24, 80), |pty| {
                    let (cols, rows) = pty.char_sizes;
                    let clamp = |n: u32, default: u16| match u16::try_from(n) {
                        Ok(0) => default,
                        Ok(n) => n,
                        Err(_) => u16::MAX,
                    };
                    (clamp(rows, 24), clamp(cols, 80))
                });
                let start = ManagedRequest {
                    exec_id,
                    mode: spec.mode,
                    argv: spec.argv,
                    timeout,
                    winsize,
                    conn_username,
                    extra_env: trace_env,
                };
                spawn(start_and_answer(session_handle, channel, start).instrument(span));
            }
        }
        ExecRequest::ExecAttach(exec_id) => {
            session.channel_success(id)?;
            // The keys the client negotiated, as a box attach reads them
            // (BCLI-068). A client that sent none gets the default keys.
            let keys = boxes::keys::SessionKeys::from_env(&config.env_vars).validated_or_default();
            spawn(
                serve_exec_attach(channel, session_handle, session_id, exec_id, keys)
                    .instrument(span),
            );
        }
        ExecRequest::ExecOutput(exec_id) => {
            session.channel_success(id)?;
            spawn(serve_exec_output(channel, session_handle, exec_id).instrument(span));
        }
        ExecRequest::ExecWait(exec_id) => {
            session.channel_success(id)?;
            spawn(serve_exec_wait(channel, session_handle, exec_id).instrument(span));
        }
    }

    Ok(())
}

/// Whether `argv` asks to run a command in the box: a shell command, an
/// argv, or an exec (BOX-149). The daemon's other forms wait for, attach
/// to or read an exec, or run a task.
fn names_a_command(argv: &str) -> bool {
    use minimald_rpc::exec::ExecRequest;
    matches!(
        ExecRequest::parse(argv),
        Ok(ExecRequest::Shell(_) | ExecRequest::Argv(_) | ExecRequest::Exec(_))
    )
}

/// Accepts the exec on channel `id` and answers it with
/// [`minimald_rpc::exec::BOX_REMOVED_TEXT`] and its status, for a box that
/// was removed before the command started (#4099). The answer closes the
/// channel, so the client does not wait on it.
fn answer_box_removed(
    session: &mut Session,
    id: ChannelId,
    channel: Channel<Msg>,
) -> Result<(), russh::Error> {
    session.channel_success(id)?;
    spawn(async move {
        answer_exec(
            channel,
            b"",
            minimald_rpc::exec::BOX_REMOVED_TEXT.as_bytes(),
            u32::from(minimald_rpc::exec::BOX_REMOVED_EXIT),
        )
        .await;
    });
    Ok(())
}

/// The exit status of an exec that the box's spec refuses (BOX-153).
pub(crate) const EXEC_DISABLED_STATUS: u32 = 5;

/// The refusal of an exec into a box whose spec turns exec off (BOX-153).
pub(crate) fn exec_disabled_message(box_label: &str) -> String {
    format!("box {box_label} does not run commands: its spec sets [io] exec_enabled = false.\n")
}

/// The refusal of an exec into a box whose stored spec cannot be read or
/// parsed, so the exec gate fails closed (BOX-153).
pub(crate) fn exec_spec_unreadable_message(box_label: &str) -> String {
    format!(
        "box {box_label} does not run commands: its stored spec cannot be read, so the daemon cannot check [io] exec_enabled.\n"
    )
}

/// Runs an attached `min://exec`: an argv in the box with no shell, its stdio
/// on the channel's pipes, under its own timeout when it has one (BOX-149).
/// Its events and its end name its exec id.
#[expect(
    clippy::too_many_arguments,
    reason = "the channel's wiring and the exec's own facts, from one call site"
)]
async fn run_attached_exec(
    serv: ServerStateHandle,
    conn: ConnectionHandle,
    session: BoxHandle,
    channel_id: ChannelId,
    channel: Channel<Msg>,
    exec_id: ExecId,
    argv: Vec<String>,
    timeout: Option<Duration>,
    conn_username: String,
    extra_env: BTreeMap<String, String>,
) {
    let exec_box = match ExecBox::of(&session).await {
        Ok(exec_box) => Some(exec_box),
        Err(error) => {
            tracing::warn!(%exec_id, %error, "exec: could not read the box to write the exec's events");
            None
        }
    };
    let facts = ExecFacts {
        principal: conn_username.clone(),
        argv: argv.clone(),
    };
    // BOX-151: an attached exec is known by its id while it runs, so a stop
    // or a wait by that id finds it. It has no transcript. The path only
    // ties the entry to the box's directory, which a reap removes.
    // The stop is registered before the entry, and both before
    // `exec_started`. A stop of the id that a follower of the events sees
    // first then finds the exec and ends it (BOX-151).
    let stop = register_stop(&exec_id);
    let entry = exec_box.as_ref().map(|exec_box| {
        let transcript = boxes::store::exec_transcript_path(&exec_box.dir, exec_id.as_str());
        if let Some(dir) = transcript.parent()
            && let Err(error) = std::fs::create_dir_all(dir)
        {
            tracing::warn!(%exec_id, %error, "exec: could not create the box's execs directory");
        }
        let entry = Arc::new(ExecEntry::new(
            exec_id.clone(),
            exec_box.record.id,
            ExecMode::Attached,
            facts.argv.clone(),
            transcript,
            None,
        ));
        register_exec(Arc::clone(&entry));
        entry
    });
    if let Some(exec_box) = &exec_box {
        exec_box.write_event(
            boxes::events::BoxEventType::ExecStarted,
            &exec_id,
            ExecMode::Attached,
            &facts,
            None,
        );
    }
    let timed_out = Arc::new(AtomicBool::new(false));
    let task = ExecTask {
        conn,
        serv,
        session,
        channel_id,
        exec: TimedBoxExec {
            inner: BoxExec {
                program: BoxProgram::Argv(argv),
                extra_env,
                conn_username,
            },
            timeout,
            timed_out: Arc::clone(&timed_out),
            stop,
        },
    };
    let status = task.run(channel).await;
    forget_stop(&exec_id);
    let reason = if timed_out.load(Ordering::SeqCst) {
        ExecExitReason::Timeout
    } else {
        ExecExitReason::Exited
    };
    let exit = ExecExit {
        code: i32::try_from(status).ok(),
        reason,
    };
    if let Some(exec_box) = &exec_box {
        exec_box.write_event(
            boxes::events::BoxEventType::ExecExited,
            &exec_id,
            ExecMode::Attached,
            &facts,
            Some(exit),
        );
    }
    if let Some(entry) = &entry {
        entry.finish(exit);
    }
    tracing::info!(
        %exec_id,
        mode = ExecMode::Attached.name(),
        exit_code = status,
        reason = reason.name(),
        "exec ended"
    );
}

/// A tty or a detached `min://exec`, as [`start_and_answer`] starts it.
struct ManagedRequest {
    exec_id: ExecId,
    mode: ExecMode,
    argv: Vec<String>,
    timeout: Option<Duration>,
    winsize: (u16, u16),
    conn_username: String,
    extra_env: BTreeMap<String, String>,
}

/// Starts a tty or a detached exec in the box and answers with its exec id
/// on stdout (BOX-149). The exec runs on after the channel closes.
async fn start_and_answer(session: BoxHandle, channel: Channel<Msg>, request: ManagedRequest) {
    let ManagedRequest {
        exec_id,
        mode,
        argv,
        timeout,
        winsize,
        conn_username,
        extra_env,
    } = request;
    let facts = ExecFacts {
        principal: conn_username.clone(),
        argv: argv.clone(),
    };
    let started = async {
        let exec_box = ExecBox::of(&session).await?;
        let host = session
            .ensure_host(conn_username)
            .await
            .map_err(|e| io::Error::other(format!("{e}")))?;
        let (program, args) = exec_argv(argv);
        let command = host
            .command_in_session_env(&program, &args, extra_env)
            .await?;
        start_managed_exec(
            ManagedStart {
                id: exec_id.clone(),
                mode,
                exec_box,
                timeout,
                winsize,
                facts,
            },
            command,
            true,
        )
    }
    .await;
    match started {
        Ok(entry) => answer_exec(channel, format!("{}\n", entry.id).as_bytes(), b"", 0).await,
        // A removal that began after the request was taken leaves the start
        // without a box: answered as the box removed, as before the gate.
        Err(error) if session.is_destroying() => {
            tracing::warn!(%exec_id, mode = mode.name(), %error, "exec: the box was removed before the command started");
            answer_exec(
                channel,
                b"",
                minimald_rpc::exec::BOX_REMOVED_TEXT.as_bytes(),
                u32::from(minimald_rpc::exec::BOX_REMOVED_EXIT),
            )
            .await;
        }
        Err(error) => {
            tracing::warn!(%exec_id, mode = mode.name(), %error, "exec: the command could not start");
            let message = format!("the command could not start in the box: {error}\n");
            answer_exec(channel, b"", message.as_bytes(), 1).await;
        }
    }
}

/// Accepts the channel and reports an exec request the daemon cannot serve on
/// the SSH stderr stream, then exits non-zero. A bare `channel_failure` would
/// reach the client only as an opaque "exec request failed", so — mirroring the
/// accept-then-report shape `run_check_exec` uses for a bad flag — this relays
/// the parse error, which already names the form asked for and lists the ones
/// this daemon serves. The command is still refused; nothing is spawned.
async fn reject_unsupported_exec(channel: Channel<Msg>, reason: String) {
    let (_rs, ws) = channel.split();
    let mut e = ws.make_writer_ext(Some(1));
    let _ = e
        .write_all(unsupported_command_message(&reason).as_bytes())
        .await;
    let _ = e.flush().await;
    let _ = ws.eof().await;
    let _ = ws.exit_status(1).await; // otherwise considered -1
    let _ = ws.close().await; // needed to release the remote
}

/// The stderr copy for an exec request the daemon cannot serve. The reason
/// comes from [`minimald_rpc::exec::ExecParseError`], which already names the
/// form that was asked for and the ones this daemon serves.
fn unsupported_command_message(reason: &str) -> String {
    format!("{reason}\n")
}

/// The tracing span an in-session exec runs under, mirroring the `rpc` span in
/// [`crate::rpc::handle_ssh_rpc`].
///
/// The client's propagated trace context is adopted — same trace id, fresh span
/// id, the client's span as parent — so one `trace_id` grep joins the CLI's log
/// with the daemon's. A missing or malformed value mints a fresh context:
/// propagation is a diagnostic aid and must never fail a request. The command
/// rides on the span, so every record the exec emits names what was asked for.
/// The exec span, and its context as a `TRACEPARENT` (what a box gets on
/// opt-in, so a `min` run inside joins this trace) — `None` unless the span
/// is actually recorded (see [`box_traceparent`]).
fn exec_span(
    config: &ChannelConfig,
    session_id: SessionId,
    argv: &str,
) -> (tracing::Span, Option<String>) {
    // Two callsites, not one span with a recorded field: the opted-out
    // request's span never carries the command, not even in the file log's
    // span fields, and the recorded one is what the exec-span tests read
    // at creation.
    let span = if minimald_rpc::trace::opted_out(&config.env_vars) {
        tracing::info_span!(
            "exec",
            %session_id,
            command = tracing::field::Empty,
            exec_id = tracing::field::Empty,
            exec_mode = tracing::field::Empty,
            telemetry = OPT_OUT,
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            parent_span_id = tracing::field::Empty,
        )
    } else {
        tracing::info_span!(
            "exec",
            %session_id,
            command = %logged_command(argv),
            exec_id = tracing::field::Empty,
            exec_mode = tracing::field::Empty,
            telemetry = tracing::field::Empty,
            trace_id = tracing::field::Empty,
            span_id = tracing::field::Empty,
            parent_span_id = tracing::field::Empty,
        )
    };
    let adopted = adopt_client_trace(&span, config);
    let tp = box_traceparent(&adopted);
    (span, tp)
}

/// The command of an exec request as the daemon log records it, with its
/// secrets masked.
///
/// The whole line is scrubbed first with [`scrub_secrets`], so nothing that
/// rule masks reaches the log: the task name and the cwd of a task run, a
/// bare `min://task/run <payload>`, a shell command and a payload that does
/// not parse among them. The three forms that carry an argv are then
/// scrubbed again element by element with [`scrub_argv`]: the words of
/// `min://argv [...]`, the `argv` of `min://exec {...}`, and the task's args
/// of `min://task/run`. A value is masked whole however many words it holds,
/// and the value after a sensitive flag is masked as its own element. The
/// request is logged in the encoding the client sends, and the encoded line
/// goes through [`scrub_secrets`] once more, so every branch ends in the line
/// rule. A request with nothing to mask is logged as it came.
///
/// A placeholder the line rule left inside an element counts as the length
/// it records when the element rule masks that element whole, so the
/// recorded length is the original value's.
///
/// This is the on-disk log's rule. A bundle masks the field again by the
/// argv rule when it carries the log or the spool
/// ([`diagnostics::redact::mask_exec_command`], spec 10 R5.9).
fn logged_command(command: &str) -> Cow<'_, str> {
    let line = scrub_secrets(command);
    match scrubbed_request(&line) {
        Some(encoded) => Cow::Owned(scrub_secrets(&encoded).into_owned()),
        None => line,
    }
}

/// `line`, an exec request already scrubbed as a line, re-encoded with its
/// argv scrubbed by [`scrub_argv`]; `None` when it is no form that carries an
/// argv, does not parse, or the argv scrub masks nothing more.
fn scrubbed_request(line: &str) -> Option<String> {
    use minimald_rpc::exec::{ExecRequest, ExecSpec};
    let request = match ExecRequest::parse(line).ok()? {
        ExecRequest::Argv(words) => ExecRequest::Argv(scrubbed_argv(&words)?),
        ExecRequest::Exec(spec) => ExecRequest::Exec(ExecSpec {
            argv: scrubbed_argv(&spec.argv)?,
            ..spec
        }),
        ExecRequest::TaskRun {
            task,
            owns_box,
            args,
            cwd,
        } => ExecRequest::TaskRun {
            task,
            owns_box,
            args: scrubbed_argv(&args)?,
            cwd,
        },
        _ => return None,
    };
    Some(request.encode())
}

/// `argv` scrubbed by [`scrub_argv`], or `None` when it masks nothing.
fn scrubbed_argv(argv: &[String]) -> Option<Vec<String>> {
    let scrubbed = scrub_argv(argv);
    if scrubbed.iter().all(|word| matches!(word, Cow::Borrowed(_))) {
        return None;
    }
    Some(scrubbed.into_iter().map(Cow::into_owned).collect())
}

/// The value of a request span's `telemetry` field when its client opted
/// out: the one mark the file log keeps of such a request (the span is
/// recorded nowhere else).
pub(crate) const OPT_OUT: &str = "opt-out";

/// A span's trace context, and whether that span is recorded by the export
/// (its ids are the exported span's ids).
pub(crate) struct AdoptedTrace {
    ctx: minimald_rpc::trace::TraceContext,
    /// False with export off, and with the export filter not admitting the
    /// span (`MINIMAL_OTEL_FILTER=warn` against an info-level span): the ids
    /// were minted for the file log only, and no exporter or spool ever sees
    /// a span with them.
    recorded: bool,
}

/// The `TRACEPARENT` a box may be given for `adopted`: only one that names a
/// recorded span. Under `MINIMAL_OTEL_FILTER=warn`
/// the daemon handed the box a `TRACEPARENT` whose span id was spooled and
/// exported nowhere, so a `min` run inside parented itself to an orphan. A
/// trace nobody can follow is worse than a fresh one: hand the box nothing.
pub(crate) fn box_traceparent(adopted: &AdoptedTrace) -> Option<String> {
    adopted.recorded.then(|| adopted.ctx.traceparent())
}

/// Makes `span` a child of the client's `TRACEPARENT` (channel env) and
/// records its ids. With OTel export on and the span admitted, the exported
/// span's ids are the ids; otherwise adopt-or-mint exactly as before. The
/// span must declare the `trace_id`, `span_id` and `parent_span_id` fields.
pub(crate) fn adopt_client_trace(span: &tracing::Span, config: &ChannelConfig) -> AdoptedTrace {
    use minimald_rpc::trace::{TRACEPARENT_ENV, TraceContext};

    if minimald_rpc::trace::opted_out(&config.env_vars) {
        return adopt_opt_out(span);
    }
    let client_ctx = config
        .env_vars
        .get(TRACEPARENT_ENV)
        .and_then(|v| TraceContext::parse_traceparent(v));
    adopt_trace(span, client_ctx)
}

/// The client opted out of telemetry (`MINIMAL_OTEL=off` on the channel,
/// or in a forward's originator field): make `span`, and every span under
/// it, non-recording ([`mlog::otel::opt_out`]), mark it `telemetry =
/// opt-out`, and give it ids for the file log only. Nothing is adopted: an
/// opted-out client sends no `TRACEPARENT`, and one that did would still
/// get no span in its trace. The result is never `recorded`, so the box
/// gets no `TRACEPARENT` either ([`box_traceparent`]). The span must
/// declare the `trace_id`, `span_id`, `parent_span_id` and `telemetry`
/// fields.
pub(crate) fn adopt_opt_out(span: &tracing::Span) -> AdoptedTrace {
    use minimald_rpc::trace::TraceContext;

    // `record` drops a field the span did not declare without a word, and
    // the opt-out mark would be lost (the `git_receive`/`git_upload` spans
    // once lacked it): fail loudly in tests instead.
    debug_assert!(
        span.metadata()
            .is_none_or(|m| m.fields().field("telemetry").is_some()),
        "span {:?} must declare `telemetry` to be opted out",
        span.metadata().map(tracing::Metadata::name)
    );
    let ctx = mlog::otel::opt_out(span)
        .map(|(t, s, f)| TraceContext::from_parts(t, s, f))
        .unwrap_or_else(|| TraceContext::mint().unsampled());
    span.record("telemetry", OPT_OUT);
    span.record("trace_id", tracing::field::display(ctx.trace_id_hex()));
    span.record("span_id", tracing::field::display(ctx.span_id_hex()));
    // The mailbox messages sent from inside carry these unsampled ids, so
    // the `*.message` spans they open are opted out too (`adopt_trace`
    // aligns them under a flags-00 parent).
    crate::traced::remember(span, ctx);
    AdoptedTrace {
        ctx,
        recorded: false,
    }
}

/// Makes `span` a child of `client_ctx` — the client's context however it
/// travelled (the channel env for session channels and RPCs, the open
/// request's originator field for a direct-tcpip forward) — and records its
/// ids. With OTel export on and the span admitted, the exported span's ids
/// are the ids; otherwise adopt-or-mint exactly as before. The span must
/// declare the `trace_id`, `span_id` and `parent_span_id` fields.
pub(crate) fn adopt_trace(
    span: &tracing::Span,
    client_ctx: Option<minimald_rpc::trace::TraceContext>,
) -> AdoptedTrace {
    use minimald_rpc::trace::TraceContext;

    let aligned = mlog::otel::align(span, client_ctx.as_ref().map(TraceContext::parts))
        .map(|(t, s, f)| TraceContext::from_parts(t, s, f));
    let recorded = aligned.is_some();
    let ctx = aligned.unwrap_or_else(|| {
        client_ctx
            .as_ref()
            .map(TraceContext::child)
            .unwrap_or_else(TraceContext::mint)
    });
    span.record("trace_id", tracing::field::display(ctx.trace_id_hex()));
    span.record("span_id", tracing::field::display(ctx.span_id_hex()));
    if let Some(client_ctx) = &client_ctx {
        span.record(
            "parent_span_id",
            tracing::field::display(client_ctx.span_id_hex()),
        );
    }
    // For a mailbox message sent from inside this span (or anything it
    // encloses) to carry these ids: see `traced::caller_context`.
    crate::traced::remember(span, ctx);
    AdoptedTrace { ctx, recorded }
}

#[cfg(test)]
mod box_traceparent_tests {
    use super::{AdoptedTrace, box_traceparent};

    /// A box gets a `TRACEPARENT` only for a recorded span: with export off,
    /// or the export filter not admitting the exec span, the context exists
    /// (the file log uses it) but names a span no exporter or spool sees.
    #[test]
    fn an_unrecorded_exec_span_gives_the_box_no_traceparent() {
        let ctx = minimald_rpc::trace::TraceContext::mint();
        assert_eq!(
            box_traceparent(&AdoptedTrace {
                ctx,
                recorded: false
            }),
            None
        );
        assert_eq!(
            box_traceparent(&AdoptedTrace {
                ctx,
                recorded: true
            }),
            Some(ctx.traceparent())
        );
    }

    /// Without an exporter installed (this test process), `align` admits
    /// nothing, so the adopted trace is never marked recorded.
    #[test]
    fn without_an_exporter_nothing_is_recorded() {
        assert!(!mlog::otel::exporting());
        let span = tracing::info_span!("exec");
        assert!(mlog::otel::align(&span, None).is_none());
    }
}

#[cfg(test)]
mod logged_command_tests {
    use super::logged_command;
    use diagnostics::redact::scrub_secrets;
    use minimald_rpc::exec::{ExecMode, ExecRequest, ExecSpec};

    /// The `min://argv` encoding of `words`, as a client sends it.
    fn argv(words: &[&str]) -> String {
        ExecRequest::Argv(words.iter().map(|w| (*w).to_owned()).collect()).encode()
    }

    /// Every word of a passphrase given as one element is masked, and the
    /// line keeps the `min://argv [...]` shape.
    #[test]
    fn an_assignment_loses_every_word_of_its_value() {
        let command = argv(&["tool", "-password=correct horse battery staple"]);
        let logged = logged_command(&command);
        assert_eq!(
            logged,
            r#"min://argv ["tool","-password=<redacted:len=28>"]"#
        );
        for word in ["correct", "horse", "battery", "staple"] {
            assert!(!logged.contains(word), "{logged}");
        }
    }

    /// The element after a one-dash sensitive flag is masked.
    #[test]
    fn the_value_after_a_one_dash_flag_is_masked() {
        assert_eq!(
            logged_command(&argv(&["tool", "-token", "value"])),
            r#"min://argv ["tool","-token","<redacted:len=5>"]"#
        );
    }

    /// The argv of a `min://exec` request is scrubbed the same way, and the
    /// request keeps its mode.
    #[test]
    fn the_argv_of_an_exec_request_is_masked() {
        let logged =
            logged_command(r#"min://exec {"argv":["tool","-token","value"],"mode":"detached"}"#);
        assert_eq!(
            logged,
            r#"min://exec {"argv":["tool","-token","<redacted:len=5>"],"mode":"detached"}"#
        );
    }

    /// The args of a task run are scrubbed element by element, and the
    /// request keeps its task name and its `min://task/run` shape.
    #[test]
    fn the_args_of_a_task_run_are_masked() {
        let command = ExecRequest::TaskRun {
            task: "deploy".to_owned(),
            owns_box: false,
            args: ["-token", "value", "-password=two words"]
                .map(str::to_owned)
                .to_vec(),
            cwd: String::new(),
        }
        .encode();
        assert_eq!(
            logged_command(&command),
            r#"min://task/run ["deploy",["-token","<redacted:len=5>","-password=<redacted:len=9>"]]"#
        );
    }

    /// A command with nothing to mask is logged as it came.
    #[test]
    fn an_ordinary_command_is_unchanged() {
        let command = argv(&["cargo", "test", "--jobs=4", "https://example.test/"]);
        assert_eq!(logged_command(&command), command);
    }

    /// A command outside the argv encoding, and an argv payload that does
    /// not parse, go through the line rule.
    #[test]
    fn a_command_outside_the_argv_encoding_goes_through_the_line_rule() {
        assert_eq!(
            logged_command("curl -H 'Authorization: Bearer abc123' https://x/"),
            "curl -H 'Authorization: Bearer <redacted:len=6>' https://x/"
        );
        assert_eq!(
            logged_command("min://argv not-json --token abc123"),
            "min://argv not-json --token <redacted:len=6>"
        );
    }

    /// The bare task-run form carries its whole payload as the task name,
    /// with no args: the line rule masks the value after a sensitive flag
    /// in it.
    #[test]
    fn a_secret_in_a_bare_task_run_is_masked() {
        assert_eq!(
            logged_command("min://task/run deploy --token abc123"),
            "min://task/run deploy --token <redacted:len=6>"
        );
    }

    /// A framed task run loses a secret in its task name and in its cwd,
    /// whether or not its args hold one.
    #[test]
    fn a_secret_in_a_task_name_or_a_cwd_is_masked() {
        let task_run = |task: &str, args: &[&str], cwd: &str| {
            ExecRequest::TaskRun {
                task: task.to_owned(),
                owns_box: false,
                args: args.iter().map(|a| (*a).to_owned()).collect(),
                cwd: cwd.to_owned(),
            }
            .encode()
        };
        assert_eq!(
            logged_command(&task_run("deploy --token abc123", &["x"], "")),
            r#"min://task/run ["deploy --token <redacted:len=6>",["x"]]"#
        );
        assert_eq!(
            logged_command(&task_run("deploy --token abc123", &["-token", "v"], "")),
            r#"min://task/run ["deploy --token <redacted:len=6>",["-token","<redacted:len=1>"]]"#
        );
        assert_eq!(
            logged_command(&task_run("deploy", &[], "sub/password=abc123")),
            r#"min://task/run ["deploy",[],"sub/password=<redacted:len=6>"]"#
        );
    }

    /// A value the line rule masks across two elements (a quoted value a
    /// client split at its space) stays masked, and the element rule then
    /// masks what is left of it, recording the value's own length.
    #[test]
    fn a_value_the_line_rule_masks_across_elements_stays_masked() {
        let args = argv(&["tool", "PASSWORD=\"two", "words\""]);
        let logged = logged_command(&args);
        assert!(!logged.contains("two"), "{logged}");
        assert!(!logged.contains("words"), "{logged}");
        assert_eq!(
            logged,
            r#"min://argv ["tool","PASSWORD=<redacted:len=13>"]"#
        );
    }

    /// The made-up secret the property below plants in commands.
    const MARKER: &str = "fakeSecret0";

    /// Argv elements in the shapes a secret takes, `{m}` standing for
    /// [`MARKER`].
    const ELEMENTS: &[&str] = &[
        "tool",
        "--token",
        "-token",
        "{m}",
        "a {m}",
        "--password={m}",
        "-password=two {m}",
        "PASSWORD={m} run",
        "PASSWORD=\"two",
        "{m}\"",
        "X-Api-Key: {m}",
        "--header=Cookie: a=b; {m}",
        "curl -H 'X-Api-Key: a {m}' https://example.test/",
        "curl -d 'password=a {m}' https://example.test/",
        "https://u:{m}@example.test/",
        "--jobs=4",
        "a b",
    ];

    /// Task names and cwds for the property below, `{m}` standing for
    /// [`MARKER`].
    const TASKS: &[&str] = &["deploy", "deploy --token {m}", "API_TOKEN={m}"];
    const CWDS: &[&str] = &["", "sub", "sub/password={m}"];

    proptest::proptest! {
        /// Whatever form a command takes and whatever its elements hold, a
        /// secret the line rule masks in the command is masked in the line
        /// the daemon logs: the element rule adds to the line rule and never
        /// stands in for it.
        #[test]
        fn the_log_never_keeps_what_the_line_rule_masks(
            picks in proptest::collection::vec(proptest::sample::select(ELEMENTS), 1..6),
            form in 0..6usize,
            task in proptest::sample::select(TASKS),
            cwd in proptest::sample::select(CWDS),
        ) {
            let plant = |s: &str| s.replace("{m}", MARKER);
            let words: Vec<String> = picks.iter().map(|w| w.replace("{m}", MARKER)).collect();
            let command = match form {
                0 => ExecRequest::Argv(words).encode(),
                1 => ExecRequest::Exec(ExecSpec {
                    argv: words,
                    mode: ExecMode::Detached,
                    timeout_secs: None,
                })
                .encode(),
                2 => ExecRequest::TaskRun {
                    task: plant(task),
                    owns_box: false,
                    args: words,
                    cwd: plant(cwd),
                }
                .encode(),
                3 => format!("min://task/run {} {}", plant(task), words.join(" ")),
                4 => format!("min://shell {}", words.join(" ")),
                _ => words.join(" "),
            };
            let logged = logged_command(&command);
            proptest::prop_assert!(
                scrub_secrets(&command).contains(MARKER) || !logged.contains(MARKER),
                "{command} logged as {logged}"
            );
        }
    }

    /// A header under a credential name inside a shell command loses its
    /// value, in the `min://shell` form and in a shell line given as an
    /// argv element.
    #[test]
    fn a_header_inside_a_shell_command_is_masked() {
        assert_eq!(
            logged_command("min://shell curl -H 'X-Api-Key: abc123' https://example.test/"),
            "min://shell curl -H 'X-Api-Key: <redacted:len=6>' https://example.test/"
        );
        let args = argv(&[
            "sh",
            "-c",
            "curl -H 'X-Api-Key: abc123' https://example.test/",
        ]);
        let logged = logged_command(&args);
        assert!(!logged.contains("abc123"), "{logged}");
        assert!(logged.contains("X-Api-Key: <redacted:len=6>"), "{logged}");
    }
}

/// The bundle's mask of the exec record ([`diagnostics::redact::mask_exec_command`])
/// ports the request forms; these tests hold the port to the wire format.
#[cfg(test)]
mod mask_exec_command_tests {
    use diagnostics::redact::mask_exec_command;
    use minimald_rpc::exec::{ExecId, ExecMode, ExecRequest, ExecSpec};

    /// A secret of no known shape, 20 characters.
    const SECRET: &str = "unknownShapedSecret0";

    /// An argv holding [`SECRET`] as a value, as `-pSECRET` and after `--`,
    /// beside kept shapes.
    fn argv() -> Vec<String> {
        [
            "deploy".to_owned(),
            "-j".to_owned(),
            "4".to_owned(),
            SECRET.to_owned(),
            format!("-p{SECRET}"),
            "--".to_owned(),
            format!("--{}", SECRET.to_ascii_lowercase()),
        ]
        .to_vec()
    }

    /// [`argv`] as the argv rule masks it.
    fn masked_argv() -> Vec<String> {
        [
            "deploy",
            "-j",
            "4",
            "<redacted:len=20>",
            "-p<redacted:len=20>",
            "--",
            "<redacted:len=22>",
        ]
        .map(str::to_owned)
        .to_vec()
    }

    /// Every form the daemon logs, encoded as a client sends it, masks to a
    /// request of the same form that parses back with its argv masked by the
    /// argv rule and the rest of the request kept, and masking twice equals
    /// masking once.
    #[test]
    fn mask_exec_command_agrees_with_the_wire_forms() {
        let id = ExecId::parse("01890a5d-ac96-774b-bcce-b302099a8057").unwrap();
        for (request, expected) in [
            (ExecRequest::Argv(argv()), ExecRequest::Argv(masked_argv())),
            (
                ExecRequest::Exec(ExecSpec {
                    argv: argv(),
                    mode: ExecMode::Detached,
                    timeout_secs: Some(30),
                }),
                ExecRequest::Exec(ExecSpec {
                    argv: masked_argv(),
                    mode: ExecMode::Detached,
                    timeout_secs: Some(30),
                }),
            ),
            (
                ExecRequest::Exec(ExecSpec {
                    argv: argv(),
                    mode: ExecMode::Attached,
                    timeout_secs: None,
                }),
                ExecRequest::Exec(ExecSpec {
                    argv: masked_argv(),
                    mode: ExecMode::Attached,
                    timeout_secs: None,
                }),
            ),
            (
                ExecRequest::TaskRun {
                    task: "deploy".to_owned(),
                    owns_box: true,
                    args: argv()[1..].to_vec(),
                    cwd: format!("sub/{SECRET}"),
                },
                ExecRequest::TaskRun {
                    task: "deploy".to_owned(),
                    owns_box: true,
                    args: masked_argv()[1..].to_vec(),
                    cwd: "<redacted:len=24>".to_owned(),
                },
            ),
            (
                ExecRequest::TaskRun {
                    task: "deploy".to_owned(),
                    owns_box: false,
                    args: argv()[1..].to_vec(),
                    cwd: String::new(),
                },
                ExecRequest::TaskRun {
                    task: "deploy".to_owned(),
                    owns_box: false,
                    args: masked_argv()[1..].to_vec(),
                    cwd: String::new(),
                },
            ),
            (
                ExecRequest::TaskRun {
                    task: "deploy".to_owned(),
                    owns_box: true,
                    args: vec![],
                    cwd: String::new(),
                },
                ExecRequest::TaskRun {
                    task: "deploy".to_owned(),
                    owns_box: true,
                    args: vec![],
                    cwd: String::new(),
                },
            ),
            (
                ExecRequest::Shell(format!("curl -d {SECRET} https://x/")),
                ExecRequest::Shell("<redacted:len=39>".to_owned()),
            ),
            (
                ExecRequest::PackageBuild(SECRET.to_owned()),
                ExecRequest::PackageBuild("<redacted:len=20>".to_owned()),
            ),
            (
                ExecRequest::Check(SECRET.to_owned()),
                ExecRequest::Check("<redacted:len=20>".to_owned()),
            ),
            (
                ExecRequest::ExecWait(id.clone()),
                ExecRequest::ExecWait(id.clone()),
            ),
            (
                ExecRequest::ExecOutput(id.clone()),
                ExecRequest::ExecOutput(id.clone()),
            ),
            (
                ExecRequest::ExecAttach(id.clone()),
                ExecRequest::ExecAttach(id),
            ),
        ] {
            let command = request.encode();
            let masked = mask_exec_command(&command);
            assert!(
                !masked.to_ascii_lowercase().contains("unknownshapedsecret0"),
                "{command} masked as {masked}"
            );
            assert_eq!(
                ExecRequest::parse(&masked),
                Ok(expected),
                "{command} masked as {masked}"
            );
            assert_eq!(mask_exec_command(&masked), masked, "{command}");
        }
    }

    /// An exec timeout of more than three digits is a value the rule masks:
    /// the record keeps the form and loses the number.
    #[test]
    fn mask_exec_command_masks_a_long_timeout() {
        let command = ExecRequest::Exec(ExecSpec {
            argv: vec!["make".to_owned()],
            mode: ExecMode::Tty,
            timeout_secs: Some(3600),
        })
        .encode();
        assert_eq!(
            mask_exec_command(&command),
            r#"min://exec {"argv":["make"],"mode":"tty","timeout_secs":"<redacted:len=4>"}"#
        );
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! Mock `Process` for testing the exec bridge without spawning a
    //! real subprocess. The test side holds a [`MockController`] for
    //! driving exit and observing `start_kill`, plus duplex endpoints
    //! mirroring each stdio stream.

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use futures::stream::{self, BoxStream, StreamExt};
    use tokio::io::{DuplexStream, duplex};
    use tokio::sync::{Mutex, Notify};

    use super::Process;

    /// Stdio buffer size. Chosen well above the bridge's 8 KiB read
    /// buffer so a single test write never blocks on backpressure.
    const PIPE_CAPACITY: usize = 64 * 1024;

    #[derive(Default)]
    struct MockInner {
        exit: Mutex<Option<i32>>,
        notify: Notify,
        kill_requested: AtomicBool,
        exit_on_kill: Mutex<Option<i32>>,
        /// Set, and `waited_notify` woken, when a `wait` returns.
        waited: AtomicBool,
        waited_notify: Notify,
    }

    /// Test-side handle for driving and observing a [`MockProcess`].
    /// Cheaply cloneable — both sides share the same `Arc`.
    #[derive(Clone, Default)]
    pub struct MockController {
        inner: Arc<MockInner>,
    }

    impl MockController {
        /// Signal that the mock process has exited with this code. Wakes
        /// any pending `wait` future.
        pub async fn signal_exit(&self, code: i32) {
            *self.inner.exit.lock().await = Some(code);
            // notify_one stores a permit if no waiter is parked yet,
            // which sidesteps the "set exit before bridge polls wait"
            // race that would otherwise leave the bridge hanging.
            self.inner.notify.notify_one();
        }

        /// Set the code the mock process reports once `start_kill` is
        /// called. Without it a killed mock reports no numeric code.
        pub async fn exit_on_kill(&self, code: i32) {
            *self.inner.exit_on_kill.lock().await = Some(code);
        }

        /// Whether the bridge has called `start_kill` on the process.
        pub fn was_killed(&self) -> bool {
            self.inner.kill_requested.load(Ordering::SeqCst)
        }

        /// Resolves once a `wait` of the bridge's has returned the
        /// process's exit. One waiter at a time: `notify_one` keeps a
        /// permit for a waiter that is not parked yet.
        pub async fn wait_returned(&self) {
            while !self.inner.waited.load(Ordering::SeqCst) {
                self.inner.waited_notify.notified().await;
            }
        }
    }

    /// Test-side endpoints — counterparts to the streams the bridge
    /// owns after `take_stdio`.
    pub struct MockEndpoints {
        /// Reads bytes the bridge wrote to "child stdin".
        pub stdin_reader: DuplexStream,
        /// Writes bytes the bridge will read as "child stdout".
        pub stdout_writer: DuplexStream,
        /// Writes bytes the bridge will read as "child stderr".
        pub stderr_writer: DuplexStream,
        pub ctrl: MockController,
    }

    /// Bridge-side `Process` impl. The bridge calls `take_stdio` to
    /// grab the inner halves, then drives them like any other stdio.
    pub struct MockProcess {
        stdin: Option<DuplexStream>,
        stdout: Option<DuplexStream>,
        stderr: Option<DuplexStream>,
        ctrl: MockController,
    }

    /// A single bridge-side mock paired with its test-side endpoint.
    fn build_mock_pair() -> (MockProcess, MockEndpoints) {
        let (stdin_bridge, stdin_test) = duplex(PIPE_CAPACITY);
        let (stdout_bridge, stdout_test) = duplex(PIPE_CAPACITY);
        let (stderr_bridge, stderr_test) = duplex(PIPE_CAPACITY);
        let ctrl = MockController::default();
        (
            MockProcess {
                stdin: Some(stdin_bridge),
                stdout: Some(stdout_bridge),
                stderr: Some(stderr_bridge),
                ctrl: ctrl.clone(),
            },
            MockEndpoints {
                stdin_reader: stdin_test,
                stdout_writer: stdout_test,
                stderr_writer: stderr_test,
                ctrl,
            },
        )
    }

    /// A boxed stream of mock processes, shaped to match the trait
    /// surface (`io::Result` items so test fixtures can inject failures
    /// alongside successes).
    pub type MockStream = BoxStream<'static, std::io::Result<MockProcess>>;

    /// Build a single-process mock stream and its test-side endpoints.
    /// Convenience for the common case where a test only needs one
    /// process in the sequence.
    pub fn build_mock() -> (MockStream, MockEndpoints) {
        let (proc, endpoints) = build_mock_pair();
        (stream::iter(vec![Ok(proc)]).boxed(), endpoints)
    }

    /// Build a multi-process mock stream and the corresponding ordered
    /// endpoints. `endpoints[i]` drives the i-th process the bridge
    /// pulls from the stream.
    pub fn build_mock_seq(n: usize) -> (MockStream, Vec<MockEndpoints>) {
        let (procs, endpoints): (Vec<_>, Vec<_>) = (0..n).map(|_| build_mock_pair()).unzip();
        (stream::iter(procs.into_iter().map(Ok)).boxed(), endpoints)
    }

    impl Process for MockProcess {
        type Stdin = DuplexStream;
        type Stdout = DuplexStream;
        type Stderr = DuplexStream;

        fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
            Some((self.stdin.take()?, self.stdout.take()?, self.stderr.take()?))
        }

        async fn wait(&mut self) -> std::io::Result<Option<i32>> {
            let status = loop {
                if let Some(code) = *self.ctrl.inner.exit.lock().await {
                    break Some(code);
                }
                // A killed process winds down with no numeric code (the
                // shell would report it as signal termination). Model
                // that as `Ok(None)` so the bridge maps it to exit 1.
                if self.ctrl.inner.kill_requested.load(Ordering::SeqCst) {
                    break *self.ctrl.inner.exit_on_kill.lock().await;
                }
                self.ctrl.inner.notify.notified().await;
            };
            // No await between here and the return, so a `wait` dropped
            // before it returns never sets this.
            self.ctrl.inner.waited.store(true, Ordering::SeqCst);
            self.ctrl.inner.waited_notify.notify_one();
            Ok(status)
        }

        fn start_kill(&mut self) -> std::io::Result<()> {
            self.ctrl.inner.kill_requested.store(true, Ordering::SeqCst);
            self.ctrl.inner.notify.notify_one();
            Ok(())
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "upstream's tests spawn plain tokio tasks; the traced-spawn rule is for request handling"
)]
mod tests;

/// The exec channel's spans (OTel TEL-021, TEL-022, TEL-043): the client's
/// `TRACEPARENT` reaches the `exec` and `git_*` spans, and the session
/// lookup those channels make runs inside them. Export is off here, so the
/// ids are the ones `adopt_trace` records for the file log; with export on
/// they are the exported ids (the same code path, see `adopt_trace`).
#[cfg(test)]
mod trace_tests {
    use crate::test_harness::{ExecRejected, SpanLog, TestServer};
    use tracing_subscriber::layer::SubscriberExt as _;

    const TRACE: &str = "0af7651916cd43dd8448eb211c80319c";
    const PARENT: &str = "b7ad6b7169203331";
    /// A session id no fresh server knows.
    const UNKNOWN: &str = "6f1c1f9e-5a1b-4c2d-8e3f-000000000001";

    fn traceparent() -> String {
        format!("00-{TRACE}-{PARENT}-01")
    }

    /// What a fresh server answers `command` for a session it does not
    /// know: a command for the box is answered as one whose box was
    /// removed before it started, so its channel closes (#4099). Every
    /// other form, a git verb or an exec wait among them, is refused at the
    /// request layer.
    fn assert_unknown_session_answer(
        command: &str,
        outcome: Result<crate::test_harness::ExecOutcome, ExecRejected>,
    ) {
        // The callers send a git verb, which is served on its own path
        // before the session lookup and refuses an unknown session there,
        // or a shell command, which is answered.
        if command.starts_with("git-") {
            assert_eq!(
                outcome.err(),
                Some(ExecRejected),
                "{command}: an unknown session"
            );
            return;
        }
        let answered = outcome.expect("an exec for an unknown session is answered");
        assert_eq!(
            answered.stderr,
            minimald_rpc::exec::BOX_REMOVED_TEXT.as_bytes(),
            "{command}"
        );
        assert_eq!(
            answered.exit_status,
            Some(u32::from(minimald_rpc::exec::BOX_REMOVED_EXIT)),
            "{command}"
        );
    }

    /// `command` on `argv`'s channel of a fresh server, with the client's
    /// `TRACEPARENT` and `MINIMAL_SESSION_ID` naming no session: the request
    /// is refused or answered after the lookup
    /// ([`assert_unknown_session_answer`]). Returns what the spans looked
    /// like.
    async fn exec_unknown_session(command: &str) -> SpanLog {
        let log = SpanLog::default();
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session = UNKNOWN.to_owned();
        let tp = traceparent();
        let env = [
            (crate::MINIMAL_SESSION_ID_ENV, session.as_str()),
            (minimald_rpc::trace::TRACEPARENT_ENV, tp.as_str()),
        ];
        let outcome = client.exec(&env, false, command, b"").await;
        assert_unknown_session_answer(command, outcome);
        log
    }

    /// `verb min://<session>` on a channel of a fresh server's configured
    /// session, with the client's `TRACEPARENT`: the lookup succeeds and the
    /// pack task runs (to whatever end; its outcome is not the point).
    /// Returns what the spans looked like.
    async fn exec_known_session(verb: &str) -> SpanLog {
        let log = SpanLog::default();
        let _g = tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session =
            crate::test_harness::create_configured_session(&mut client, "git-trace", "/tmp")
                .await
                .to_string();
        let tp = traceparent();
        let env = [
            (crate::MINIMAL_SESSION_ID_ENV, session.as_str()),
            (minimald_rpc::trace::TRACEPARENT_ENV, tp.as_str()),
        ];
        let command = format!("{verb} min://{session}");
        let run = client.exec(&env, false, &command, b"");
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(60), run)
            .await
            .expect("the pack task ends with its channel");
        assert!(outcome.is_ok(), "a known session is accepted");
        log
    }

    /// The span `name`, in the client's trace, is the parent of the pack
    /// task's `GetPaths` session message: the task runs in it.
    fn assert_task_in(log: &SpanLog, name: &str) {
        let span = log.one(name, "trace_id", TRACE);
        let paths: Vec<_> = log
            .find("session.message", "kind", "GetPaths")
            .into_iter()
            .filter(|m| m.field("trace_id") == Some(TRACE))
            .collect();
        assert_eq!(
            paths.len(),
            1,
            "one GetPaths in the client's trace: {paths:#?}"
        );
        assert_eq!(
            paths[0].field("parent_span_id"),
            span.field("span_id"),
            "the pack task runs in {name}: {paths:?}"
        );
    }

    /// The span `name` is the client's span's child, and the manager's
    /// `GetSession` message (the session lookup) is that span's child, all
    /// in the client's trace.
    fn assert_lookup_in(log: &SpanLog, name: &str) -> crate::test_harness::LoggedSpan {
        let span = log.one(name, "trace_id", TRACE);
        assert_eq!(span.field("parent_span_id"), Some(PARENT), "{span:?}");
        let lookup = log.one("sessions.manager.message", "kind", "GetSession");
        assert_eq!(lookup.field("trace_id"), Some(TRACE), "{lookup:?}");
        assert_eq!(
            lookup.field("parent_span_id"),
            span.field("span_id"),
            "the lookup is a child of {name}: {lookup:?}"
        );
        span
    }

    /// #4099: only a command for the box is answered as removed. An exec
    /// wait for a session the server does not know is refused at the
    /// request layer, so a wait never reads a removal as the exec's end.
    #[tokio::test]
    async fn an_exec_wait_for_an_unknown_session_is_refused() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let wait = minimald_rpc::exec::ExecRequest::ExecWait(
            minimald_rpc::exec::ExecId::parse("01928a3b-4c5d-7e6f-8a9b-0c1d2e3f4a5b")
                .expect("an exec id"),
        )
        .encode();
        let env = [(crate::MINIMAL_SESSION_ID_ENV, UNKNOWN)];
        let outcome = client.exec(&env, false, &wait, b"").await;
        assert_eq!(outcome.err(), Some(ExecRejected), "{wait}");
    }

    /// TEL-021, TEL-022: an exec adopts the client's `TRACEPARENT`,
    /// and its session lookup is a child of the exec span. TEL-043: the command
    /// line on the span is scrubbed of secrets.
    #[tokio::test]
    async fn an_exec_session_lookup_runs_in_the_exec_span() {
        let log =
            exec_unknown_session("curl -H 'Authorization: Bearer abc123def456' https://x/").await;
        let exec = assert_lookup_in(&log, "exec");
        let command = exec.field("command").unwrap_or_default();
        assert!(!command.contains("abc123def456"), "{command}");
        assert!(
            command.contains("Authorization: Bearer <redacted"),
            "{command}"
        );
    }

    /// An exec whose client opted out of telemetry
    /// (`MINIMAL_OTEL=off` on the channel, no `TRACEPARENT`) leaves no
    /// span in the daemon's export: a tracer under the daemon's subscriber
    /// sees nothing of it or of what ran in it, while the same exec from a
    /// client that did not opt out exports its `exec` span. The file log
    /// still has the span, marked `telemetry=opt-out`, with unsampled ids
    /// its session lookup shares, and no command line.
    ///
    /// The lookup's own `sessions.manager.message` span is a root that
    /// adopts the request's ids through `mlog::otel::align`, which asks the
    /// process-wide tracer and so cannot be driven by this test's; the
    /// flags-00 ids it adopts are the mechanism TEL-024 proves.
    #[tokio::test]
    async fn an_opted_out_request_leaves_no_daemon_span() {
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};

        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter.clone())
            .build();
        let log = SpanLog::default();
        let _g = tracing::subscriber::set_default(
            tracing_subscriber::registry()
                .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("t")))
                .with(log.clone()),
        );
        let exported = || -> Vec<(String, String)> {
            exporter
                .get_finished_spans()
                .unwrap()
                .iter()
                .map(|s| (s.name.to_string(), s.span_context.trace_id().to_string()))
                .collect()
        };
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session = UNKNOWN.to_owned();
        let command = "curl -H 'Authorization: Bearer abc123def456' https://x/";

        let off = [
            (crate::MINIMAL_SESSION_ID_ENV, session.as_str()),
            (minimald_rpc::trace::OTEL_ENV, minimald_rpc::trace::OTEL_OFF),
        ];
        let outcome = client.exec(&off, false, command, b"").await;
        assert_unknown_session_answer(command, outcome);
        let exec = log.one("exec", "telemetry", super::OPT_OUT);
        assert_eq!(exec.field("command"), None, "no command line: {exec:?}");
        assert_eq!(exec.field("parent_span_id"), None, "{exec:?}");
        let trace_id = exec
            .field("trace_id")
            .expect("ids for the file log")
            .to_owned();
        let lookup = log.one("sessions.manager.message", "kind", "GetSession");
        assert_eq!(
            lookup.field("trace_id"),
            Some(trace_id.as_str()),
            "the lookup joins the request in the file log: {lookup:?}"
        );
        let sent = exporter
            .get_finished_spans()
            .unwrap()
            .iter()
            .filter(|s| s.name == "exec" || s.span_context.trace_id().to_string() == trace_id)
            .count();
        assert_eq!(
            sent,
            0,
            "nothing of the request was exported: {:?}",
            exported()
        );

        let tp = traceparent();
        let on = [
            (crate::MINIMAL_SESSION_ID_ENV, session.as_str()),
            (minimald_rpc::trace::TRACEPARENT_ENV, tp.as_str()),
        ];
        let outcome = client.exec(&on, false, command, b"").await;
        assert_unknown_session_answer(command, outcome);
        assert!(
            exported().iter().any(|(name, _)| name == "exec"),
            "a client that did not opt out is exported: {:?}",
            exported()
        );
        assert!(
            log.one("exec", "trace_id", TRACE)
                .field("command")
                .is_some_and(|c| c.contains("<redacted")),
            "and its span carries the scrubbed command"
        );
    }

    /// TEL-022: a push's session lookup runs in the
    /// `git_receive` span, in the client's trace.
    #[tokio::test]
    async fn a_git_receive_lookup_runs_in_its_span() {
        let log = exec_unknown_session(&format!("git-receive-pack min://{UNKNOWN}")).await;
        assert_lookup_in(&log, "git_receive");
    }

    /// TEL-022: a fetch's session lookup runs in the
    /// `git_upload` span, in the client's trace.
    #[tokio::test]
    async fn a_git_upload_lookup_runs_in_its_span() {
        let log = exec_unknown_session(&format!("git-upload-pack min://{UNKNOWN}")).await;
        assert_lookup_in(&log, "git_upload");
    }

    /// TEL-022: a push's receive-pack task runs in `git_receive`,
    /// so its session messages join the client's trace instead of rooting
    /// their own.
    #[tokio::test]
    async fn a_git_receive_task_runs_in_its_span() {
        let log = exec_known_session("git-receive-pack").await;
        assert_task_in(&log, "git_receive");
    }

    /// TEL-022: a fetch's upload-pack task runs in `git_upload`
    /// (here it refuses a session with no repository, after `GetPaths`).
    #[tokio::test]
    async fn a_git_upload_task_runs_in_its_span() {
        let log = exec_known_session("git-upload-pack").await;
        assert_task_in(&log, "git_upload");
    }

    /// A push or a fetch from a client that opted out
    /// (`MINIMAL_OTEL=off` on the channel) marks its git span
    /// `telemetry=opt-out`, with ids for the file log and no parent. This
    /// runs `adopt_opt_out` on both git spans, so its debug assertion that
    /// the span declares `telemetry` fails here if either span loses it.
    #[tokio::test]
    async fn an_opted_out_git_span_is_marked_opt_out() {
        for (verb, name) in [
            ("git-receive-pack", "git_receive"),
            ("git-upload-pack", "git_upload"),
        ] {
            let log = SpanLog::default();
            let _g =
                tracing::subscriber::set_default(tracing_subscriber::registry().with(log.clone()));
            let server = TestServer::new().await;
            let mut client = server.connect().await;
            let env = [
                (crate::MINIMAL_SESSION_ID_ENV, UNKNOWN),
                (minimald_rpc::trace::OTEL_ENV, minimald_rpc::trace::OTEL_OFF),
            ];
            let outcome = client
                .exec(&env, false, &format!("{verb} min://{UNKNOWN}"), b"")
                .await;
            assert_eq!(
                outcome.err(),
                Some(ExecRejected),
                "{verb}: an unknown session"
            );
            let span = log.one(name, "telemetry", super::OPT_OUT);
            assert_eq!(span.field("parent_span_id"), None, "{span:?}");
            assert!(span.field("trace_id").is_some(), "file-log ids: {span:?}");
        }
    }
}
