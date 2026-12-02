//! The exec forms the daemon runs against a session: a command in the
//! session sandbox, `min://package/build` and `min://check`.

use super::*;

/// Runs `argv` inside the session's sandbox, streamed over the SSH channel.
///
/// The fallback for every exec request the daemon does not service itself. It
/// needs the session's sandbox up, which [`BoxExec`] arranges — launching a
/// host for an idle session if there isn't one.
// Left positional: a single call site that immediately packs the arguments into
// an `ExecTask`, so a struct would be single-use ceremony.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_in_session(
    serv: ServerStateHandle,
    conn: ConnectionHandle,
    session: BoxHandle,
    channel_id: ChannelId,
    channel: Channel<Msg>,
    program: BoxProgram,
    conn_username: String,
    extra_env: BTreeMap<String, String>,
) {
    let exec_task = ExecTask {
        conn,
        serv,
        session,
        channel_id,
        exec: BoxExec {
            program,
            conn_username,
            extra_env,
        },
    };
    exec_task.run(channel).await;
}

/// Ends the box a task run owns, from the daemon's side of the exec's exit
/// (NET-131).
///
/// `min task run` sets `owns_box` for a task that has no spec, an
/// interactive task, which runs over the exec channel. A `min` from before
/// T43 sets it on every task run. A task that has a spec runs as its box's
/// entrypoint, and that run owns no box: the box ends when the task
/// returns and keeps its record (BOX-038).
///
/// The destroy used to be the client's, issued after a normal
/// run; left there, a client killed mid-run would strand its session — the
/// abandoned-launch reap covers only un-finalized sessions and there is no
/// idle stop to catch one. The teardown is the `DestroySession` RPC's own
/// path, so the box ends exactly as a client-issued destroy ends it.
///
/// The one info line this emits on success is what a diagnostic bundle's
/// daemon-log tail reads the end of a run box from: it names the session,
/// the run and the exit code.
pub(super) async fn end_run_box(
    serv: &ServerStateHandle,
    session_id: SessionId,
    task: &str,
    exit_status: u32,
) {
    let mngr = serv.sessions_manager().await;
    // The name for the log line, resolved before the delete for the same
    // reason `serve_destroy_session` resolves it there: once the record is
    // gone there is nothing left to resolve it against.
    let session_name = mngr
        .get_record(BoxKeyPredicate::Id(session_id))
        .await
        .ok()
        .flatten()
        .and_then(|record| record.name);
    match mngr.delete_session(session_id).await {
        Ok(_) => tracing::info!(
            session_id = %session_id,
            session_name = session_name.as_deref().unwrap_or("<anonymous>"),
            task = %task,
            exit = exit_status,
            "run box ended",
        ),
        // Most plausibly the interrupt path's own destroy won the race; the
        // error names what actually blocked the teardown.
        Err(e) => tracing::warn!(
            session_id = %session_id,
            task = %task,
            exit = exit_status,
            error = %e,
            "ending the run's box failed",
        ),
    }
}

/// Streams a `min package build [--verbose] [--rebuild] [pkgs...]` exec over the SSH
/// channel. Kicks off a session side-op build based on an existing session.
pub(super) async fn run_build_exec(
    session: BoxHandle,
    channel_id: ChannelId,
    channel: Channel<Msg>,
    args: String,
) {
    use orchestrator::{BuildLineKind, BuildRenderer};

    let mut verbose = false;
    let mut rebuild = false;
    let mut pkgs: Vec<String> = Vec::new();
    for token in args.split_whitespace() {
        match token {
            "--verbose" => verbose = true,
            "--rebuild" => rebuild = true,
            _ => pkgs.push(token.to_string()),
        }
    }

    // Same channel-half handling as `ExecTask::run`: stdout on the data
    // stream, stderr on SSH extended-data type 1, every write through
    // `ChannelOut` and raced against the client's loss.
    let (rs, ws) = channel.split();
    let loss = ClientLoss::of(rs);
    let mut w = ChannelOut::new(ws.make_writer());
    let mut e = ChannelOut::new(ws.make_writer_ext(Some(1)));

    let exit_status = match session.start_build(rebuild, pkgs).await {
        Ok(mut events) => {
            use crate::box_ops::{BuildOutcome, BuildUpdate};
            let mut renderer = BuildRenderer::new(verbose);
            let mut outcome = None;
            let lines = |update: BuildUpdate| -> Vec<(LineTo, String)> {
                match update {
                    BuildUpdate::Event(event) => renderer
                        .render(event)
                        .map(|line| match line.kind {
                            BuildLineKind::Stderr => (LineTo::Stderr, line.text),
                            BuildLineKind::Status => (LineTo::Stdout, line.text),
                        })
                        .into_iter()
                        .collect(),
                    BuildUpdate::Finished(o) => {
                        outcome = Some(o);
                        Vec::new()
                    }
                }
            };
            let what = "min package build";
            relay_side_op_lines(
                &channel_id,
                what,
                &mut events,
                lines,
                &mut w,
                &mut e,
                loss.end(),
            )
            .await;
            // Map the propagated outcome to an exit code, reporting a
            // failure/cancellation on the SSH stderr stream. Only success
            // exits 0.
            let (status, notice) = match outcome {
                Some(BuildOutcome::Success) => (0, None),
                Some(BuildOutcome::Failed(msg)) => (1, Some(format!("build failed: {msg}\n"))),
                Some(BuildOutcome::Cancelled) => (130, Some("build cancelled\n".to_owned())),
                None => (
                    1,
                    Some("build ended without reporting an outcome\n".to_owned()),
                ),
            };
            if let Some(notice) = notice {
                let _ = write_unless_lost(&mut e, notice.as_bytes(), loss.end()).await;
            }
            status
        }
        Err(err) => {
            let notice = start_failed_notice("build", &err);
            let _ = write_unless_lost(&mut e, notice.as_bytes(), loss.end()).await;
            1
        }
    };

    let _ = w.flush().await;
    let _ = e.flush().await;
    let _ = ws.eof().await;
    let _ = ws.exit_status(exit_status).await; // otherwise considered -1
    let _ = ws.close().await; // needed to release the remote
}

/// Streams a `min check [--packages] [--profiles] [--stacks] [--fix] [names...]`
/// exec over the SSH channel. Kicks off a session side-op check run based on an
/// existing session.
pub(super) async fn run_check_exec(
    session: BoxHandle,
    channel_id: ChannelId,
    channel: Channel<Msg>,
    args: String,
) {
    use crate::box_ops::{CheckOpts, CheckOutcome, CheckUpdate};

    let (rs, ws) = channel.split();
    let loss = ClientLoss::of(rs);
    let mut w = ChannelOut::new(ws.make_writer());
    let mut e = ChannelOut::new(ws.make_writer_ext(Some(1)));

    // A bad flag is reported here rather than refused at the request layer:
    // a `channel_failure` would only tell the client "rejected", where this
    // path gets the message across and still exits non-zero.
    let opts = match CheckOpts::from_args(&args) {
        Ok(opts) => opts,
        Err(msg) => {
            let notice = check_args_notice(&msg);
            let _ = write_unless_lost(&mut e, notice.as_bytes(), loss.end()).await;
            let _ = e.flush().await;
            let _ = ws.eof().await;
            let _ = ws.exit_status(1).await;
            let _ = ws.close().await;
            return;
        }
    };

    let exit_status = match session.start_check(opts).await {
        Ok(mut updates) => {
            let mut outcome = None;
            let lines = |update: CheckUpdate| -> Vec<(LineTo, String)> {
                if let CheckUpdate::Finished(o) = &update {
                    outcome = Some(o.clone());
                }
                let rendered = update.render().into_iter();
                rendered.map(|line| (LineTo::Stdout, line)).collect()
            };
            let what = "min check";
            relay_side_op_lines(
                &channel_id,
                what,
                &mut updates,
                lines,
                &mut w,
                &mut e,
                loss.end(),
            )
            .await;

            // Only a clean run exits 0; everything else reports on stderr.
            let (status, message) = CheckOutcome::summarize(outcome.as_ref());
            let line = format!("{message}\n");
            let _ = match status {
                0 => write_unless_lost(&mut w, line.as_bytes(), loss.end()).await,
                _ => write_unless_lost(&mut e, line.as_bytes(), loss.end()).await,
            };
            status
        }
        Err(err) => {
            let notice = start_failed_notice("check", &err);
            let _ = write_unless_lost(&mut e, notice.as_bytes(), loss.end()).await;
            1
        }
    };

    let _ = w.flush().await;
    let _ = e.flush().await;
    let _ = ws.eof().await;
    let _ = ws.exit_status(exit_status).await; // otherwise considered -1
    let _ = ws.close().await; // needed to release the remote
}

/// The stream of an exec's channel a line of a side-op's output goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LineTo {
    Stdout,
    Stderr,
}

/// Writes the lines `lines` makes of each update from `updates` to the
/// stream each names, until the updates end. `what` names the exec for the
/// log.
///
/// Each line is raced against the client's loss in `end`
/// ([`write_unless_lost`]): a client that reads slowly holds the relay for
/// as long as it takes, and one lost while a line waits on it ends the
/// relay, as a write that fails does. The side-op runs on after that: it
/// offers each update without a wait, and bounds its wait for room for the
/// last, so a receiver that is not read does not hold it.
pub(super) async fn relay_side_op_lines<U, W, E>(
    channel_id: &impl Display,
    what: &str,
    updates: &mut mpsc::Receiver<U>,
    mut lines: impl FnMut(U) -> Vec<(LineTo, String)>,
    w: &mut ChannelOut<W>,
    e: &mut ChannelOut<E>,
    end: &watch::Receiver<Option<ExecEnd>>,
) where
    W: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
{
    while let Some(update) = updates.recv().await {
        for (to, text) in lines(update) {
            let line = format!("{text}\n");
            let relayed = match to {
                LineTo::Stdout => write_unless_lost(w, line.as_bytes(), end).await,
                LineTo::Stderr => write_unless_lost(e, line.as_bytes(), end).await,
            };
            match relayed {
                Relayed::Written => {}
                Relayed::Failed(err) => {
                    // No reader on the channel: the client went away.
                    tracing::warn!(%channel_id, error = %err, "{what}: channel write failed");
                    return;
                }
                Relayed::Lost | Relayed::Cut => {
                    tracing::warn!(
                        %channel_id,
                        "{what}: the client was lost while a line waited on it",
                    );
                    return;
                }
            }
        }
    }
}

/// The line a build or check exec leaves on stderr when its side-op cannot
/// start; `what` is `build` or `check`.
pub(super) fn start_failed_notice(what: &str, err: &impl Display) -> String {
    format!("failed to start {what}: {err}\n")
}

/// The line a check exec leaves on stderr when its arguments do not parse:
/// the parser's message alone.
pub(super) fn check_args_notice(msg: &impl Display) -> String {
    format!("{msg}\n")
}
