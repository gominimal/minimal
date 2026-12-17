//! The exec forms the daemon runs against a box: a command in the box sandbox,
//! `min://package/build` and `min://check`.

use super::*;

/// Runs `argv` inside the session's sandbox, streamed over the SSH channel.
///
/// [`BoxExec`] launches a host for an idle box if there is none.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_in_box(
    serv: ServerStateHandle,
    conn: ConnectionHandle,
    box_handle: BoxHandle,
    channel_id: ChannelId,
    channel: Channel<Msg>,
    program: BoxProgram,
    conn_username: String,
    extra_env: BTreeMap<String, String>,
) {
    let exec_task = ExecTask {
        conn,
        serv,
        box_handle,
        channel_id,
        exec: BoxExec {
            program,
            conn_username,
            extra_env,
        },
    };
    exec_task.run(channel).await;
}

/// Streams a `min package build [--verbose] [--rebuild] [pkgs...]` exec over the SSH
/// channel. Kicks off a session side-op build based on an existing session.
pub(super) async fn run_build_exec(
    box_handle: BoxHandle,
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

    // Stderr goes on SSH extended-data type 1.
    let (rs, ws) = channel.split();
    let loss = ClientLoss::of(rs);
    let mut w = ChannelOut::new(ws.make_writer());
    let mut e = ChannelOut::new(ws.make_writer_ext(Some(1)));

    let exit_status = match box_handle.start_build(rebuild, pkgs).await {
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
    box_handle: BoxHandle,
    channel_id: ChannelId,
    channel: Channel<Msg>,
    args: String,
) {
    use crate::box_ops::{CheckOpts, CheckOutcome, CheckUpdate};

    let (rs, ws) = channel.split();
    let loss = ClientLoss::of(rs);
    let mut w = ChannelOut::new(ws.make_writer());
    let mut e = ChannelOut::new(ws.make_writer_ext(Some(1)));

    // A `channel_failure` at the request layer would only tell the client "rejected". Reporting
    // here gets the message across.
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

    let exit_status = match box_handle.start_check(opts).await {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LineTo {
    Stdout,
    Stderr,
}

/// Writes the lines `lines` makes of each update to the stream each names, until the updates
/// end. `what` names the exec for the log.
///
/// Each line is raced against the client's loss in `end` ([`write_unless_lost`]). A lost client
/// ends the relay, and the side-op runs on without being held by the unread receiver.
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

pub(super) fn start_failed_notice(what: &str, err: &impl Display) -> String {
    format!("failed to start {what}: {err}\n")
}

pub(super) fn check_args_notice(msg: &impl Display) -> String {
    format!("{msg}\n")
}
