//! The `min session` commands, one module per verb. The clap handlers stay
//! in `session.rs` and call into these modules.
//!
//! `cmd/mod.rs` mounts this file as `box_verbs`, not `boxes`: a `boxes`
//! module in `cmd` would shadow the `boxes` crate for every sibling that
//! reaches it through `use super::*`.

use super::*;

#[path = "boxes/address.rs"]
mod address;
#[path = "boxes/attach.rs"]
mod attach;
#[path = "boxes/build_boxes.rs"]
mod build_boxes;
#[path = "boxes/create.rs"]
mod create;
#[path = "boxes/events.rs"]
mod events;
#[path = "boxes/exec.rs"]
mod exec;
#[path = "boxes/exports.rs"]
mod exports;
#[path = "boxes/lifecycle.rs"]
mod lifecycle;
#[path = "boxes/list.rs"]
mod list;
#[path = "boxes/policy.rs"]
mod policy;
#[path = "boxes/show.rs"]
mod show;
#[path = "boxes/vm_host.rs"]
mod vm_host;
#[path = "boxes/wait.rs"]
mod wait;

pub(crate) use address::*;
pub use address::{AddressCandidate, BoxAddressRefusal};
pub(crate) use attach::*;
pub use attach::{BoxAttachRefusal, RowNotBack};
pub(crate) use build_boxes::{BuildBoxActivation, prepare_build_boxes, register_missing_build_row};
pub use create::*;
pub use events::BoxFileRefusal;
pub(crate) use events::*;
pub(crate) use exec::*;
pub(crate) use exports::*;
pub(crate) use lifecycle::*;
pub use lifecycle::{BoxBeingCreatedRefusal, BoxRenameRefusal, BoxRunningRefusal, PruneNeedsYes};
pub use list::*;
pub use policy::*;
pub(crate) use show::shell_word;
pub use show::*;
pub(crate) use vm_host::*;
pub use wait::BoxTimedOut;
pub(crate) use wait::*;

/// `min session logs`, `min task logs` and `min box logs`, with or without
/// `--exec` (BCLI-012, BCLI-056), filtered to `box_type` under a type noun.
/// `verb` is the command as the person typed it, for the log.
pub(crate) async fn cmd_box_logs_or_exec(
    global: &GlobalArgs,
    args: BoxLogsExecArgs,
    box_type: Option<&str>,
    verb: &'static str,
) -> Result<(), anyhow::Error> {
    match args.exec.as_deref() {
        Some(exec) => cmd_box_logs_exec(global, &args.logs.target, exec, box_type, verb).await,
        None => cmd_box_logs(global, args.logs, box_type, verb).await,
    }
}

/// The logs verb without `--exec` (BOX-155, BCLI-012).
async fn cmd_box_logs(
    global: &GlobalArgs,
    args: BoxLogsArgs,
    box_type: Option<&str>,
    verb: &'static str,
) -> Result<(), anyhow::Error> {
    ensure_daemon(global)?;
    let hosts = crate::cmd::list::local_hosts(global)?;
    let stdout_is_terminal = std::io::stdout().is_terminal();
    let mut out = std::io::stdout().lock();
    box_logs_on_hosts(hosts, &args, box_type, verb, stdout_is_terminal, &mut out).await
}

/// The logs verb over the local `hosts`: resolves the box among the boxes
/// of `box_type`, or of every type when it is `None`, reads its output log
/// from the start, and writes it to `out`. With `-f`, it keeps writing new
/// output until the box is removed. The verb, the box id and the outcome go
/// to the log.
///
/// A box with a terminal writes terminal control sequences into its
/// output. When `out` is not a terminal and `--raw` is not given, those
/// sequences are removed, so a pipe or a file gets the text alone. Every
/// other read writes each byte as the box wrote it.
pub(crate) async fn box_logs_on_hosts(
    hosts: Vec<crate::cmd::list::LocalHost>,
    args: &BoxLogsArgs,
    box_type: Option<&str>,
    verb: &'static str,
    stdout_is_terminal: bool,
    out: &mut dyn std::io::Write,
) -> Result<(), anyhow::Error> {
    let address = args.target.as_str();
    let resolved = match box_type {
        None => resolve_box_on_hosts(hosts, address, verb).await?,
        Some(box_type) => {
            crate::cmd::session::resolve_box_of_type(hosts, address, box_type, verb).await?
        }
    };
    crate::output::record_box_id(&resolved.box_id.to_string());
    let box_id = resolved.box_id;
    let mut stripped = false;
    let written = async {
        let mut client = box_host_client(&resolved.host).await?;
        if !args.raw && !stdout_is_terminal {
            stripped = box_has_terminal(&mut client, verb, box_id).await;
        }
        let mut strip = stripped.then(ControlStripper::default);
        let request = minimald_rpc::ReadLogRequest {
            id: box_id,
            offset: 0,
            follow: args.follow,
        };
        let body = serde_json_lenient::to_vec(&request).context("serialize the log request")?;
        let mut lines = client
            .stream_box_subsystem(box_id, minimald_rpc::READ_LOG_SUBSYSTEM, &body)
            .await
            .map_err(|e| {
                tracing::warn!(verb, box_id = %box_id, "open the log read: {e:#}");
                log_read_failed(address)
            })?;
        // `-f` says when the box has ended (#4006): it reads the box's
        // record over a second connection while it follows.
        let mut watch = if args.follow {
            box_host_client(&resolved.host)
                .await
                .inspect_err(|e| tracing::info!(verb, box_id = %box_id, "no end watch: {e:#}"))
                .ok()
                .map(|client| EndWatch::new(client, box_id, address))
        } else {
            None
        };
        copy_log(
            verb,
            address,
            &mut lines,
            strip.as_mut(),
            out,
            watch.as_mut(),
        )
        .await
    }
    .await;
    let outcome = if written.is_ok() { "ok" } else { "error" };
    tracing::info!(verb, box_id = %box_id, follow = args.follow, stripped, outcome);
    written
}

/// Whether the stored spec of box `box_id` gives it a terminal. Only the
/// strip decision depends on this read, so a failed read gives `false`:
/// the log is then written as the box wrote it. The detail goes to the log.
async fn box_has_terminal(
    client: &mut client::Client,
    verb: &'static str,
    box_id: boxes::SessionId,
) -> bool {
    use minimald_rpc::{Errorable, ShowBox, ShowBoxRequest};
    match client
        .oneshot_rpc::<ShowBox>(ShowBoxRequest { id: box_id })
        .await
    {
        Ok(Errorable::Ok(shown)) => shown.record.pty_enabled,
        Ok(Errorable::Err { error }) => {
            tracing::warn!(verb, box_id = %box_id, "read the box record, write the log raw: {error}");
            false
        }
        Err(e) => {
            tracing::warn!(verb, box_id = %box_id, "read the box record, write the log raw: {e:#}");
            false
        }
    }
}

/// How often `min box logs -f` reads the followed box's record.
const END_WATCH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// What `min box logs -f` keeps to say when the followed box has ended:
/// a connection to its host, the box, how the person named it, how many
/// ends of the box it has counted, `None` before its first read, and
/// whether the box can start again after an end, read at the first read.
pub(crate) struct EndWatch {
    client: client::Client,
    box_id: boxes::SessionId,
    label: String,
    ends: Option<usize>,
    starts_again: bool,
}

impl EndWatch {
    fn new(client: client::Client, box_id: boxes::SessionId, label: &str) -> Self {
        Self {
            client,
            box_id,
            label: label.to_owned(),
            ends: None,
            starts_again: true,
        }
    }
}

/// Waits one interval, then reads the ends of the box `watch` follows, and
/// prints one line on stderr for each end it has not said yet. The ends are
/// the box's `exited` events, which the host writes at each stop and each
/// exit, so a box that starts again and ends between two reads still gets
/// its line (#4006). The first read says only the box's current end, from
/// its record, when it has ended. Without a watch it never returns.
async fn watch_end(watch: Option<&mut EndWatch>) {
    let Some(watch) = watch else {
        return std::future::pending().await;
    };
    tokio::time::sleep(END_WATCH_INTERVAL).await;
    let Some(reasons) = ended_reasons(&mut watch.client, watch.box_id).await else {
        return;
    };
    let current = match watch.ends {
        None => {
            let shown = current_end(&mut watch.client, watch.box_id).await;
            if let Some((_, starts_again)) = shown {
                watch.starts_again = starts_again;
            }
            shown.map(|(state, _)| state)
        }
        Some(_) => None,
    };
    for state in ends_to_say(watch.ends, &reasons, current.as_deref()) {
        crate::human_output::to_stderr(&format!(
            "{}\n",
            crate::human_output::Style::for_stderr().dim(&follow_ended_line(
                &watch.label,
                state,
                watch.starts_again
            ))
        ));
    }
    watch.ends = Some(reasons.len());
}

/// The state words of the ends to say, given `seen` ends already counted
/// and the `reasons` of every end the box's events keep, in order. Before
/// the first count, only the box's `current` end is said, when its record
/// is `stopped` or `exited`. After it, one word for each end past `seen`:
/// `stopped` for a stop, which can start again, and `exited` for any other
/// end.
pub(crate) fn ends_to_say<'a>(
    seen: Option<usize>,
    reasons: &'a [String],
    current: Option<&'a str>,
) -> Vec<&'a str> {
    match seen {
        None => current
            .filter(|state| matches!(*state, "stopped" | "exited"))
            .into_iter()
            .collect(),
        Some(seen) => reasons
            .get(seen..)
            .unwrap_or_default()
            .iter()
            .map(|reason| {
                if reason == "stopped" {
                    "stopped"
                } else {
                    "exited"
                }
            })
            .collect(),
    }
}

/// The `reason` of each `exited` event box `box_id` keeps, in order, or
/// `None` when the events do not read.
async fn ended_reasons(
    client: &mut client::Client,
    box_id: boxes::SessionId,
) -> Option<Vec<String>> {
    use minimald_rpc::ReadEventsUpdate;
    let mut lines = client.read_box_events(box_id, false).await.ok()?;
    let mut reasons = Vec::new();
    loop {
        let line = lines.next_line().await.ok()??;
        match serde_json_lenient::from_str::<ReadEventsUpdate>(&line).ok()? {
            ReadEventsUpdate::Event { event }
                if event.kind == boxes::events::BoxEventType::Exited =>
            {
                reasons.push(
                    event
                        .data
                        .get("reason")
                        .and_then(serde_json_lenient::Value::as_str)
                        .unwrap_or("exit")
                        .to_owned(),
                );
            }
            ReadEventsUpdate::Event { .. } => {}
            ReadEventsUpdate::Done | ReadEventsUpdate::Reaped => return Some(reasons),
            ReadEventsUpdate::Failed { .. } => return None,
        }
    }
}

/// The state of box `box_id`'s record, and whether the box can start
/// again after it ends ([`starts_again`]), or `None` when it does not read.
async fn current_end(
    client: &mut client::Client,
    box_id: boxes::SessionId,
) -> Option<(String, bool)> {
    use minimald_rpc::{Errorable, ShowBox, ShowBoxRequest};
    match client
        .oneshot_rpc::<ShowBox>(ShowBoxRequest { id: box_id })
        .await
    {
        Ok(Errorable::Ok(shown)) => {
            let again = starts_again(shown.record.pty_enabled, shown.record.lifetime.as_deref());
            Some((shown.record.state, again))
        }
        _ => None,
    }
}

/// Whether a stopped or exited box can start again: `min box attach` or
/// `min box resume` resumes a box whose spec sets `pty_enabled` (BOX-030),
/// and `min box restart` restarts one whose spec sets
/// `lifetime = "until_stopped"` (BOX-176). Any other box stays ended.
pub(crate) fn starts_again(pty_enabled: bool, lifetime: Option<&str>) -> bool {
    pty_enabled || lifetime == Some("until_stopped")
}

/// The line `min box logs -f` prints when the box `label` has ended, as
/// `stopped` or `exited`. A box that `starts_again` writes its output to
/// the same log when it does, so its line says more can come then. The
/// other boxes cannot start again, so the line says the log is complete,
/// and claims nothing about the command, which keeps following until it
/// is stopped (gominimal/minimal#4258). A watch that
/// could not read the box says the line for a box that can start again,
/// which claims no more than the code knows.
pub(crate) fn follow_ended_line(label: &str, state: &str, starts_again: bool) -> String {
    let label = crate::human_errors::printable(label);
    let ended = if state == "stopped" {
        "was stopped"
    } else {
        "has ended"
    };
    if starts_again {
        format!("{label} {ended}; more comes only if it starts again.")
    } else {
        format!("{label} {ended}; its log is complete.")
    }
}

/// Removes terminal control sequences from a byte stream that arrives in
/// chunks: CSI sequences (`ESC [`), OSC strings (`ESC ]`, ended by BEL or
/// `ESC \`), the DCS, SOS, PM and APC strings, the other escape sequences,
/// and the C0 control codes except tab, line feed and carriage return. A
/// sequence can be split across chunks: the state carries over. A line
/// feed ends an OSC, DCS, SOS, PM or APC string that has no end. A line
/// feed or a carriage return ends a CSI or escape sequence that has no
/// final byte, and stays as text. Bytes of
/// 0x80 and up pass through, so UTF-8 text stays whole.
#[derive(Debug, Default)]
pub(crate) struct ControlStripper {
    state: StripState,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum StripState {
    /// Plain text.
    #[default]
    Ground,
    /// After ESC.
    Escape,
    /// After ESC and one or more intermediate bytes.
    EscapeIntermediate,
    /// Inside a CSI sequence, before its final byte.
    Csi,
    /// Inside an OSC, DCS, SOS, PM or APC string.
    ControlString,
    /// After ESC inside such a string.
    StringEscape,
}

impl ControlStripper {
    const ESC: u8 = 0x1b;
    const BEL: u8 = 0x07;
    /// CAN and SUB end any sequence, as a terminal does.
    const CAN: u8 = 0x18;
    const SUB: u8 = 0x1a;

    /// Appends the text of `chunk` to `text`, without the control
    /// sequences.
    pub(crate) fn strip(&mut self, chunk: &[u8], text: &mut Vec<u8>) {
        for &byte in chunk {
            self.step(byte, text);
        }
    }

    fn step(&mut self, byte: u8, text: &mut Vec<u8>) {
        use StripState::*;
        if self.state != Ground && matches!(byte, Self::CAN | Self::SUB) {
            self.state = Ground;
            return;
        }
        self.state = match self.state {
            Ground => match byte {
                Self::ESC => Escape,
                b'\t' | b'\n' | b'\r' => {
                    text.push(byte);
                    Ground
                }
                0x00..=0x1f | 0x7f => Ground,
                _ => {
                    text.push(byte);
                    Ground
                }
            },
            Escape => match byte {
                b'[' => Csi,
                b']' | b'P' | b'X' | b'^' | b'_' => ControlString,
                Self::ESC => Escape,
                0x20..=0x2f => EscapeIntermediate,
                0x30..=0x7e => Ground,
                // A control code or a byte past ASCII ends the escape, and
                // is read as text.
                _ => {
                    self.state = Ground;
                    return self.step(byte, text);
                }
            },
            EscapeIntermediate => match byte {
                Self::ESC => Escape,
                // A sequence with no final byte must not hide the rest of the
                // log, so a line end ends it and is kept as text.
                b'\n' | b'\r' => {
                    text.push(byte);
                    Ground
                }
                0x20..=0x2f => EscapeIntermediate,
                0x30..=0x7e => Ground,
                0x00..=0x1f | 0x7f => EscapeIntermediate,
                _ => {
                    self.state = Ground;
                    return self.step(byte, text);
                }
            },
            Csi => match byte {
                Self::ESC => Escape,
                b'\n' | b'\r' => {
                    text.push(byte);
                    Ground
                }
                0x40..=0x7e => Ground,
                0x00..=0x3f | 0x7f => Csi,
                _ => {
                    self.state = Ground;
                    return self.step(byte, text);
                }
            },
            ControlString => match byte {
                Self::BEL => Ground,
                Self::ESC => StringEscape,
                // A string with no end must not hide the rest of the log, so
                // a line feed ends it and is kept as text.
                b'\n' => {
                    text.push(byte);
                    Ground
                }
                _ => ControlString,
            },
            StringEscape => match byte {
                b'\\' => Ground,
                // Another ESC starts a new sequence, as a terminal reads it.
                _ => {
                    self.state = Escape;
                    return self.step(byte, text);
                }
            },
        };
    }
}

/// The error for a log read that did not start or did not end cleanly.
fn log_read_failed(address: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "Could not read the output of box {address}. \
         Run `min box show {address}` to check that the box still exists."
    )
}

/// Writes every `Output` chunk of the read to `out`, until the read ends.
/// A `Failed` update, a line this build cannot decode, and a stream that
/// ends with no last update are errors. The detail goes to the log.
async fn copy_log(
    verb: &'static str,
    address: &str,
    lines: &mut client::SubsystemLines,
    mut strip: Option<&mut ControlStripper>,
    out: &mut dyn std::io::Write,
    mut watch: Option<&mut EndWatch>,
) -> Result<(), anyhow::Error> {
    use minimald_rpc::ReadLogUpdate;
    let mut text = Vec::new();
    loop {
        let next = loop {
            tokio::select! {
                next = lines.next_line() => break next,
                () = watch_end(watch.as_deref_mut()) => {}
            }
        };
        let line = match next {
            Ok(Some(line)) => line,
            Ok(None) => {
                tracing::warn!(verb, box_name = address, "the log read ended early");
                bail!(
                    "The output of box {address} stopped before its end arrived. \
                     Run `min box logs {address}` to read it again."
                );
            }
            Err(e) => {
                tracing::warn!(verb, box_name = address, "read a log line: {e:#}");
                return Err(log_read_failed(address));
            }
        };
        let update: ReadLogUpdate = match serde_json_lenient::from_str(&line) {
            Ok(update) => update,
            Err(e) => {
                // The line carries box output, which can hold secrets: log only its length.
                tracing::warn!(
                    verb,
                    box_name = address,
                    line_len = line.len(),
                    "decode a log line: {e}"
                );
                bail!("The output of box {address} is in a form this version of min cannot read.");
            }
        };
        match update {
            ReadLogUpdate::Output { data, .. } => {
                match strip.as_deref_mut() {
                    Some(strip) => {
                        text.clear();
                        strip.strip(&data, &mut text);
                        out.write_all(&text)?;
                    }
                    None => out.write_all(&data)?,
                }
                out.flush()?;
            }
            ReadLogUpdate::Done { .. } | ReadLogUpdate::Reaped => return Ok(()),
            ReadLogUpdate::Failed { error } => {
                tracing::warn!(verb, box_name = address, "the log read failed: {error}");
                return Err(log_read_failed(address));
            }
        }
    }
}
