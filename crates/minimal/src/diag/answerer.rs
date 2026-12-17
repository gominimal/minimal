//! The answerer service (`minzoned`) entries of the `min bug` bundle: `host/answerer.json`, the
//! service state, and the journal (not macOS) or the log (macOS). Each part that cannot be read is
//! recorded as a skip that says why. [`AnswererSources`] names every path and command read, so a
//! test can point it at fixtures.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use diagnostics::{BundleWriter, Capture, CaptureError, Redaction};
use serde::Serialize;

use crate::resolver;

/// Well inside the collector step's deadline, so one wedged command leaves time for the others.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(not(target_os = "macos"))]
const JOURNAL_WINDOW: chrono::TimeDelta = chrono::TimeDelta::hours(24);

/// Newest first, so a service that restarts in a loop cannot fill the bundle.
#[cfg(not(target_os = "macos"))]
const JOURNAL_LINES_MAX: &str = "1000";

pub const LOG_ENTRY: &str = "host/answerer.log";

#[derive(Debug, Clone)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

impl CommandSpec {
    fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.to_string(),
            args: args.iter().map(|arg| (*arg).to_string()).collect(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogSource {
    pub path: String,
    /// The unit file whose `StandardErrorPath` names the log. Read only to say why the log is
    /// absent.
    pub unit: String,
}

#[derive(Debug, Clone)]
pub struct AnswererSources {
    /// The root-owned copy the service runs.
    pub installed: Option<String>,
    /// The copy beside this `min` or on `PATH`. `None` when there is none.
    pub shipped: Option<String>,
    pub service: CommandSpec,
    pub journal: Option<CommandSpec>,
    pub log: Option<LogSource>,
}

pub fn host_sources(created_at: chrono::DateTime<chrono::Utc>) -> AnswererSources {
    AnswererSources {
        installed: Some(resolver::ANSWERER_PROGRAM_PATH.to_string()),
        shipped: resolver::answerer_source(),
        service: service_command(),
        journal: journal_command(created_at),
        log: log_source(),
    }
}

#[cfg(target_os = "macos")]
fn service_command() -> CommandSpec {
    let target = format!("system/{}", resolver::ANSWERER_LAUNCHD_LABEL);
    CommandSpec::new("launchctl", &["print", &target])
}

#[cfg(not(target_os = "macos"))]
fn service_command() -> CommandSpec {
    let socket = format!("{}.socket", resolver::ANSWERER_SYSTEMD_UNIT);
    let service = format!("{}.service", resolver::ANSWERER_SYSTEMD_UNIT);
    CommandSpec::new(
        "systemctl",
        &["status", "--no-pager", "--full", &socket, &service],
    )
}

/// Runs without `-q`, so a user who cannot read the system journal sees journalctl's own note on
/// that in the transcript, not an empty file.
#[cfg(not(target_os = "macos"))]
fn journal_command(created_at: chrono::DateTime<chrono::Utc>) -> Option<CommandSpec> {
    let socket = format!("{}.socket", resolver::ANSWERER_SYSTEMD_UNIT);
    let service = format!("{}.service", resolver::ANSWERER_SYSTEMD_UNIT);
    let since = format!("--since=@{}", (created_at - JOURNAL_WINDOW).timestamp());
    let until = format!("--until=@{}", created_at.timestamp());
    Some(CommandSpec::new(
        "journalctl",
        &[
            "--no-pager",
            "-o",
            "short-iso",
            "-n",
            JOURNAL_LINES_MAX,
            &since,
            &until,
            "-u",
            &socket,
            "-u",
            &service,
        ],
    ))
}

#[cfg(target_os = "macos")]
fn journal_command(_created_at: chrono::DateTime<chrono::Utc>) -> Option<CommandSpec> {
    None
}

#[cfg(target_os = "macos")]
fn log_source() -> Option<LogSource> {
    Some(LogSource {
        path: resolver::MACOS_ANSWERER_LOG_PATH.to_string(),
        unit: resolver::ANSWERER_PLIST_PATH.to_string(),
    })
}

#[cfg(not(target_os = "macos"))]
fn log_source() -> Option<LogSource> {
    None
}

/// A field that could not be read is `None`, and `errors` says why.
#[derive(Debug, Serialize)]
pub struct AnswererCopy {
    pub path: Option<String>,
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub errors: Vec<String>,
}

/// `host/answerer.json`.
#[derive(Debug, Serialize)]
pub struct AnswererReport {
    pub installed: AnswererCopy,
    pub shipped: AnswererCopy,
    /// `None` when either hash is missing.
    pub same_bytes: Option<bool>,
}

pub async fn answerer(
    w: &mut BundleWriter,
    created_at: chrono::DateTime<chrono::Utc>,
    tail_bytes: u64,
) -> Result<(), anyhow::Error> {
    answerer_from(w, &host_sources(created_at), tail_bytes).await
}

pub async fn answerer_from(
    w: &mut BundleWriter,
    sources: &AnswererSources,
    tail_bytes: u64,
) -> Result<(), anyhow::Error> {
    let report = report(sources).await;
    let json = serde_json_lenient::to_vec_pretty(&report)?;
    w.add_bytes("host/answerer.json", &json, Redaction::None)
        .await?;
    transcript(w, "host/answerer-service.txt", &sources.service).await?;
    if let Some(journal) = &sources.journal {
        transcript(w, "host/answerer-journal.txt", journal).await?;
    }
    if let Some(log) = &sources.log {
        log_tail(w, log, tail_bytes).await?;
    }
    Ok(())
}

async fn report(sources: &AnswererSources) -> AnswererReport {
    let installed = copy_at(sources.installed.clone()).await;
    let shipped = copy_at(sources.shipped.clone()).await;
    let same_bytes = match (&installed.sha256, &shipped.sha256) {
        (Some(a), Some(b)) => Some(a == b),
        _ => None,
    };
    AnswererReport {
        installed,
        shipped,
        same_bytes,
    }
}

async fn copy_at(path: Option<String>) -> AnswererCopy {
    let Some(path) = path else {
        return AnswererCopy {
            path: None,
            version: None,
            sha256: None,
            errors: vec![format!(
                "no {} beside this min or on PATH",
                resolver::ANSWERER_PROGRAM_NAME
            )],
        };
    };
    let mut errors = Vec::new();
    let sha256 = match resolver::sha256_of(&path).await {
        Ok(hash) => Some(hash),
        Err(e) => {
            errors.push(format!("sha256: {e}"));
            None
        }
    };
    // A copy that cannot be read is not run either, and the hash error says why.
    let version = if sha256.is_some() {
        match diagnostics::command_stdout(&path, &["--version"], COMMAND_TIMEOUT).await {
            Ok(out) => Some(out.trim().to_string()),
            Err(e) => {
                errors.push(format!("--version: {e:#}"));
                None
            }
        }
    } else {
        None
    };
    AnswererCopy {
        path: Some(path),
        version,
        sha256,
        errors,
    }
}

async fn log_tail(
    w: &mut BundleWriter,
    log: &LogSource,
    tail_bytes: u64,
) -> Result<(), anyhow::Error> {
    let err = match w
        .add_file_tail(LOG_ENTRY, Path::new(&log.path), tail_bytes)
        .await
    {
        Ok(()) => return Ok(()),
        Err(err) => err,
    };
    let reason = if is_not_found(&err) {
        absent_log_reason(log).await
    } else {
        format!("unreadable: {err:#}")
    };
    w.skip(LOG_ENTRY, reason);
    Ok(())
}

async fn absent_log_reason(log: &LogSource) -> String {
    let path = &log.path;
    match tokio::fs::read_to_string(&log.unit).await {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            format!("absent: {path} does not exist, and the DNS service is not installed")
        }
        Err(e) => format!(
            "absent: {path} does not exist, and {} is unreadable: {e}",
            log.unit
        ),
        Ok(text) => match resolver::plist_string_value(&text, "StandardErrorPath") {
            None => format!(
                "absent: the installed DNS service predates its log. \
                 Run min finalize-install to add the log at {path}"
            ),
            Some(named) if named != path => format!(
                "absent: the installed DNS service logs to {named}, not {path}. \
                 Run min finalize-install to move the log to {path}"
            ),
            // The unit names the right log. launchd creates the file when the service next
            // starts, but never its directory. A missing directory fails the install step's custody
            // walk, so only then does `min finalize-install` have work to do.
            Some(_) => match Path::new(path).parent() {
                Some(dir) if !tokio::fs::try_exists(dir).await.unwrap_or(true) => format!(
                    "absent: {path} and its directory {} do not exist. \
                     Run min finalize-install to make them again",
                    dir.display()
                ),
                _ => format!(
                    "absent: {path} does not exist. \
                     The DNS service creates it when it next starts"
                ),
            },
        },
    }
}

fn is_not_found(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|c| c.downcast_ref::<std::io::Error>())
        .any(|io| io.kind() == std::io::ErrorKind::NotFound)
}

/// A non-zero exit is still a transcript: `launchctl print` of an unloaded job and `systemctl
/// status` of a failed unit both exit non-zero, and that is the finding.
async fn transcript(
    w: &mut BundleWriter,
    dest: &str,
    command: &CommandSpec,
) -> Result<(), anyhow::Error> {
    let cmd = command.program.as_str();
    let args: Vec<&str> = command.args.iter().map(String::as_str).collect();
    let (capture, timed_out) = match diagnostics::command_capture(cmd, &args, COMMAND_TIMEOUT).await
    {
        Ok(capture) => (capture, false),
        Err(CaptureError::Timeout { partial, .. }) => (partial, true),
        Err(e) => {
            w.skip(dest, format!("{cmd} did not run: {e:#}"));
            return Ok(());
        }
    };
    let text = render(cmd, &args, &capture, timed_out);
    let scrubbed = diagnostics::redact::scrub_secrets(&text);
    let redaction = match (
        &scrubbed,
        capture.stdout_dropped + capture.stderr_dropped > 0,
    ) {
        (_, true) => Redaction::Truncated,
        (std::borrow::Cow::Owned(_), false) => Redaction::Scrubbed,
        (std::borrow::Cow::Borrowed(_), false) => Redaction::None,
    };
    w.add_bytes(dest, scrubbed.as_bytes(), redaction).await
}

fn render(cmd: &str, args: &[&str], capture: &Capture, timed_out: bool) -> String {
    let mut text = format!("$ {cmd} {}\n", args.join(" "));
    text.push_str(&String::from_utf8_lossy(&capture.stdout));
    if !capture.stderr.is_empty() {
        text.push_str("--- stderr ---\n");
        text.push_str(&String::from_utf8_lossy(&capture.stderr));
    }
    if !text.ends_with('\n') {
        text.push('\n');
    }
    let _ = match capture.status {
        _ if timed_out => writeln!(text, "--- killed after {COMMAND_TIMEOUT:?} ---"),
        Some(status) => writeln!(text, "--- {status} ---"),
        None => writeln!(text, "--- no exit status ---"),
    };
    text
}
