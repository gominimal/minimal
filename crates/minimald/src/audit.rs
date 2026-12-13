//! The daemon's local decision log: one append-only line per dynamic ingress decision, under the
//! daemon's state directory. Past [`MAX_LOG_BYTES`] it rotates to one kept generation
//! ([`ROTATED_RELATIVE`]). The diagnostic bundle ships the tail of both files through
//! [`crate::diag`]'s audit collector.
//!
//! An allow whose record cannot be written is refused (fail closed), and a refusal whose record
//! cannot be written still refuses. A record is written after the decision is made and its effects
//! stand, because a line that names a publish the switch refused, or an allow the human denied, is
//! worse than no line.

use std::fmt;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use nix::fcntl::{OFlag, open, openat, renameat};
#[cfg(unix)]
use nix::sys::stat::Mode;
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

/// Spelled the same relative way in the diagnostic bundle.
pub(crate) const LOG_RELATIVE: &str = "audit/decisions.log";

pub(crate) fn log_path(state_dir: &Path) -> PathBuf {
    state_dir.join(LOG_RELATIVE)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum DecidedBy {
    /// The box's own `dynamic_ingress` declaration: its deny-all default,
    /// its `deny`, or its `allow` with the range gate.
    BoxPolicy,
    /// The attached human answering an `ask`, whichever way.
    AttachedHuman,
    /// The daemon failing an `ask` closed with nobody attached to answer.
    Daemon,
}

impl fmt::Display for DecidedBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BoxPolicy => write!(f, "box-policy"),
            Self::AttachedHuman => write!(f, "attached-human"),
            Self::Daemon => write!(f, "daemon"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum DecisionOutcome {
    /// The port was bound on the switch and recorded as a live mapping.
    Published,
    /// The request was refused before the switch was asked anything.
    Refused,
    /// The publish could not be made.
    PublishFailed,
}

#[derive(Debug, Serialize)]
pub(crate) struct DecisionRecord {
    /// RFC 3339, UTC.
    pub(crate) ts: String,
    /// The box the request was for — its name, or its id when it has none.
    #[serde(rename = "box")]
    pub(crate) box_name: String,
    pub(crate) port: u16,
    /// The decision the box's `dynamic_ingress` setting made: `deny` (what an absent declaration
    /// means), `allow` or `ask`.
    pub(crate) decision: boxes::DynamicIngress,
    pub(crate) decided_by: DecidedBy,
    pub(crate) outcome: DecisionOutcome,
    /// The refusal's or publish failure's reason: the typed error's text, the same string the
    /// in-box caller read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
}

/// The append that would carry the live log past this renames it to [`ROTATED_RELATIVE`], replacing
/// the previous generation, and starts a fresh one. The log never holds more than twice this on
/// disk.
pub(crate) const MAX_LOG_BYTES: u64 = 1024 * 1024;

pub(crate) const ROTATED_RELATIVE: &str = "audit/decisions.log.1";

/// Held across the whole append: the open, the rotation decision, the rename, the reopen and the
/// write. Session actors are separate tasks that append to one shared file. Without the lock two
/// could both decide to rotate, and the second `renameat` would move the fresh log the first just
/// created onto `.1`, destroying the generation the first rotation kept. A `tokio::sync::Mutex`
/// because the steps it serializes await.
static APPEND: Mutex<()> = Mutex::const_new(());

pub(crate) fn rotated_path(state_dir: &Path) -> PathBuf {
    state_dir.join(ROTATED_RELATIVE)
}

/// Best-effort: a record that cannot be written is a warned-about loss and never changes the
/// decision it names. That is right only for a refusal, because undoing a refusal that went
/// unrecorded would open the port. An allow is recorded through [`try_append`], whose failure the
/// caller fails closed on.
pub(crate) async fn append(state_dir: &Path, record: &DecisionRecord, host: &HostReportKey) {
    if let Err(e) = try_append_capped(state_dir, record, MAX_LOG_BYTES).await {
        tracing::warn!(
            box = %record.box_name,
            port = record.port,
            error = %e,
            "the dynamic ingress decision could not be audited"
        );
    }
    // A refusal goes to the host whether or not the local line landed, because the host's copy is
    // the one a box cannot reach.
    report_to_host(record, host);
}

/// How the VM host daemon finds the box a decision is about when the box has no audit route by
/// switch address. Not written to the local log, because the record names the box already.
#[derive(Debug, Clone, Default)]
pub(crate) struct HostReportKey {
    pub(crate) box_id: Option<boxes::BoxId>,
    /// The box's switch control channel. Its VM host door carries a report
    /// keyed by box id. A native channel has no door, so nothing is sent.
    #[cfg(target_os = "linux")]
    pub(crate) control: Option<crate::net::policy::ControlChannel>,
}

/// Reports `record` to the VM host daemon, which keeps its own copy outside the VM. Best-effort and
/// in the background, so an unreachable host never changes the decision. A daemon with no VM host
/// behind the box sends nothing.
fn report_to_host(record: &DecisionRecord, host: &HostReportKey) {
    #[cfg(target_os = "linux")]
    crate::net::listeners::report_expose_decision(
        &record.box_name,
        host.box_id,
        host.control.as_ref(),
        record.port,
        record.decision,
        match record.decided_by {
            DecidedBy::BoxPolicy => minimald_rpc::ExposeDecidedBy::BoxPolicy,
            DecidedBy::AttachedHuman => minimald_rpc::ExposeDecidedBy::AttachedHuman,
            DecidedBy::Daemon => minimald_rpc::ExposeDecidedBy::Daemon,
        },
        match record.outcome {
            DecisionOutcome::Published => minimald_rpc::ExposeDecisionOutcome::Published,
            DecisionOutcome::Refused => minimald_rpc::ExposeDecisionOutcome::Refused,
            DecisionOutcome::PublishFailed => minimald_rpc::ExposeDecisionOutcome::PublishFailed,
        },
    );
    #[cfg(not(target_os = "linux"))]
    let _ = (record, host);
}

/// Appends one decision, rotating first when the line would carry the log past [`MAX_LOG_BYTES`],
/// and says whether the record landed. The caller of an allow refuses the exposure on an `Err`,
/// because an allow is the one decision that can still be taken back.
///
/// A record that landed is also reported to the VM host daemon. One that did not land is not: the
/// caller withdraws the allow it names and records that withdrawal through [`append`].
pub(crate) async fn try_append(
    state_dir: &Path,
    record: &DecisionRecord,
    host: &HostReportKey,
) -> std::io::Result<()> {
    try_append_capped(state_dir, record, MAX_LOG_BYTES).await?;
    report_to_host(record, host);
    Ok(())
}

/// [`try_append`] with the rotation threshold passed in, so a test can rotate
/// the log without writing a mebibyte of records.
pub(crate) async fn try_append_capped(
    state_dir: &Path,
    record: &DecisionRecord,
    cap: u64,
) -> std::io::Result<()> {
    // One append at a time across every session's actor: the rotation is an open, stat, rename,
    // reopen sequence on the shared log (see [`APPEND`]). Held until the line is flushed, so no
    // append reads the size of a file another is mid-rotation on.
    let _append = APPEND.lock().await;
    let path = log_path(state_dir);
    // Made on every append, not once at daemon start, so the first-ever decision on a fresh install
    // makes the directory it was asked to write in. `create_dir_all` follows a link planted where
    // the directory should be, so it cannot be the guard. The open below is, because an open is the
    // one step here that can refuse one.
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("the audit directory could not be made: {e}"),
            )
        })?;
    }
    // Serialization of a plain derived struct cannot fail; the guard is for
    // the day the record grows a type that can.
    let mut line = serde_json_lenient::to_string(record).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("the record did not serialize: {e}"),
        )
    })?;
    line.push('\n');
    let mut file = open_log(&path, line.len() as u64, cap).await?;
    // One append is one line, flushed before this returns, because `tokio::fs::File` buffers into
    // its background pool and a crash on close could lose the most recent records.
    file.write_all(line.as_bytes()).await?;
    let flushed = file.flush().await;
    drop(_append);
    flushed
}

/// Whether a log holding `len` bytes rotates before an `incoming` line lands: only when the line
/// would carry it past `cap`, and never when the log is empty, so a line longer than the cap does
/// not rotate on every append.
fn rotates(len: u64, incoming: u64, cap: u64) -> bool {
    len > 0 && len.saturating_add(incoming) > cap
}

fn rotated_name(file_name: &std::ffi::OsStr) -> std::ffi::OsString {
    let mut rotated = file_name.to_os_string();
    rotated.push(".1");
    rotated
}

/// Opens the log for appending without following a link at any component of its path, rotating
/// first when `incoming` would carry it past `cap`.
///
/// The state volume is guest-writable on a VM host, so `audit/` is as attacker-controlled as the
/// log file. Checking and then opening cannot hold the line: a guest that swaps `audit/` for a link
/// between the two steers the daemon's append, with the daemon's privileges, into a target of the
/// guest's choosing, and `O_NOFOLLOW` on the full path would not notice because it guards only the
/// final component. So the directory is opened `O_NOFOLLOW | O_DIRECTORY` and the log is opened
/// relative to that descriptor with `openat` and `O_NOFOLLOW`. Both components are pinned when they
/// are opened, and a link in either place is refused.
///
/// The rotation runs through the same pinned directory. `renameat` moves a name, never what a link
/// at it points to, and the fresh log is opened under the same guard.
#[cfg(unix)]
async fn open_log(path: &Path, incoming: u64, cap: u64) -> std::io::Result<tokio::fs::File> {
    let (dir, file_name) = match (path.parent(), path.file_name()) {
        (Some(dir), Some(file_name)) => (dir, file_name),
        // `LOG_RELATIVE` always names a file inside a directory, so this is
        // a `state_dir` that names no file at all.
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "`{}` does not name a file inside a directory",
                    path.display()
                ),
            ));
        }
    };
    let directory = open(
        dir,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| open_refused("the audit directory", e))?;
    let open_at = || {
        openat(
            &directory,
            file_name,
            OFlag::O_WRONLY
                | OFlag::O_CREAT
                | OFlag::O_APPEND
                | OFlag::O_NOFOLLOW
                | OFlag::O_CLOEXEC,
            // The daemon's own log, readable by nobody else: the only reader
            // is the diagnostic collector, in this process.
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .map(std::fs::File::from)
        .map_err(|e| open_refused("the audit log", e))
    };
    let mut log = open_at()?;
    if rotates(log.metadata()?.len(), incoming, cap) {
        renameat(
            &directory,
            file_name,
            &directory,
            rotated_name(file_name).as_os_str(),
        )
        .map_err(|e| {
            let error = std::io::Error::from(e);
            std::io::Error::new(
                error.kind(),
                format!("the audit log could not be rotated: {error}"),
            )
        })?;
        log = open_at()?;
    }
    Ok(tokio::fs::File::from_std(log))
}

/// Off unix there is no `openat` to open the log through, so it is opened by
/// name; this crate's hosts are Linux, so the guard is unix's to keep.
#[cfg(not(unix))]
async fn open_log(path: &Path, incoming: u64, cap: u64) -> std::io::Result<tokio::fs::File> {
    let len = match tokio::fs::metadata(path).await {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    if rotates(len, incoming, cap)
        && let Some(file_name) = path.file_name()
    {
        tokio::fs::rename(path, path.with_file_name(rotated_name(file_name))).await?;
    }
    tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await
}

/// An open refusal as the warn should carry it: which half of the log's path refused, and the
/// error. `O_NOFOLLOW` refuses a link as `ELOOP`, which names the link once the half that refused
/// is named beside it.
#[cfg(unix)]
fn open_refused(what: &'static str, error: nix::Error) -> std::io::Error {
    let error = std::io::Error::from(error);
    std::io::Error::new(error.kind(), format!("{what} could not be opened: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn append_writes_one_parseable_line_per_decision() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path();

        append(
            state_dir,
            &DecisionRecord {
                ts: chrono::Utc::now().to_rfc3339(),
                box_name: "web".to_string(),
                port: 3000,
                decision: boxes::DynamicIngress::Allow,
                decided_by: DecidedBy::BoxPolicy,
                outcome: DecisionOutcome::Published,
                reason: None,
            },
            &HostReportKey::default(),
        )
        .await;
        append(
            state_dir,
            &DecisionRecord {
                ts: chrono::Utc::now().to_rfc3339(),
                box_name: "web".to_string(),
                port: 8080,
                decision: boxes::DynamicIngress::Ask,
                decided_by: DecidedBy::AttachedHuman,
                outcome: DecisionOutcome::Refused,
                reason: Some("dynamic ingress is denied for this box".to_string()),
            },
            &HostReportKey::default(),
        )
        .await;

        let logged = std::fs::read_to_string(log_path(state_dir)).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 2, "one line per decision: {logged}");
        let allowed: serde_json_lenient::Value = serde_json_lenient::from_str(lines[0]).unwrap();
        assert_eq!(
            allowed["box"], "web",
            "the record names the box it decided for: {allowed}"
        );
        assert_eq!(allowed["port"], 3000);
        assert_eq!(allowed["decision"], "allow");
        assert_eq!(allowed["decided_by"], "box-policy");
        assert_eq!(allowed["outcome"], "published");
        assert!(
            allowed.get("reason").is_none(),
            "a record with nothing to say carries no empty reason: {allowed}"
        );
        let refused: serde_json_lenient::Value = serde_json_lenient::from_str(lines[1]).unwrap();
        assert_eq!(refused["box"], "web");
        assert_eq!(refused["port"], 8080);
        assert_eq!(refused["decision"], "ask");
        assert_eq!(refused["decided_by"], "attached-human");
        assert_eq!(refused["outcome"], "refused");
        assert_eq!(
            refused["reason"], "dynamic ingress is denied for this box",
            "the refusal carries the typed error the caller read: {refused}"
        );
    }

    /// A test sees only a link that stands there when the append begins. One swapped in mid-append
    /// is closed by construction, because the open is anchored to the directory it opened.
    #[tokio::test]
    async fn audit_append_refuses_a_symlinked_log() {
        let capture = crate::test_harness::captured_log();
        let record = DecisionRecord {
            ts: chrono::Utc::now().to_rfc3339(),
            box_name: "web".to_string(),
            port: 3000,
            decision: boxes::DynamicIngress::Ask,
            decided_by: DecidedBy::BoxPolicy,
            outcome: DecisionOutcome::Refused,
            reason: None,
        };

        {
            let dir = tempfile::tempdir().unwrap();
            let state_dir = dir.path();
            std::fs::create_dir_all(state_dir.join("audit")).unwrap();
            let planted = dir.path().join("planted.log");
            std::fs::write(&planted, "planted\n").unwrap();
            std::os::unix::fs::symlink(&planted, log_path(state_dir)).unwrap();

            append(state_dir, &record, &HostReportKey::default()).await;

            assert_eq!(
                std::fs::read_to_string(&planted).unwrap(),
                "planted\n",
                "a symlinked log must leave its target untouched"
            );
            assert!(
                std::fs::symlink_metadata(log_path(state_dir))
                    .expect("the log path still stands")
                    .file_type()
                    .is_symlink(),
                "the refused append must not replace the symlink with a log"
            );
            let log = capture.contents();
            assert!(
                log.contains("the audit log could not be opened"),
                "the refusal names the half of the path that refused: {log}"
            );
            assert!(
                log.contains("the dynamic ingress decision could not be audited"),
                "the symlinked file is a warned-about loss, not a silent one: {log}"
            );
        }

        {
            let dir = tempfile::tempdir().unwrap();
            let state_dir = dir.path();
            let planted_dir = dir.path().join("planted");
            std::fs::create_dir_all(&planted_dir).unwrap();
            std::os::unix::fs::symlink(&planted_dir, state_dir.join("audit")).unwrap();

            append(state_dir, &record, &HostReportKey::default()).await;

            assert!(
                !planted_dir.join("decisions.log").exists(),
                "a symlinked audit directory must leave its target untouched"
            );
            let log = capture.contents();
            assert!(
                log.contains("the audit directory could not be opened"),
                "the refusal names the half of the path that refused: {log}"
            );
            assert!(
                log.contains("the dynamic ingress decision could not be audited"),
                "the symlinked directory is a warned-about loss, not a silent one: {log}"
            );
        }
    }

    /// The record the rotation tests write, one per port. The timestamp is fixed to nanoseconds so
    /// every serialized record is the same length: the byte-length oracles rest on that, and
    /// `to_rfc3339()` trims trailing zeros off the seconds fraction.
    fn record_for(port: u16) -> DecisionRecord {
        DecisionRecord {
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            box_name: "web".to_string(),
            port,
            decision: boxes::DynamicIngress::Allow,
            decided_by: DecidedBy::BoxPolicy,
            outcome: DecisionOutcome::Published,
            reason: None,
        }
    }

    fn ports_in(path: &Path) -> Vec<u64> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let record: serde_json_lenient::Value =
                    serde_json_lenient::from_str(line).expect("one line is one record");
                record["port"].as_u64().expect("every record names a port")
            })
            .collect()
    }

    #[tokio::test]
    async fn the_log_rotates_within_its_bound_and_keeps_the_newest_records() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path();
        let line_len = serde_json_lenient::to_string(&record_for(1000))
            .unwrap()
            .len() as u64
            + 1;
        let cap = line_len * 5;

        for port in 1000..1100 {
            try_append_capped(state_dir, &record_for(port), cap)
                .await
                .expect("an append to a healthy log lands");
            let live = std::fs::metadata(log_path(state_dir)).unwrap().len();
            assert!(
                live <= cap,
                "the live log stays within its cap: {live} > {cap}"
            );
            if let Ok(rotated) = std::fs::metadata(rotated_path(state_dir)) {
                assert!(
                    rotated.len() <= cap,
                    "the rotated generation stays within its cap: {} > {cap}",
                    rotated.len()
                );
            }
        }
        assert!(
            !state_dir.join("audit/decisions.log.2").exists(),
            "one rotated generation is kept, never more"
        );

        let rotated = ports_in(&rotated_path(state_dir));
        let live = ports_in(&log_path(state_dir));
        assert_eq!(
            live.last(),
            Some(&1099),
            "the newest record is the live log's last line"
        );
        let kept: Vec<u64> = rotated.into_iter().chain(live).collect();
        let first = *kept.first().expect("rotation keeps records");
        assert_eq!(
            kept,
            (first..1100).collect::<Vec<u64>>(),
            "the two files hold an unbroken run of the newest records"
        );
        assert!(
            kept.len() >= 5,
            "a rotation keeps at least a full generation: {kept:?}"
        );
    }

    #[tokio::test]
    async fn try_append_reports_a_refused_log() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path();
        let planted_dir = dir.path().join("planted");
        std::fs::create_dir_all(&planted_dir).unwrap();
        std::os::unix::fs::symlink(&planted_dir, state_dir.join("audit")).unwrap();

        let error = try_append(state_dir, &record_for(3000), &HostReportKey::default())
            .await
            .expect_err("a symlinked audit directory refuses the append");
        assert!(
            error
                .to_string()
                .contains("the audit directory could not be opened"),
            "the error names the half of the path that refused: {error}"
        );
        assert!(
            !planted_dir.join("decisions.log").exists(),
            "the refused append leaves the link's target untouched"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_appends_stay_within_the_bound() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = std::sync::Arc::new(dir.path().to_path_buf());
        // Every port below is four digits, so every line is this long.
        let line_len = serde_json_lenient::to_string(&record_for(1000))
            .unwrap()
            .len() as u64
            + 1;
        let cap = line_len * 5;

        let mut tasks = Vec::new();
        for writer in 0..8u16 {
            let state_dir = state_dir.clone();
            tasks.push(crate::traced::spawn(async move {
                for n in 0..50u16 {
                    try_append_capped(&state_dir, &record_for(1000 + writer * 100 + n), cap)
                        .await
                        .expect("an append to a healthy log lands");
                }
            }));
        }
        for task in tasks {
            task.await.expect("the appending task finishes");
        }

        let live = std::fs::metadata(log_path(&state_dir)).unwrap().len();
        let rotated = std::fs::metadata(rotated_path(&state_dir)).unwrap().len();
        assert!(
            live <= cap,
            "the live log stays within its cap: {live} > {cap}"
        );
        assert_eq!(
            rotated, cap,
            "the kept generation is exactly the full one its rotation closed"
        );
        assert!(
            !state_dir.join("audit/decisions.log.2").exists(),
            "one rotated generation is kept, never more"
        );
        let kept =
            ports_in(&rotated_path(&state_dir)).len() + ports_in(&log_path(&state_dir)).len();
        assert!(
            kept >= 5,
            "a rotation keeps at least a full generation: {kept}"
        );
    }
}
