//! The daemon's contribution to a `min bug` diagnostic bundle.
//!
//! Serves the `DiagBundleTarZst` subsystem: reads one JSON [`DiagBundleRequest`], then streams back
//! a zstd tar of the daemon's logs, state listings, redacted session records and process, network
//! and disk state. Collector failures land in the manifest and never abort the stream.

use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;
use minimald_rpc::DiagBundleRequest;
use russh::{Channel as RuChannel, server::Msg};
use serde::Serialize;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use diagnostics::redact::{mask_argv, masked_process_env, redact_json, scrub_secrets};
use diagnostics::{BundleSink, BundleWriter, LOG_TAIL_CAP, Redaction};

use crate::ChannelConfig;
use crate::connection::ConnectionError;
use crate::server::ServerStateHandle;

const MAX_REQUEST_BYTES: u64 = 8 * 1024;
/// Longest wait for the request body and the channel half-close. A client that sends half an
/// object and holds the channel open would park the read forever: the inactivity timeout is armed
/// at the full keepalive budget, and the SSH keepalives only detect a peer that stopped answering.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_LOG_TAIL_BYTES: u64 = 64 * 1024 * 1024;
/// Ceiling on a session file (`index.json`, `record.json`) read into memory, so a file the daemon
/// did not write cannot force a huge allocation.
const MAX_SESSION_FILE_BYTES: u64 = 8 * 1024 * 1024;
const LOG_FILES_MAX: usize = 5;
const LISTING_MAX_ENTRIES: usize = 100_000;
/// Longest a single write to the client may stall. The pump resets it on every write that makes
/// progress, so it bounds a peer that stopped reading and not total transfer time: a slow build of
/// up to fifteen 30s [`diagnostics::COLLECTOR_TIMEOUT`] collectors still streams to completion.
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PIPE_BUF: usize = 256 * 1024;
/// Reachable only from inside the switch fabric, which means from the guest.
const GVPROXY_MGMT: (&str, u16) = ("192.168.127.254", 8080);

/// argv0 basenames marking a process as part of this daemon's family.
///
/// Inside the microVM there is no `minvmd`, `__krun-vmm` or `gvproxy`, while a task child running
/// `min` belongs to this daemon. The CLI collector keeps its own list.
const PROC_MARKERS: &[&str] = &["minimald", "min", "minimal"];

/// Env vars whose values are captured verbatim. Every other value is masked and only the name is
/// reported. The CLI collector keeps its own list, an independent policy.
const ENV_VALUE_ALLOWLIST_EXACT: &[&str] = &["RUST_LOG", "HOME", "PATH", "TERM", "SHELL"];
const ENV_VALUE_ALLOWLIST_PREFIXES: &[&str] = &["MINIMAL_", "MINIMALD_", "MINVMD_", "XDG_"];

/// Returns true when the named env var's value may be captured verbatim.
/// A secret-shaped name such as `MINIMALD_TOKEN` is refused even though it matches the project
/// prefix, and so is a telemetry exporter setting
/// ([`diagnostics::redact::is_env_value_denylisted`]).
fn is_env_value_allowlisted(name: &str) -> bool {
    diagnostics::redact::is_env_value_allowlisted(
        name,
        ENV_VALUE_ALLOWLIST_EXACT,
        ENV_VALUE_ALLOWLIST_PREFIXES,
    )
}

/// The bundle goes to a remote client, so the daemon's own log is the only place an operator on
/// this host sees that a collector failed.
fn warn_collector(collector: &str, error: &str) {
    tracing::warn!(%collector, %error, "diag collector failed");
}

macro_rules! collect_step {
    ($w:expr, $name:expr, $fut:expr) => {
        diagnostics::collect_step!($w, $name, $fut, warn_collector)
    };
}

pub(crate) async fn serve_stream_diag_bundle(
    s: ServerStateHandle,
    _config: ChannelConfig,
    mut c: RuChannel<Msg>,
) -> Result<(), ConnectionError> {
    let outcome = match stream_diag_bundle(&s, &mut c).await {
        Ok(()) => Ok(()),
        Err(msg) => {
            let _ = c.extended_data_bytes(1, msg.clone()).await;
            Err(ConnectionError::Internal(msg))
        }
    };
    let _ = c.close().await;
    outcome
}

/// Reads the request, then streams the bundle. On failure returns the message to relay on the
/// channel's extended data.
///
/// The request read and parse happen before the first payload byte, so a client that received no
/// payload can treat the extended data as the whole error.
async fn stream_diag_bundle(s: &ServerStateHandle, c: &mut RuChannel<Msg>) -> Result<(), String> {
    let req = read_request(c.make_reader(), REQUEST_TIMEOUT).await?;

    // `async_tar::Builder` requires `W: Sync`, and the channel writer is not.
    let (tx, mut rx) = tokio::io::duplex(PIPE_BUF);
    let build = {
        let s = s.clone();
        crate::traced::spawn(async move { Box::pin(build_bundle(&s, &req, tx)).await })
    };

    let mut writer = c.make_writer();
    // The deadline is per write, not whole-transfer: reads from the build task stay unbounded
    // because its collectors bound themselves via `COLLECTOR_TIMEOUT`. A stalled write means the
    // client stopped draining the channel. The bound sits on the pump because cancelling the
    // builder is unsafe (see `build_bundle`): on a stall the `drop` below turns the build task's
    // next write into `BrokenPipe`.
    let mut buf = vec![0u8; PIPE_BUF];
    let copy_result = loop {
        let n = match rx.read(&mut buf).await {
            Ok(0) => break Ok(()), // EOF: the build task finished and dropped tx.
            Ok(n) => n,
            Err(e) => break Err(e),
        };
        match tokio::time::timeout(STREAM_IDLE_TIMEOUT, writer.write_all(&buf[..n])).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => break Err(e),
            Err(_) => {
                break Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("client read no bundle data for {STREAM_IDLE_TIMEOUT:?}"),
                ));
            }
        }
    };
    let shutdown_result = writer.shutdown().await;
    // The read half must be gone before waiting on the build task: if the copy
    // failed mid-stream (client vanished) the task is still writing, and only a
    // dropped `rx` turns its next write into `BrokenPipe` instead of an
    // indefinite block on the full duplex buffer.
    drop(rx);
    copy_result.map_err(|e| format!("streaming diag bundle: {e}"))?;

    match build.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(format!("building diag bundle: {e}")),
        Err(e) => return Err(format!("diag bundle task panicked: {e}")),
    }
    shutdown_result.map_err(|e| format!("closing diag stream: {e}"))?;
    Ok(())
}

/// Reads the request body, bounded in size (one byte past the limit shows it is oversized) and in
/// time by `deadline`.
///
/// Takes the reader rather than the channel so tests can supply any `AsyncRead`. Cancelling this
/// future is safe because it owns nothing that must be finalized.
async fn read_request(
    reader: impl tokio::io::AsyncRead,
    deadline: Duration,
) -> Result<DiagBundleRequest, String> {
    let mut buf = Vec::with_capacity(256);
    // Both halves need their own binding, not a chained temporary: `pin!`
    // anchors the reader (so callers owe no `Unpin`), and `read_to_end` borrows
    // the capped reader, which must therefore outlive the future built from it.
    let reader = std::pin::pin!(reader);
    let mut capped = reader.take(MAX_REQUEST_BYTES + 1);
    let read = capped.read_to_end(&mut buf);
    tokio::time::timeout(deadline, read)
        .await
        .map_err(|_| format!("diag request not received within {deadline:?}"))?
        .map_err(|e| format!("reading diag request: {e}"))?;
    if buf.len() as u64 > MAX_REQUEST_BYTES {
        return Err(format!(
            "diag request too large: over {MAX_REQUEST_BYTES} bytes"
        ));
    }
    // An empty body is a valid request for the documented defaults.
    if buf.is_empty() {
        return Ok(DiagBundleRequest::default());
    }
    serde_json_lenient::from_slice(&buf).map_err(|e| format!("parsing diag request: {e}"))
}

/// The per-log tail cap: the daemon default when the request leaves it at 0, otherwise the
/// caller's value clamped to the server ceiling.
///
/// `BundleWriter::add_file_tail` seeks `-(cap as i64)` from the end, so an unclamped `u64` is an
/// unbounded read and, past `i64::MAX`, a nonsense seek.
fn log_tail_cap(req: &DiagBundleRequest) -> u64 {
    match req.log_tail_bytes {
        0 => LOG_TAIL_CAP,
        requested => requested.min(MAX_LOG_TAIL_BYTES),
    }
}

/// Runs every collector into a rootless streaming bundle, finishing with the
/// manifest. Individual collectors fail into the manifest; only a failure of
/// the archive itself aborts.
async fn build_bundle(
    s: &ServerStateHandle,
    req: &DiagBundleRequest,
    tx: tokio::io::DuplexStream,
) -> Result<(), String> {
    let created_at = chrono::Utc::now();
    let started = std::time::Instant::now();
    let state_dir = s
        .minimal_state_dir()
        .await
        .as_utf8_path()
        .as_std_path()
        .to_path_buf();
    // The daemon is always in its own family whatever argv0 says, so it is
    // named to the per-process captures explicitly rather than matched.
    let self_pid = [std::process::id()];
    let mut w = BundleWriter::stream(tx, version::LONG_VERSION);

    collect_step!(w, "meta", meta(&mut w, s));
    collect_step!(w, "logs", logs(&mut w, &state_dir, log_tail_cap(req)));
    collect_step!(
        w,
        "telemetry-spool",
        spool(
            &mut w,
            &spool_dir(&state_dir),
            log_tail_cap(req),
            &diagnostics::redact::exporter_header_values(|n| std::env::var(n).ok())
        )
    );
    // A guest bundle has no other kernel evidence: `console=hvc0` goes to the host's `boot.log`,
    // which is recreated per boot and tail-capped.
    collect_step!(
        w,
        "kmsg",
        diagnostics::kmsg::kmsg_tail(&mut w, "", log_tail_cap(req))
    );
    collect_step!(
        w,
        "state-listing",
        state_listing(&mut w, &state_dir, req.include_state_listing)
    );
    collect_step!(w, "sessions", sessions(&mut w, &state_dir));
    collect_step!(w, "audit", audit(&mut w, &state_dir, log_tail_cap(req)));
    collect_step!(w, "env", env(&mut w));
    // Pure `/proc`, since the microVM rootfs has no `ps`, `lsof`, `ss` or `ip`.
    collect_step!(
        w,
        "proc",
        diagnostics::procs::all_processes(&mut w, "", PROC_MARKERS)
    );
    collect_step!(
        w,
        "proc.hang-triage",
        diagnostics::procs::hang_triage_including(&mut w, "", PROC_MARKERS, &self_pid)
    );
    collect_step!(
        w,
        "proc.sockets",
        diagnostics::procs::open_sockets(&mut w, "", PROC_MARKERS, &self_pid)
    );
    collect_step!(
        w,
        "net.listening",
        diagnostics::net::proc_net_tables(
            &mut w,
            "",
            "listening",
            diagnostics::net::PROC_NET_SOCKET_TABLES
        )
    );
    collect_step!(
        w,
        "net.interfaces",
        diagnostics::net::proc_net_tables(
            &mut w,
            "",
            "interfaces",
            diagnostics::net::PROC_NET_INTERFACE_TABLES
        )
    );
    // `fib_trie` carries the local addresses, so this covers `ip addr` as well as routes.
    collect_step!(
        w,
        "net.routes",
        diagnostics::net::proc_net_tables(
            &mut w,
            "",
            "routes",
            diagnostics::net::PROC_NET_ROUTE_TABLES
        )
    );
    #[cfg(target_os = "linux")]
    collect_step!(w, "net.zone", zone_table(&mut w, s));
    if s.in_microvm().await {
        collect_step!(w, "net.gvproxy", gvproxy_probe(&mut w));
    }
    collect_step!(w, "disk", disk(&mut w, &state_dir));

    // No timeout here: `finish` owns the `async_tar` Builder, whose Drop panics when it has not
    // been finalized, so cancelling this future would abort the task. The pump in
    // `stream_diag_bundle` bounds a stalled client instead, and these writes then fail with
    // `BrokenPipe`.
    w.finish(created_at, started.elapsed())
        .await
        .map_err(|e| format!("{e:#}"))
}

#[derive(Serialize)]
struct Meta {
    version: &'static str,
    long_version: &'static str,
    stdlib_version: &'static str,
    pid: u32,
    uptime_secs: Option<f64>,
    in_microvm: bool,
    state_volume_mounted: bool,
    state_dir: String,
    /// `/proc/version` verbatim. `diagnostics::system_info` has a `kernel` field, but it shells out
    /// to `uname`, which the microVM rootfs does not ship.
    kernel: Option<String>,
    /// The release parsed out of [`Meta::kernel`], for diffing two bundles.
    kernel_release: Option<String>,
    /// `/proc/cmdline`, key-scrubbed by [`scrubbed_cmdline`].
    kernel_cmdline: Option<String>,
}

async fn meta<W: BundleSink>(
    w: &mut BundleWriter<W>,
    s: &ServerStateHandle,
) -> Result<(), anyhow::Error> {
    let uptime = tokio::fs::read_to_string("/proc/uptime").await.ok();
    let kernel = proc_line("/proc/version").await;
    let info = Meta {
        version: version::VERSION,
        long_version: version::LONG_VERSION,
        stdlib_version: stdlib::VERSION,
        pid: std::process::id(),
        uptime_secs: uptime.and_then(|s| s.split_whitespace().next()?.parse().ok()),
        in_microvm: s.in_microvm().await,
        state_volume_mounted: s.state_volume_mounted().await,
        state_dir: s.minimal_state_dir().await.to_string(),
        kernel_release: kernel
            .as_deref()
            .and_then(kernel_release)
            .map(str::to_owned),
        kernel,
        kernel_cmdline: proc_line("/proc/cmdline")
            .await
            .as_deref()
            .map(scrubbed_cmdline),
    };
    let json = serde_json_lenient::to_vec_pretty(&info).context("serializing meta")?;
    // `Keys`, not `None`: `kernel_cmdline` goes through the key-based scrub a process argv gets.
    w.add_bytes("meta.json", &json, Redaction::Keys).await
}

/// A one-line `/proc` file, trimmed, or `None` when it cannot be read (a non-Linux host, a
/// restricted `procfs`).
async fn proc_line(path: &str) -> Option<String> {
    tokio::fs::read_to_string(path)
        .await
        .ok()
        .map(|text| text.trim_end().to_string())
}

/// The release out of a `/proc/version` banner: `6.12.94` from
/// `Linux version 6.12.94 (u@h) (gcc ...) #1 SMP PREEMPT ...`.
///
/// The kernel writes the banner from one format string (`linux_proc_banner`, `"%s version %s ..."`
/// over `utsname()->sysname` and `->release`), so the third token is the release whenever the
/// second is literally `version`. Anything else yields `None`.
fn kernel_release(banner: &str) -> Option<&str> {
    let mut tokens = banner.split_whitespace();
    match (tokens.next(), tokens.next(), tokens.next()) {
        (Some(_sysname), Some("version"), release) => release,
        _ => None,
    }
}

/// The kernel boot line, key-scrubbed as a process argv is.
///
/// minvmd keeps secrets off the guest boot line because `/proc/cmdline` is world-readable in the
/// guest. The bundle leaves the machine, so a secret-shaped boot parameter added later must still
/// not ship verbatim. The fail-closed `key=value`
/// rule costs nothing on a clean line and withholds the tail of a dirty one.
fn scrubbed_cmdline(raw: &str) -> String {
    diagnostics::procs::scrub_flattened(raw)
}

async fn logs<W: BundleSink>(
    w: &mut BundleWriter<W>,
    state_dir: &Path,
    cap: u64,
) -> Result<(), anyhow::Error> {
    let log_dir = state_dir.join("logs");
    // "No log directory" is claimed only on a real NotFound, never on EACCES or an I/O error.
    //
    // `symlink_metadata`, not `metadata`: guest tasks can write this volume, so `logs/` itself may
    // be a symlink. `add_file_tail`'s O_NOFOLLOW refuses a symlinked log file but not a swapped
    // directory, and every `minimald.log.*` under the target would then open legitimately.
    match tokio::fs::symlink_metadata(&log_dir).await {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            w.skip(
                "logs/",
                "no log directory — this daemon has never run detached",
            );
            return Ok(());
        }
        Err(e) => {
            w.skip("logs/", format!("unreadable: {e}"));
            return Ok(());
        }
        Ok(m) if !m.is_dir() => {
            w.skip(
                "logs/",
                "not a directory — refusing to follow it out of the state dir",
            );
            return Ok(());
        }
        Ok(_) => {}
    }
    // Only this daemon's own rotated logs: the state dir can be shared with
    // minvmd (native installs), whose files belong to the host-side collector,
    // not the daemon's self-view.
    let files = diagnostics::newest_rotated(&log_dir, "minimald.log", LOG_FILES_MAX).await;
    if files.is_empty() {
        w.skip("logs/minimald.log*", "no files with this prefix");
        return Ok(());
    }
    for path in files {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let dest = format!("logs/{name}");
        // `add_file_tail` opens O_NOFOLLOW and fstats the descriptor: the in-VM
        // daemon reads a volume guest tasks can write, so a symlink named
        // `minimald.log.*` must not steer an unrelated target into the bundle.
        if let Err(e) = w.add_file_tail(&dest, &path, cap).await {
            w.skip(&dest, format!("unreadable: {e:#}"));
        }
    }
    Ok(())
}

/// The directory of this daemon's spool files: the one its open spool writes to, else a pinned
/// `MINIMAL_OTEL_SPOOL_DIR`, else `<state>/telemetry/spool` ([`mlog::otel::spool_dir_or`]). The
/// host collector reads the variable from its own environment, so a spool pinned through an
/// environment `min bug` does not share is not collected.
fn spool_dir(state_dir: &Path) -> std::path::PathBuf {
    mlog::otel::spool_dir_or(state_dir.join("telemetry").join("spool"))
}

/// The local telemetry spool, [`spool_dir`]`/*.jsonl`: the newest [`LOG_FILES_MAX`] files, each
/// tail-capped like a log. It has the same symlink guards as `logs`, because the directory and its
/// files sit on a volume guest tasks can write.
///
/// On a VM host this is the guest's spool, and `min bug` nests this bundle. Each file is scrubbed
/// of `header_values` plus the header values of the process that wrote it, when it still runs
/// ([`diagnostics::redact::spool_file_header_values`]), and of secret-shaped or header-like
/// attribute values.
async fn spool<W: BundleSink>(
    w: &mut BundleWriter<W>,
    dir: &Path,
    cap: u64,
    header_values: &[String],
) -> Result<(), anyhow::Error> {
    diagnostics::spool::collect(
        w,
        dir,
        cap,
        diagnostics::spool::SpoolKeep::Newest(LOG_FILES_MAX),
        header_values,
        "no spool directory — telemetry never ran here",
    )
    .await
}

/// A content-addressed store entry: `cache/built/<hh>/<hash>` under the state dir. A populated
/// store holds far more than the entry cap, and `cache` sorts ahead of
/// `logs`/`sessions`/`tasks`, so without pruning the cap is spent inside the store. Each entry is
/// listed as one line and its contents are not walked.
fn is_content_store_entry(rel: &Path) -> bool {
    let mut components = rel.components().map(|c| c.as_os_str());
    matches!(
        (
            components.next(),
            components.next(),
            components.next(),
            components.next(),
            components.next(),
        ),
        (Some(cache), Some(built), Some(_), Some(_), None)
            if cache == "cache" && built == "built"
    )
}

async fn state_listing<W: BundleSink>(
    w: &mut BundleWriter<W>,
    state_dir: &Path,
    include: bool,
) -> Result<(), anyhow::Error> {
    if !include {
        w.skip("state-listing.txt", "not requested");
        return Ok(());
    }
    // Up to 100k synchronous fs ops — keep them off the RPC-serving runtime,
    // so a wedged filesystem strands a blocking thread and not the worker whose
    // collect_step! timeout is the failsafe.
    let dir = state_dir.to_path_buf();
    let listing = crate::traced::spawn_blocking(move || {
        diagnostics::listing_pruned(&dir, LISTING_MAX_ENTRIES, is_content_store_entry)
    })
    .await
    .context("listing worker")?
    .context("listing state dir")?;
    if listing.truncated {
        w.skip(
            "state-listing.txt (tail)",
            format!("listing cap of {LISTING_MAX_ENTRIES} entries reached"),
        );
    }
    w.add_bytes(
        "state-listing.txt",
        listing.text.as_bytes(),
        Redaction::ListingOnly,
    )
    .await
}

async fn sessions<W: BundleSink>(
    w: &mut BundleWriter<W>,
    state_dir: &Path,
) -> Result<(), anyhow::Error> {
    let sessions_dir = state_dir.join("sessions");
    // The index maps short directory names to session UUIDs — no user data, so
    // it travels verbatim.
    match read_session_file(&sessions_dir.join("index.json")).await {
        Ok(Some(bytes)) => {
            w.add_bytes("sessions/index.json", &bytes, Redaction::None)
                .await?
        }
        // A missing index doesn't mean we can skip the walk: orphan session
        // records may still exist (e.g., an interrupted write), so note the
        // missing file and continue to the directory enumeration.
        Ok(None) => w.skip("sessions/index.json", "not present"),
        // An unreadable index is not a reason to withhold the records it
        // indexes, so this notes the omission and carries on.
        Err(e) => w.skip("sessions/index.json", format!("unreadable: {e:#}")),
    }
    // Enumeration failing is a fact about the bundle, not an empty directory:
    // a `sessions/` that denies listing (execute without read) still answers
    // an open of `index.json` by name, so silently returning here would ship
    // the index with every record missing and nothing saying why.
    let mut entries = match tokio::fs::read_dir(&sessions_dir).await {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            w.skip(
                "sessions/*/record.json",
                format!("session directory could not be listed: {e}"),
            );
            return Ok(());
        }
    };
    loop {
        let entry = match entries.next_entry().await {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            // Same contract mid-walk: the records already collected stand, and
            // the ones that will now never be reached are accounted for.
            Err(e) => {
                w.skip(
                    "sessions/*/record.json (remainder)",
                    format!("listing stopped early: {e}"),
                );
                break;
            }
        };
        let short = entry.file_name().to_string_lossy().into_owned();
        // `file_type` here is the dirent's own — a symlink reports as a
        // symlink, never as the directory it points at.
        match entry.file_type().await {
            Ok(t) if t.is_dir() => {}
            // `index.json` and anything else that is not a session directory.
            Ok(_) => continue,
            Err(e) => {
                w.skip(format!("sessions/{short}/"), format!("unstattable: {e}"));
                continue;
            }
        }
        // An event's `data` can carry user data, such as a box name, an exit reason or an exec's
        // argv. Each line is redacted like the record, its argv is masked like a process's, its
        // other strings are scrubbed like a log line, and the file is tail-capped like a log. An
        // absent file is a box created before events were written.
        let events = format!("sessions/{short}/{}", boxes::events::EVENTS_FILE);
        match read_events_tail(&entry.path().join(boxes::events::EVENTS_FILE)).await {
            Ok(Some((bytes, capped))) => {
                let (lines, scrubbed) = redact_event_lines(&bytes);
                let redaction = match (capped, scrubbed) {
                    (true, true) => Redaction::TailCappedScrubbed,
                    (true, false) => Redaction::TailCapped,
                    (false, true) => Redaction::Scrubbed,
                    (false, false) => Redaction::Keys,
                };
                w.add_bytes(&events, &lines, redaction).await?;
            }
            Ok(None) => {}
            Err(e) => w.skip(events, format!("unreadable: {e:#}")),
        }
        // A genuinely missing record is silent, but a read failure or a withheld unparseable
        // record leaves a manifest note.
        let raw = match read_session_file(&entry.path().join("record.json")).await {
            Ok(Some(raw)) => raw,
            Ok(None) => continue,
            Err(e) => {
                w.skip(
                    format!("sessions/{short}/record.json"),
                    format!("unreadable: {e:#}"),
                );
                continue;
            }
        };
        // Records can hold user env-var values (loadout vars); mask
        // secret-shaped content before it leaves the machine.
        match serde_json_lenient::from_slice::<serde_json_lenient::Value>(&raw) {
            Ok(mut value) => {
                redact_json(&mut value);
                let json =
                    serde_json_lenient::to_vec_pretty(&value).context("serializing record")?;
                w.add_bytes(
                    &format!("sessions/{short}/record.json.redacted"),
                    &json,
                    Redaction::Keys,
                )
                .await?;
            }
            // Withheld: it cannot be redacted safely, so it does not travel.
            Err(e) => w.skip(
                format!("sessions/{short}/record.json"),
                format!("does not parse as JSON, cannot redact safely: {e}"),
            ),
        }
    }
    Ok(())
}

/// The local decision log's tail: one line per dynamic ingress decision this daemon made. Its
/// absence is a fresh daemon that has decided nothing, and any other failure is a skipped entry.
/// `add_file_tail` opens `O_NOFOLLOW`, so on the guest-writable state volume a `decisions.log`
/// swapped for a link is refused at open.
///
/// The one kept rotated generation travels too, under the same cap, because right after a
/// rotation the live file holds only the newest record.
async fn audit<W: BundleSink>(
    w: &mut BundleWriter<W>,
    state_dir: &Path,
    cap: u64,
) -> Result<(), anyhow::Error> {
    for (relative, path, absent) in [
        (
            crate::audit::LOG_RELATIVE,
            crate::audit::log_path(state_dir),
            "not present — this daemon has recorded no decisions yet",
        ),
        (
            crate::audit::ROTATED_RELATIVE,
            crate::audit::rotated_path(state_dir),
            "not present — the decision log has not rotated yet",
        ),
    ] {
        match w.add_file_tail(relative, &path, cap).await {
            Ok(()) => {}
            Err(e) if io_kind(&e) == Some(std::io::ErrorKind::NotFound) => {
                w.skip(relative, absent);
            }
            Err(e) => {
                w.skip(relative, format!("unreadable: {e:#}"));
            }
        }
    }
    Ok(())
}

/// Reads one session JSON file whole, bounded by [`MAX_SESSION_FILE_BYTES`]
/// and without following a symlink. `Ok(None)` means genuinely absent;
/// everything else — over the cap, a symlink, a directory, an I/O error — is an
/// `Err` the caller turns into a manifest note.
///
/// A record has to arrive complete to be parsed and redacted, so it cannot be tail-capped. The cap
/// is therefore a refusal rather than a truncation, and an oversized file costs a skipped entry.
async fn read_session_file(path: &Path) -> Result<Option<Vec<u8>>, anyhow::Error> {
    let (file, _meta) = match diagnostics::open_regular_nofollow(path).await {
        Ok(open) => open,
        Err(e) if io_kind(&e) == Some(std::io::ErrorKind::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    // One byte past the cap: enough to know it was exceeded, and the read
    // never allocates more than that whatever the file claims to be.
    let mut bytes = Vec::new();
    file.take(MAX_SESSION_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_SESSION_FILE_BYTES,
        "over the {MAX_SESSION_FILE_BYTES}-byte session-file cap"
    );
    Ok(Some(bytes))
}

/// The line a bundle carries in place of an events line that does not
/// decode as JSON. Such a line cannot be redacted, so it does not travel.
const WITHHELD_EVENT_LINE: &str = "\"<withheld: event line is not JSON>\"";

/// Reads the last [`MAX_SESSION_FILE_BYTES`] of a box's events file without
/// following a symlink. The bool is true when the file was over the cap. A
/// capped read starts mid-line, so the bytes up to the first newline go.
/// `Ok(None)` means the file is absent.
async fn read_events_tail(path: &Path) -> Result<Option<(Vec<u8>, bool)>, anyhow::Error> {
    use tokio::io::AsyncSeekExt as _;

    let (mut file, meta) = match diagnostics::open_regular_nofollow(path).await {
        Ok(open) => open,
        Err(e) if io_kind(&e) == Some(std::io::ErrorKind::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let capped = meta.len() > MAX_SESSION_FILE_BYTES;
    if capped {
        file.seek(std::io::SeekFrom::End(-(MAX_SESSION_FILE_BYTES as i64)))
            .await
            .with_context(|| format!("seeking {}", path.display()))?;
    }
    // Bound the read at the reader: the daemon can append between the stat
    // and the read.
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_SESSION_FILE_BYTES)
        .read_to_end(&mut bytes)
        .await
        .with_context(|| format!("reading {}", path.display()))?;
    if capped {
        let start = bytes
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |at| at + 1);
        bytes.drain(..start);
    }
    Ok(Some((bytes, capped)))
}

/// Redacts each line of a box's events file as [`redact_json`] redacts a
/// record, scrubs its strings with [`scrub_event_strings`], and writes each
/// back as one line. A line that does not decode is replaced by
/// [`WITHHELD_EVENT_LINE`]. Blank lines go. The bool is true when the scrub
/// changed a string, which the manifest records.
fn redact_event_lines(bytes: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(bytes.len());
    let mut scrubbed = false;
    for line in bytes.split(|b| *b == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        match serde_json_lenient::from_slice::<serde_json_lenient::Value>(line) {
            Ok(mut value) => {
                redact_json(&mut value);
                scrubbed |= scrub_event_strings(&mut value);
                match serde_json_lenient::to_vec(&value) {
                    Ok(json) => out.extend_from_slice(&json),
                    Err(_) => out.extend_from_slice(WITHHELD_EVENT_LINE.as_bytes()),
                }
            }
            Err(_) => out.extend_from_slice(WITHHELD_EVENT_LINE.as_bytes()),
        }
        out.push(b'\n');
    }
    (out, scrubbed)
}

/// Masks the strings of an event for a bundle, and says whether any changed. Key names do not find
/// a credential inside a value: an exec event's `argv` is a list of strings the client sent, and
/// an argument can be a secret of any shape.
///
/// A list whose items are all strings is an argv, and is masked by [`mask_argv`], the rule the
/// process table of a bundle uses too: the command, flag names, `--` and a few small values are
/// kept, and every other element becomes a placeholder of its length. Any other string is free
/// text and is scrubbed as a log line is ([`scrub_secrets`]). A list that holds anything but
/// strings is no argv, and each of its items is scrubbed as a value of its own kind.
fn scrub_event_strings(value: &mut serde_json_lenient::Value) -> bool {
    use serde_json_lenient::Value;
    use std::borrow::Cow;
    match value {
        Value::String(text) => match scrub_secrets(text) {
            Cow::Owned(clean) => {
                *text = clean;
                true
            }
            Cow::Borrowed(_) => false,
        },
        Value::Array(items) if !items.is_empty() && items.iter().all(Value::is_string) => {
            let masked: Vec<Option<String>> = {
                let argv: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
                mask_argv(&argv)
                    .into_iter()
                    .map(|element| match element {
                        Cow::Owned(masked) => Some(masked),
                        Cow::Borrowed(_) => None,
                    })
                    .collect()
            };
            let mut changed = false;
            for (item, masked) in items.iter_mut().zip(masked) {
                if let Some(masked) = masked {
                    *item = Value::String(masked);
                    changed = true;
                }
            }
            changed
        }
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |acc, item| scrub_event_strings(item) | acc),
        Value::Object(map) => {
            let mut changed = false;
            for (_, child) in map.iter_mut() {
                changed |= scrub_event_strings(child);
            }
            changed
        }
        _ => false,
    }
}

/// The `io::ErrorKind` behind an [`anyhow::Error`], if one is in its chain.
/// The `diagnostics` helpers attach context, so the kind is a source rather
/// than the error itself.
fn io_kind(e: &anyhow::Error) -> Option<std::io::ErrorKind> {
    e.chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind)
}

/// The daemon's own environment, values masked by [`is_env_value_allowlisted`].
async fn env<W: BundleSink>(w: &mut BundleWriter<W>) -> Result<(), anyhow::Error> {
    let env = masked_process_env(is_env_value_allowlisted);
    let json = serde_json_lenient::to_vec_pretty(&env).context("serializing env")?;
    w.add_bytes("env.json", &json, Redaction::Keys).await
}

#[derive(Serialize)]
struct GvproxyProbe {
    endpoint: String,
    connect: String,
    http_head: Option<String>,
}

/// Reachability of the gvproxy management endpoint from inside the VM — the
/// single NAT hop every guest egress depends on.
async fn gvproxy_probe<W: BundleSink>(w: &mut BundleWriter<W>) -> Result<(), anyhow::Error> {
    let (host, port) = GVPROXY_MGMT;
    let endpoint = format!("{host}:{port}");
    let probe = match tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect((host, port)),
    )
    .await
    {
        Ok(Ok(mut stream)) => {
            let http_head = async {
                stream.write_all(b"GET / HTTP/1.0\r\n\r\n").await.ok()?;
                let mut head = vec![0u8; 1024];
                let n = stream.read(&mut head).await.ok()?;
                Some(String::from_utf8_lossy(&head[..n]).into_owned())
            };
            let http_head = tokio::time::timeout(Duration::from_secs(2), http_head)
                .await
                .ok()
                .flatten();
            GvproxyProbe {
                endpoint,
                connect: "ok".to_string(),
                http_head,
            }
        }
        Ok(Err(e)) => GvproxyProbe {
            endpoint,
            connect: e.to_string(),
            http_head: None,
        },
        Err(_) => GvproxyProbe {
            endpoint,
            connect: "timed out after 2s".to_string(),
            http_head: None,
        },
    };
    let json = serde_json_lenient::to_vec_pretty(&probe).context("serializing gvproxy probe")?;
    w.add_bytes("net/gvproxy.json", &json, Redaction::None)
        .await
}

/// The box-zone table ([`crate::net::dns::HostnameRegistry::zone_table`]):
/// every live `*.min.internal` name, the A address it answers at on the host (`null` when the name
/// is held at an address the host may not be told), and the session that owns it. It reads the
/// shared registry the answerer and the routing proxies serve, so a dump and a lookup cannot
/// disagree.
///
/// The node's own addresses are passed empty (see [`crate::net::dns::is_host_answerable`]).
#[cfg(target_os = "linux")]
async fn zone_table<W: BundleSink>(
    w: &mut BundleWriter<W>,
    s: &ServerStateHandle,
) -> Result<(), anyhow::Error> {
    let hostnames = s.sessions_manager().await.hostnames();
    // Poison recovery matches the answerer's and the proxies' reads of the
    // same lock: silently reporting nothing would hide every live box.
    let rows = match hostnames.read() {
        Ok(registry) => registry.zone_table(&[]),
        Err(poisoned) => poisoned.into_inner().zone_table(&[]),
    };
    let json =
        serde_json_lenient::to_vec_pretty(&rows).context("serializing the box-zone table")?;
    w.add_bytes("net/zone.json", &json, Redaction::None).await
}

#[derive(Serialize)]
struct Filesystem {
    path: String,
    total_bytes: Option<u64>,
    free_bytes: Option<u64>,
}

#[derive(Serialize)]
struct Disk {
    filesystems: Vec<Filesystem>,
    mounts: String,
}

async fn disk<W: BundleSink>(
    w: &mut BundleWriter<W>,
    state_dir: &Path,
) -> Result<(), anyhow::Error> {
    let info = Disk {
        filesystems: [state_dir, Path::new("/")]
            .into_iter()
            .map(|path| {
                let usage = diagnostics::disk_usage(path);
                Filesystem {
                    path: path.display().to_string(),
                    total_bytes: usage.map(|u| u.total_bytes),
                    free_bytes: usage.map(|u| u.free_bytes),
                }
            })
            .collect(),
        mounts: tokio::fs::read_to_string("/proc/mounts")
            .await
            .unwrap_or_else(|e| format!("<unreadable: {e}>")),
    };
    let json = serde_json_lenient::to_vec_pretty(&info).context("serializing disk info")?;
    w.add_bytes("disk.json", &json, Redaction::None).await
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use minimald_rpc::DIAG_BUNDLE_SUBSYSTEM;
    use russh::ChannelMsg;

    use super::*;
    use crate::test_harness::TestServer;

    /// Drains a diag-bundle channel, returning the payload and the extended data (stream 1)
    /// separately.
    async fn drain(mut channel: russh::Channel<russh::client::Msg>) -> (Vec<u8>, String) {
        let mut payload = Vec::new();
        let mut stderr = Vec::new();
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => payload.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext: 1 } => stderr.extend_from_slice(&data),
                _ => {}
            }
        }
        (payload, String::from_utf8_lossy(&stderr).into_owned())
    }

    async fn request_bundle(server: &TestServer, body: &[u8]) -> (Vec<u8>, String) {
        let mut client = server.connect().await;
        let channel = client.open_subsystem(DIAG_BUNDLE_SUBSYSTEM, &[]).await;
        channel.data(body).await.unwrap();
        channel.eof().await.unwrap();
        drain(channel).await
    }

    async fn fetch_bundle(server: &TestServer) -> BTreeMap<String, Vec<u8>> {
        let body = serde_json_lenient::to_vec(&DiagBundleRequest::default()).unwrap();
        let (payload, stderr) = request_bundle(server, &body).await;
        assert!(!payload.is_empty(), "no bundle streamed; stderr: {stderr}");

        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&payload[..]);
        let out = tempfile::TempDir::new().unwrap();
        async_tar::Archive::new(decoder)
            .unpack(out.path().to_path_buf())
            .await
            .unwrap();

        let mut files = BTreeMap::new();
        collect_files(out.path(), out.path(), &mut files);
        files
    }

    fn collect_files(base: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_files(base, &path, files);
            } else {
                let rel = path.strip_prefix(base).unwrap().to_string_lossy().into();
                files.insert(rel, std::fs::read(&path).unwrap());
            }
        }
    }

    fn manifest(files: &BTreeMap<String, Vec<u8>>) -> serde_json_lenient::Value {
        serde_json_lenient::from_slice(&files["manifest.json"]).expect("manifest is valid JSON")
    }

    #[tokio::test]
    async fn diag_bundle_streams_meta_and_manifest() {
        let server = TestServer::new().await;
        let files = fetch_bundle(&server).await;

        let meta: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["meta.json"]).unwrap();
        assert_eq!(meta["version"], version::VERSION);
        assert_eq!(meta["in_microvm"], false);
        assert_eq!(meta["pid"], std::process::id());

        let manifest = manifest(&files);
        assert_eq!(manifest["schema_version"], 1);
        assert_eq!(manifest["version"], version::LONG_VERSION);
        assert!(
            manifest["errors"].as_array().unwrap().is_empty(),
            "healthy test server should collect cleanly, got: {}",
            manifest["errors"]
        );
        let collected: Vec<&str> = manifest["collected"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert!(collected.contains(&"meta.json"), "{collected:?}");

        for entry in [
            "state-listing.txt",
            "proc.txt",
            "net/listening.txt",
            "disk.json",
            "env.json",
        ] {
            assert!(
                files.contains_key(entry),
                "missing {entry}: {:?}",
                files.keys()
            );
        }
        assert!(!files.contains_key("net/gvproxy.json"));
    }

    #[tokio::test]
    async fn diag_bundle_carries_the_telemetry_spool() {
        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let spool = state_dir
            .as_utf8_path()
            .as_std_path()
            .join("telemetry")
            .join("spool");
        std::fs::create_dir_all(&spool).unwrap();
        std::fs::write(
            spool.join("minimald-1-1700000000000.jsonl"),
            b"{\"resourceSpans\":[{\"scopeSpans\":[{\"spans\":[{\"name\":\"rpc\"}]}]}]}\n",
        )
        .unwrap();
        std::fs::write(spool.join("notes.txt"), b"not a spool file").unwrap();

        let files = fetch_bundle(&server).await;
        let entry = "telemetry/spool/minimald-1-1700000000000.jsonl";
        let body = files
            .get(entry)
            .unwrap_or_else(|| panic!("missing {entry}: {:?}", files.keys()));
        assert!(
            std::str::from_utf8(body).unwrap().contains("resourceSpans"),
            "the spool record travels"
        );
        assert!(
            !files.contains_key("telemetry/spool/notes.txt"),
            "only *.jsonl spool files travel"
        );
        let manifest = manifest(&files);
        assert!(
            manifest["errors"].as_array().unwrap().is_empty(),
            "{}",
            manifest["errors"]
        );
    }

    /// A spool pinned outside the state directory (`MINIMAL_OTEL_SPOOL_DIR`) is bundled, and an
    /// attribute with a header-like name is scrubbed even when the producer's environment is gone.
    #[tokio::test]
    async fn a_pinned_spool_dir_is_bundled() {
        let tmp = tempfile::TempDir::new().unwrap();
        let pinned = tmp.path().join("pinned-spool");
        std::fs::create_dir_all(&pinned).unwrap();
        std::fs::write(
            pinned.join("minimald-1-1700000000000.jsonl"),
            concat!(
                r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"rpc","attributes":["#,
                r#"{"key":"http.request.header.x-honeycomb-team","value":{"stringValue":"daemonONLYkey1"}},"#,
                r#"{"key":"rpc.method","value":{"stringValue":"exec"}}]}]}]}]}"#,
                "\n"
            ),
        )
        .unwrap();
        let out = tmp.path().join("bundle.tar.zst");
        let mut w = BundleWriter::create(&out, "root", "test").await.unwrap();
        spool(&mut w, &pinned, 1 << 20, &[]).await.unwrap();
        w.finish(chrono::Utc::now(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let bytes = std::fs::read(&out).unwrap();
        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&bytes[..]);
        let unpacked = tmp.path().join("unpacked");
        async_tar::Archive::new(decoder)
            .unpack(unpacked.clone())
            .await
            .unwrap();
        let mut files = BTreeMap::new();
        collect_files(&unpacked, &unpacked, &mut files);
        let body = files
            .iter()
            .find(|(k, _)| k.ends_with("telemetry/spool/minimald-1-1700000000000.jsonl"))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_else(|| panic!("the pinned spool is not bundled: {:?}", files.keys()));
        assert!(body.contains("\"exec\""), "the record travels: {body}");
        assert!(
            !body.contains("daemonONLYkey1"),
            "header-like value: {body}"
        );
    }

    /// A configured exporter header value and a secret-shaped attribute never reach the bundle.
    #[tokio::test]
    async fn a_daemon_bundle_never_carries_a_header_value_or_a_secret_attribute() {
        let tmp = tempfile::TempDir::new().unwrap();
        let spool_dir = tmp.path().join("telemetry").join("spool");
        std::fs::create_dir_all(&spool_dir).unwrap();
        std::fs::write(
            spool_dir.join("minimald-1-1700000000000.jsonl"),
            concat!(
                r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"rpc","attributes":["#,
                r#"{"key":"note","value":{"stringValue":"Bearer%20s3cr3tTOKEN99"}},"#,
                r#"{"key":"upstream.password","value":{"stringValue":"opensesame"}},"#,
                r#"{"key":"rpc.method","value":{"stringValue":"exec"}}]}]}]}]}"#,
                "\n"
            ),
        )
        .unwrap();
        let headers = diagnostics::redact::exporter_header_values(|n| {
            (n == "OTEL_EXPORTER_OTLP_HEADERS")
                .then(|| "authorization=Bearer%20s3cr3tTOKEN99".to_owned())
        });
        let out = tmp.path().join("bundle.tar.zst");
        let mut w = BundleWriter::create(&out, "root", "test").await.unwrap();
        spool(&mut w, &spool_dir, 1 << 20, &headers).await.unwrap();
        w.finish(chrono::Utc::now(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let bytes = std::fs::read(&out).unwrap();
        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&bytes[..]);
        let unpacked = tmp.path().join("unpacked");
        async_tar::Archive::new(decoder)
            .unpack(unpacked.clone())
            .await
            .unwrap();
        let mut files = BTreeMap::new();
        collect_files(&unpacked, &unpacked, &mut files);
        let body = files
            .iter()
            .find(|(k, _)| k.ends_with("telemetry/spool/minimald-1-1700000000000.jsonl"))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_else(|| panic!("no spool file: {:?}", files.keys()));
        assert!(body.contains("\"exec\""), "the record travels: {body}");
        for (path, bytes) in &files {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("s3cr3tTOKEN99"), "header value in {path}");
            assert!(!text.contains("opensesame"), "secret attribute in {path}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn diag_bundle_carries_the_box_zone_table() {
        use boxes::SessionId;

        let server = TestServer::new().await;
        server
            .state
            .sessions_manager()
            .await
            .hostnames()
            .write()
            .expect("registry lock")
            .register_host_net(SessionId::nil(), "web");

        let files = fetch_bundle(&server).await;
        let zone: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["net/zone.json"]).expect("zone table is JSON");
        let web = zone
            .as_array()
            .expect("the zone table is a row per name")
            .iter()
            .find(|row| row["name"].as_str() == Some("web.min.internal"))
            .expect("a registered box has a row");
        assert_eq!(web["address"].as_str(), Some("127.0.0.1"));
        assert_eq!(web["owner"].as_str(), Some("web"));

        assert!(
            zone.as_array()
                .unwrap()
                .iter()
                .all(|row| row["name"].as_str() != Some("ghost.min.internal")),
            "an unheld name has no row"
        );
    }

    #[tokio::test]
    async fn diag_bundle_captures_the_incident_trio_and_env() {
        let server = TestServer::new().await;
        // Keep a live connection so the daemon's own socket fds are open while
        // the bundle is collected.
        let _client = server.connect().await;
        let files = fetch_bundle(&server).await;
        let pid = std::process::id();

        let routes = String::from_utf8_lossy(&files["net/routes.txt"]).into_owned();
        assert!(routes.contains("/proc/net/route"), "{routes}");
        assert!(
            routes.contains("/proc/net/fib_trie"),
            "addresses ride along with routes: {routes}"
        );

        let stack = files
            .get(&format!("proc/{pid}.stack.txt"))
            .expect("the daemon hang-triages itself whatever its argv0 says");
        let stack = String::from_utf8_lossy(stack);
        assert!(stack.contains("=== wchan ==="), "{stack}");
        assert!(stack.contains("=== fds ==="), "{stack}");

        let sockets = String::from_utf8_lossy(&files["proc/sockets.txt"]).into_owned();
        let joined: Vec<&str> = sockets
            .lines()
            .skip(1)
            .filter(|line| line.starts_with(&format!("{pid}\t")))
            .collect();
        assert!(!joined.is_empty(), "no fds for our own pid: {sockets}");
        assert!(
            joined
                .iter()
                .any(|line| line.split('\t').nth(3) == Some("unix")),
            "the in-process ssh transport is a unix socket and must resolve \
             against /proc/net/unix: {joined:?}"
        );

        let env: BTreeMap<String, String> =
            serde_json_lenient::from_slice(&files["env.json"]).unwrap();
        assert!(!env.is_empty());
        for (name, value) in &env {
            assert!(
                is_env_value_allowlisted(name) || value.starts_with("<redacted:len="),
                "{name} must be masked, got: {value}"
            );
        }
    }

    /// The guest kernel's identity travels in `meta.json` from `/proc` alone, because the microVM
    /// rootfs has no `uname`.
    #[tokio::test]
    async fn meta_carries_the_guest_kernel_identity() {
        let server = TestServer::new().await;
        let files = fetch_bundle(&server).await;
        let meta: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["meta.json"]).unwrap();

        let banner = meta["kernel"].as_str().expect("/proc/version is readable");
        assert!(
            banner.contains("version"),
            "the raw banner travels: {banner}"
        );
        let release = meta["kernel_release"]
            .as_str()
            .expect("a banner yields a release");
        assert!(
            banner.contains(release),
            "the parsed release must come out of the banner beside it: {banner}"
        );
        assert!(
            meta["kernel_cmdline"].is_string(),
            "the boot line rides along: {}",
            meta["kernel_cmdline"]
        );
    }

    #[test]
    fn kernel_release_reads_the_proc_version_banner() {
        assert_eq!(
            kernel_release(
                "Linux version 6.12.43 (nix@builder) (gcc (GCC) 14.2.1) #1 SMP Thu Jul 3 00:00:00 UTC 2026"
            ),
            Some("6.12.43")
        );
        assert_eq!(
            kernel_release("Linux version 6.12.94 (u@h) (clang 19.1.0) #1 SMP PREEMPT_DYNAMIC"),
            Some("6.12.94")
        );
        assert_eq!(kernel_release(""), None);
        assert_eq!(kernel_release("Linux 6.12.94"), None);
    }

    #[test]
    fn kernel_cmdline_is_scrubbed_before_it_travels() {
        assert_eq!(
            scrubbed_cmdline("console=hvc0 RUST_LOG=info,russh=debug,minimald=debug"),
            "console=hvc0 RUST_LOG=info,russh=debug,minimald=debug"
        );
        let scrubbed = scrubbed_cmdline("console=hvc0 boot_token=s3cr3t quiet");
        assert!(!scrubbed.contains("s3cr3t"), "got: {scrubbed}");
        assert!(scrubbed.starts_with("console=hvc0"), "got: {scrubbed}");
    }

    /// `/dev/kmsg` is absent in a container and root-only on many hosts, so the ring buffer is
    /// either in the bundle or explained in the manifest.
    #[tokio::test]
    async fn kernel_ring_buffer_is_collected_or_explained() {
        let server = TestServer::new().await;
        let files = fetch_bundle(&server).await;
        let manifest = manifest(&files);

        let recorded = format!("{}{}", manifest["collected"], manifest["skipped"]);
        assert!(
            recorded.contains("logs/kmsg.txt"),
            "the ring buffer is present or accounted for: {recorded}"
        );
        assert_eq!(
            files.contains_key("logs/kmsg.txt"),
            manifest["collected"].to_string().contains("logs/kmsg.txt"),
            "the manifest and the archive must agree on whether it is there"
        );
    }

    #[test]
    fn env_allowlist_masks_secret_shaped_names() {
        for name in ["RUST_LOG", "MINIMALD_DETACHED", "MINIMAL_STATE_DIR", "HOME"] {
            assert!(is_env_value_allowlisted(name), "{name} should be allowed");
        }
        for name in [
            "MINIMALD_TOKEN",
            "MINIMALD_API_KEY",
            "MINIMAL_AUTH_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "LANG",
        ] {
            assert!(!is_env_value_allowlisted(name), "{name} must not be");
        }
    }

    /// Exporter settings match the project prefix, but their values can carry a collector's
    /// credentials.
    #[test]
    fn telemetry_exporter_settings_are_reported_by_name_only() {
        for name in [
            "MINIMAL_OTEL_EXPORTER_OTLP_ENDPOINT",
            "MINIMAL_OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "MINIMAL_OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
            "MINIMAL_OTEL_EXPORTER_OTLP_HEADERS",
            "MINIMAL_OTEL_EXPORTER_OTLP_TRACES_HEADERS",
            "OTEL_EXPORTER_OTLP_HEADERS",
            "OTEL_EXPORTER_OTLP_ENDPOINT",
            "MINIMALD_SOMETHING_HEADERS",
        ] {
            assert!(!is_env_value_allowlisted(name), "{name} must not be");
        }
        for name in [
            "MINIMAL_TELEMETRY",
            "MINIMAL_OTEL_SPOOL",
            "MINIMAL_OTEL_FILTER",
        ] {
            assert!(is_env_value_allowlisted(name), "{name} should be allowed");
        }
    }

    #[tokio::test]
    async fn diag_bundle_logs_exclude_other_daemons_files() {
        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let log_dir = state_dir.as_utf8_path().as_std_path().join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        // minvmd shares the state dir on native installs; its logs must not
        // crowd out the daemon's own.
        for name in [
            "minimald.log.2026-07-14",
            "minimald.log.2026-07-15",
            "minvmd.log.2026-07-01",
            "minvmd.log.2026-07-02",
            "minvmd.log.2026-07-03",
            "minvmd.log.2026-07-04",
            "minvmd.log.2026-07-05",
        ] {
            std::fs::write(log_dir.join(name), name).unwrap();
        }

        let files = fetch_bundle(&server).await;
        assert!(files.contains_key("logs/minimald.log.2026-07-15"));
        assert!(files.contains_key("logs/minimald.log.2026-07-14"));
        assert!(
            !files.keys().any(|k| k.starts_with("logs/minvmd")),
            "minvmd logs belong to the host-side collector, got: {:?}",
            files.keys().collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn diag_bundle_refuses_symlinked_logs() {
        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let log_dir = state_dir.as_utf8_path().as_std_path().join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        let secret = log_dir.join("secret.key");
        std::fs::write(&secret, "private key material").unwrap();
        std::os::unix::fs::symlink(&secret, log_dir.join("minimald.log.evil")).unwrap();

        let files = fetch_bundle(&server).await;
        assert!(
            !files.contains_key("logs/minimald.log.evil"),
            "symlinked log must not travel: {:?}",
            files.keys().collect::<Vec<_>>()
        );
        let skipped = manifest(&files)["skipped"].to_string();
        assert!(
            skipped.contains("minimald.log.evil"),
            "the refusal is recorded, not silent: {skipped}"
        );
    }

    #[tokio::test]
    async fn diag_bundle_redacts_session_records() {
        let server = TestServer::new().await;
        {
            let mut client = server.connect().await;
            crate::test_harness::create_configured_session(&mut client, "diag-test", "/tmp").await;
        }
        let files = fetch_bundle(&server).await;

        assert!(files.contains_key("sessions/index.json"));
        let record = files
            .iter()
            .find(|(path, _)| path.ends_with("record.json.redacted"))
            .map(|(_, contents)| contents)
            .expect("a redacted session record should be bundled");
        let value: serde_json_lenient::Value = serde_json_lenient::from_slice(record).unwrap();
        assert_eq!(value["name"], "diag-test", "non-secret fields survive");
    }

    #[tokio::test]
    async fn diag_bundle_copies_box_events() {
        let server = TestServer::new().await;
        {
            let mut client = server.connect().await;
            crate::test_harness::create_configured_session(&mut client, "diag-events", "/tmp")
                .await;
        }
        let files = fetch_bundle(&server).await;

        let events = files
            .iter()
            .find(|(path, _)| path.ends_with(boxes::events::EVENTS_FILE))
            .map(|(_, contents)| contents)
            .expect("the box's events file should be bundled");
        let first = events.split(|b| *b == b'\n').next().unwrap();
        let event: boxes::events::BoxEvent = serde_json_lenient::from_slice(first).unwrap();
        assert_eq!(event.kind, boxes::events::BoxEventType::Created);
    }

    #[tokio::test]
    async fn diag_bundle_redacts_box_events_data() {
        use std::io::Write as _;

        let server = TestServer::new().await;
        {
            let mut client = server.connect().await;
            crate::test_harness::create_configured_session(&mut client, "diag-redact", "/tmp")
                .await;
        }
        let state_dir = server.state.minimal_state_dir().await;
        let sessions_dir = state_dir.as_utf8_path().as_std_path().join("sessions");
        let events_path = std::fs::read_dir(&sessions_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path().join(boxes::events::EVENTS_FILE))
            .find(|path| path.exists())
            .expect("the box should have an events file");
        let created = std::fs::read(&events_path).unwrap();
        let mut event: boxes::events::BoxEvent =
            serde_json_lenient::from_slice(created.split(|b| *b == b'\n').next().unwrap()).unwrap();
        event.kind = boxes::events::BoxEventType::Renamed;
        event.data.insert(
            "auth_token".to_owned(),
            serde_json_lenient::Value::String("hunter2-in-event-data".to_owned()),
        );
        event.data.insert(
            "new_name".to_owned(),
            serde_json_lenient::Value::from("kept-name"),
        );
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&events_path)
            .unwrap();
        file.write_all(&event.to_line().unwrap()).unwrap();
        file.write_all(b"not json hunter2-in-a-bad-line\n").unwrap();
        drop(file);

        let files = fetch_bundle(&server).await;
        let bundled = files
            .iter()
            .find(|(path, _)| path.ends_with(boxes::events::EVENTS_FILE))
            .map(|(_, contents)| String::from_utf8(contents.clone()).unwrap())
            .expect("the box's events file should be bundled");
        assert!(
            !bundled.contains("hunter2"),
            "a redacted value travels: {bundled}"
        );
        let lines: Vec<&str> = bundled.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "one bundled line per events line: {bundled}"
        );
        let renamed: serde_json_lenient::Value = serde_json_lenient::from_str(lines[1]).unwrap();
        assert_eq!(renamed["type"], "renamed");
        assert_eq!(renamed["data"]["new_name"], "kept-name");
        assert_eq!(lines[2], WITHHELD_EVENT_LINE);
    }

    #[tokio::test]
    async fn diag_bundle_scrubs_exec_argv_in_box_events() {
        use std::io::Write as _;

        let server = TestServer::new().await;
        {
            let mut client = server.connect().await;
            crate::test_harness::create_configured_session(&mut client, "diag-argv", "/tmp").await;
        }
        let state_dir = server.state.minimal_state_dir().await;
        let sessions_dir = state_dir.as_utf8_path().as_std_path().join("sessions");
        let events_path = std::fs::read_dir(&sessions_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path().join(boxes::events::EVENTS_FILE))
            .find(|path| path.exists())
            .expect("the box should have an events file");
        let created = std::fs::read(&events_path).unwrap();
        let mut event: boxes::events::BoxEvent =
            serde_json_lenient::from_slice(created.split(|b| *b == b'\n').next().unwrap()).unwrap();
        event.kind = boxes::events::BoxEventType::ExecStarted;
        event.data.insert(
            boxes::events::exec_data::ARGV.to_owned(),
            serde_json_lenient::json!([
                "curl",
                "-H",
                "Authorization: Bearer ghp_argvHeaderExample0123",
                "--token",
                "plain-value-after-a-flag",
                "--password=hunter2-in-a-flag",
                "--db-password=correct horse battery staple",
                "https://example.test/",
            ]),
        );
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&events_path)
            .unwrap();
        file.write_all(&event.to_line().unwrap()).unwrap();
        event.data.insert(
            boxes::events::exec_data::ARGV.to_owned(),
            serde_json_lenient::json!(["sh", "-c", "echo ghp_argvShellExample0123 >/dev/null"]),
        );
        file.write_all(&event.to_line().unwrap()).unwrap();
        // A secret of no known shape: as a value, as `-pSECRET` and after `--`.
        event.data.insert(
            boxes::events::exec_data::ARGV.to_owned(),
            serde_json_lenient::json!([
                "deploy",
                "unknownShapedSecret0",
                "-punknownShapedSecret1",
                "--",
                "--unknownshapedsecret2",
            ]),
        );
        file.write_all(&event.to_line().unwrap()).unwrap();
        drop(file);

        let files = fetch_bundle(&server).await;
        let bundled = files
            .iter()
            .find(|(path, _)| path.ends_with(boxes::events::EVENTS_FILE))
            .map(|(_, contents)| String::from_utf8(contents.clone()).unwrap())
            .expect("the box's events file should be bundled");
        for secret in [
            "ghp_argvHeaderExample0123",
            "plain-value-after-a-flag",
            "hunter2-in-a-flag",
            "correct",
            "horse",
            "battery",
            "staple",
            "ghp_argvShellExample0123",
            "unknownShapedSecret0",
            "unknownShapedSecret1",
            "unknownshapedsecret2",
        ] {
            assert!(
                !bundled.contains(secret),
                "{secret} travels in the bundle: {bundled}"
            );
        }
        let lines: Vec<&str> = bundled.lines().collect();
        assert_eq!(
            lines.len(),
            4,
            "one bundled line per events line: {bundled}"
        );
        let curl: serde_json_lenient::Value = serde_json_lenient::from_str(lines[1]).unwrap();
        assert_eq!(curl["type"], "exec_started");
        let argv = curl["data"]["argv"].as_array().unwrap();
        assert_eq!(argv.len(), 8, "the argv keeps its length: {argv:?}");
        assert_eq!(argv[0], "curl");
        assert_eq!(argv[1], "-H");
        assert_eq!(argv[3], "--token");
        assert_eq!(argv[6], "--db-password=<redacted:len=28>");
        assert_eq!(argv[7], "<redacted:len=21>", "a URL is a value");
        let shell: serde_json_lenient::Value = serde_json_lenient::from_str(lines[2]).unwrap();
        assert_eq!(shell["data"]["argv"][0], "sh");
        assert_eq!(shell["data"]["argv"][1], "-c");
        assert_eq!(shell["data"]["argv"][2], "<redacted:len=40>");
        let deploy: serde_json_lenient::Value = serde_json_lenient::from_str(lines[3]).unwrap();
        assert_eq!(
            deploy["data"]["argv"],
            serde_json_lenient::json!([
                "deploy",
                "<redacted:len=20>",
                "-p<redacted:len=20>",
                "--",
                "<redacted:len=22>",
            ])
        );

        let manifest = files
            .iter()
            .find(|(path, _)| path.ends_with("manifest.json"))
            .map(|(_, contents)| String::from_utf8(contents.clone()).unwrap())
            .expect("the bundle has a manifest");
        let manifest: serde_json_lenient::Value = serde_json_lenient::from_str(&manifest).unwrap();
        let entry = manifest["collected"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| {
                entry["path"]
                    .as_str()
                    .is_some_and(|path| path.ends_with(boxes::events::EVENTS_FILE))
            })
            .expect("the manifest lists the events file");
        assert_eq!(entry["redaction"], "scrubbed");
    }

    #[tokio::test]
    async fn diag_bundle_scrubs_a_capped_events_tail() {
        use std::io::Write as _;

        let server = TestServer::new().await;
        {
            let mut client = server.connect().await;
            crate::test_harness::create_configured_session(&mut client, "diag-capped", "/tmp")
                .await;
        }
        let state_dir = server.state.minimal_state_dir().await;
        let sessions_dir = state_dir.as_utf8_path().as_std_path().join("sessions");
        let events_path = std::fs::read_dir(&sessions_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path().join(boxes::events::EVENTS_FILE))
            .find(|path| path.exists())
            .expect("the box should have an events file");
        let created = std::fs::read(&events_path).unwrap();
        let mut event: boxes::events::BoxEvent =
            serde_json_lenient::from_slice(created.split(|b| *b == b'\n').next().unwrap()).unwrap();
        event.kind = boxes::events::BoxEventType::ExecStarted;
        event.data.insert(
            boxes::events::exec_data::ARGV.to_owned(),
            serde_json_lenient::json!(["tool", "-password=correct horse battery staple"]),
        );
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&events_path)
            .unwrap();
        // One line longer than the cap, so the tail starts inside it and the
        // read drops it whole.
        let mut filler = vec![b'x'; usize::try_from(MAX_SESSION_FILE_BYTES).unwrap() + 1];
        filler.push(b'\n');
        file.write_all(&filler).unwrap();
        file.write_all(&event.to_line().unwrap()).unwrap();
        drop(file);

        let files = fetch_bundle(&server).await;
        let bundled = files
            .iter()
            .find(|(path, _)| path.ends_with(boxes::events::EVENTS_FILE))
            .map(|(_, contents)| String::from_utf8(contents.clone()).unwrap())
            .expect("the box's events file should be bundled");
        for word in ["correct", "horse", "battery", "staple"] {
            assert!(
                !bundled.contains(word),
                "{word} travels in the bundle: {bundled}"
            );
        }
        let lines: Vec<&str> = bundled.lines().collect();
        assert_eq!(lines.len(), 1, "only the tail's whole lines: {bundled}");
        let exec: serde_json_lenient::Value = serde_json_lenient::from_str(lines[0]).unwrap();
        assert_eq!(exec["data"]["argv"][1], "-p<redacted:len=36>");

        let manifest = files
            .iter()
            .find(|(path, _)| path.ends_with("manifest.json"))
            .map(|(_, contents)| String::from_utf8(contents.clone()).unwrap())
            .expect("the bundle has a manifest");
        let manifest: serde_json_lenient::Value = serde_json_lenient::from_str(&manifest).unwrap();
        let entry = manifest["collected"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| {
                entry["path"]
                    .as_str()
                    .is_some_and(|path| path.ends_with(boxes::events::EVENTS_FILE))
            })
            .expect("the manifest lists the events file");
        assert_eq!(entry["redaction"], "tail-capped-scrubbed");
    }

    #[test]
    fn scrub_event_strings_leaves_a_clean_event_alone() {
        let mut event = serde_json_lenient::json!({
            "type": "exec_started",
            "data": {"argv": ["make", "--jobs", "4", "-k", "--", "on"], "pty": false},
        });
        let before = event.clone();
        assert!(!scrub_event_strings(&mut event));
        assert_eq!(event, before);
    }

    #[test]
    fn scrub_event_strings_masks_every_value_of_an_argv() {
        let mut event = serde_json_lenient::json!({
            "data": {"argv": [
                "tool",
                "--password=correct horse battery staple",
                "API_TOKEN=a b",
                "--jobs=4",
                "curl -H 'Authorization: Bearer ghp_shellLineExample0123' https://example.test/?q=1",
                "--secret=<redacted:len=3>",
                "-password=correct horse battery staple",
                "-Dpassword=a b",
                "db.password=a b",
                "--env=API_TOKEN=a b",
                "--password=<redacted:len=3> tail",
            ]},
        });
        assert!(scrub_event_strings(&mut event));
        let argv = event["data"]["argv"].as_array().unwrap();
        assert_eq!(argv.len(), 11, "the argv keeps its length: {argv:?}");
        assert_eq!(argv[0], "tool");
        assert_eq!(argv[1], "--password=<redacted:len=28>");
        assert_eq!(argv[2], "<redacted:len=13>");
        assert_eq!(argv[3], "--jobs=4");
        assert_eq!(argv[4], "<redacted:len=82>");
        assert_eq!(argv[5], "--secret=<redacted:len=3>");
        assert_eq!(argv[6], "-p<redacted:len=36>");
        assert_eq!(argv[7], "-D<redacted:len=12>");
        assert_eq!(argv[8], "<redacted:len=15>");
        assert_eq!(argv[9], "--env=<redacted:len=13>");
        assert_eq!(argv[10], "--password=<redacted:len=8>");
    }

    #[test]
    fn scrub_event_strings_masks_a_url_whole() {
        let mut event = serde_json_lenient::json!({
            "data": {"argv": [
                "git",
                "clone",
                "https://x-access-token:userinfoPassword0123@example.test/o/r.git?ref=main",
            ]},
        });
        assert!(scrub_event_strings(&mut event));
        let argv = event["data"]["argv"].as_array().unwrap();
        assert_eq!(argv[0], "git");
        assert_eq!(argv[1], "<redacted:len=5>");
        assert_eq!(argv[2], "<redacted:len=73>");
    }

    #[test]
    fn scrub_event_strings_masks_the_value_after_a_flag() {
        let mut event = serde_json_lenient::json!({
            "data": {"argv": [
                "tool",
                "--api-key",
                "abc",
                "--verbose",
                "-token",
                "value",
                "--token",
                "--verbose",
                "--token",
            ]},
        });
        assert!(scrub_event_strings(&mut event));
        let argv = event["data"]["argv"].as_array().unwrap();
        assert_eq!(argv[1], "--api-key");
        assert_eq!(argv[2], "<redacted:len=3>");
        assert_eq!(argv[3], "--verbose");
        assert_eq!(argv[4], "-t<redacted:len=4>");
        assert_eq!(argv[5], "<redacted:len=5>");
        assert_eq!(argv[6], "--token");
        assert_eq!(argv[7], "--verbose");
        assert_eq!(argv[8], "--token");
    }

    #[test]
    fn scrub_event_strings_scrubs_other_strings_as_free_text() {
        let mut event = serde_json_lenient::json!({
            "type": "exited",
            "data": {
                "reason": "killed --token abc123 by the user",
                "mixed": ["kept-name", 1, "--token", "abc123"],
            },
        });
        assert!(scrub_event_strings(&mut event));
        assert_eq!(
            event["data"]["reason"],
            "killed --token <redacted:len=6> by the user"
        );
        assert_eq!(event["data"]["mixed"][0], "kept-name");
        assert_eq!(event["data"]["mixed"][1], 1);
        assert_eq!(event["type"], "exited");
    }

    /// Execute-without-read still resolves `index.json` by name, so the manifest must say why the
    /// records are missing.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unlistable_sessions_dir_is_recorded_not_silent() {
        use std::os::unix::fs::PermissionsExt as _;

        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let sessions_dir = state_dir.as_utf8_path().as_std_path().join("sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::write(sessions_dir.join("index.json"), b"{}").unwrap();
        std::fs::set_permissions(&sessions_dir, std::fs::Permissions::from_mode(0o111)).unwrap();
        // Root ignores the mode bits, so on a root test runner the fixture is
        // not a fixture and there is nothing to assert.
        let reproduced = std::fs::read_dir(&sessions_dir).is_err();

        let files = fetch_bundle(&server).await;
        // Restore before any assertion can leave the tempdir unremovable.
        std::fs::set_permissions(&sessions_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        if !reproduced {
            return;
        }

        assert!(
            files.contains_key("sessions/index.json"),
            "the index opens by name even when the directory will not list"
        );
        let skipped = manifest(&files)["skipped"].to_string();
        assert!(
            skipped.contains("could not be listed"),
            "the omission is explained, not silent: {skipped}"
        );
    }

    #[tokio::test]
    async fn an_oversized_session_record_is_refused_not_buffered() {
        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let sessions_dir = state_dir.as_utf8_path().as_std_path().join("sessions");
        let dir = sessions_dir.join("bigsess");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(sessions_dir.join("index.json"), b"{}").unwrap();
        std::fs::write(
            dir.join("record.json"),
            vec![b'x'; (MAX_SESSION_FILE_BYTES + 1) as usize],
        )
        .unwrap();

        let files = fetch_bundle(&server).await;
        assert!(
            !files.keys().any(|k| k.starts_with("sessions/bigsess")),
            "the oversized record must not travel: {:?}",
            files.keys().collect::<Vec<_>>()
        );
        let skipped = manifest(&files)["skipped"].to_string();
        assert!(
            skipped.contains("session-file cap"),
            "the refusal names its bound: {skipped}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_session_record_is_refused() {
        const MARKER: &str = "symlink-target-must-not-travel";

        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let sessions_dir = state_dir.as_utf8_path().as_std_path().join("sessions");
        let dir = sessions_dir.join("linksess");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(sessions_dir.join("index.json"), b"{}").unwrap();
        let secret = state_dir.as_utf8_path().as_std_path().join("host.key");
        std::fs::write(&secret, MARKER).unwrap();
        std::os::unix::fs::symlink(&secret, dir.join("record.json")).unwrap();

        let files = fetch_bundle(&server).await;
        assert!(
            !files
                .values()
                .any(|c| c.windows(MARKER.len()).any(|w| w == MARKER.as_bytes())),
            "the symlink target must not travel"
        );
        let skipped = manifest(&files)["skipped"].to_string();
        assert!(
            skipped.contains("linksess/record.json"),
            "the refusal is recorded: {skipped}"
        );
    }

    #[tokio::test]
    async fn a_request_that_never_ends_is_abandoned_on_the_deadline() {
        // Kept alive for the whole call: dropping it would deliver the EOF
        // whose absence is the point.
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b"{\"log_tail_bytes\":").await.unwrap();

        let err = read_request(server, Duration::from_millis(200))
            .await
            .expect_err("an unterminated body must not be waited on forever");
        assert!(err.contains("not received within"), "got: {err}");
    }

    #[tokio::test]
    async fn malformed_request_reports_on_extended_data_with_no_payload() {
        let server = TestServer::new().await;
        let (payload, stderr) = request_bundle(&server, b"{not json").await;
        assert!(payload.is_empty(), "no payload may precede a request error");
        assert!(stderr.contains("parsing diag request"), "got: {stderr}");
    }

    #[tokio::test]
    async fn oversized_request_body_is_rejected() {
        let server = TestServer::new().await;
        let body = vec![b' '; (MAX_REQUEST_BYTES + 4096) as usize];
        let (payload, stderr) = request_bundle(&server, &body).await;
        assert!(payload.is_empty(), "no payload for a refused request");
        assert!(stderr.contains("diag request too large"), "got: {stderr}");
    }

    #[test]
    fn log_tail_is_clamped_to_the_server_cap() {
        let with = |bytes| log_tail_cap(&DiagBundleRequest::default().with_log_tail_bytes(bytes));
        assert_eq!(with(0), LOG_TAIL_CAP, "0 means the daemon default");
        assert_eq!(with(4096), 4096, "a modest request is honored");
        assert_eq!(with(u64::MAX), MAX_LOG_TAIL_BYTES, "clamped, never wrapped");
        assert!(
            MAX_LOG_TAIL_BYTES < i64::MAX as u64,
            "the cap must keep the tail seek representable"
        );
    }

    #[tokio::test]
    async fn state_listing_is_optional() {
        let server = TestServer::new().await;
        let body =
            serde_json_lenient::to_vec(&DiagBundleRequest::default().with_state_listing(false))
                .unwrap();
        let (payload, stderr) = request_bundle(&server, &body).await;
        assert!(!payload.is_empty(), "stderr: {stderr}");

        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&payload[..]);
        let out = tempfile::TempDir::new().unwrap();
        async_tar::Archive::new(decoder)
            .unpack(out.path().to_path_buf())
            .await
            .unwrap();
        let mut files = BTreeMap::new();
        collect_files(out.path(), out.path(), &mut files);

        assert!(!files.contains_key("state-listing.txt"));
        assert!(
            manifest(&files)["skipped"]
                .to_string()
                .contains("state-listing.txt"),
            "an omission is recorded"
        );
    }

    #[tokio::test]
    async fn state_listing_prunes_the_content_store() {
        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let root = state_dir.as_utf8_path().as_std_path();
        let store = root.join("cache/built/aa/deadbeef");
        std::fs::create_dir_all(&store).unwrap();
        for i in 0..8 {
            std::fs::write(store.join(format!("blob{i}.bin")), "").unwrap();
        }
        std::fs::create_dir_all(root.join("sessions/sess-x")).unwrap();
        std::fs::write(root.join("sessions/sess-x/record.json"), b"{}").unwrap();

        let files = fetch_bundle(&server).await;
        let listing = String::from_utf8_lossy(&files["state-listing.txt"]);

        assert!(
            listing.contains("cache/built/aa/deadbeef"),
            "the store entry is listed, one line: {listing}"
        );
        assert!(
            listing.contains("<pruned:"),
            "a summary line stands in for the store subtree: {listing}"
        );
        assert!(
            !listing.contains("blob0.bin"),
            "the store contents are summarised, not walked: {listing}"
        );
        assert!(
            listing.contains("sessions/sess-x"),
            "the walk still reaches sessions/: {listing}"
        );
    }

    #[tokio::test]
    async fn diag_bundle_scrubs_credentials_from_log_tails() {
        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let log_dir = state_dir.as_utf8_path().as_std_path().join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(
            log_dir.join("minimald.log.2026-07-14"),
            "2024-01-01T00:00:00Z  INFO exec request command=min://argv [\"sh\",\"-c\",\"curl -H 'Authorization: Bearer ghp_FAKETOKEN' https://x/\"]\n",
        )
        .unwrap();

        let files = fetch_bundle(&server).await;
        let contents = String::from_utf8_lossy(&files["logs/minimald.log.2026-07-14"]);
        assert!(
            !contents.contains("ghp_FAKETOKEN"),
            "token must be scrubbed from the log tail, got: {contents}"
        );
        assert!(
            contents.contains("<redacted:len=13>"),
            "token must be replaced with placeholder, got: {contents}"
        );
        assert!(
            contents.contains("curl -H 'Authorization: Bearer"),
            "non-credential parts must survive, got: {contents}"
        );
    }

    #[tokio::test]
    async fn diag_bundle_masks_the_exec_record_in_a_log_tail() {
        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let log_dir = state_dir.as_utf8_path().as_std_path().join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        let command = minimald_rpc::exec::ExecRequest::Argv(
            [
                "deploy",
                "unknownShapedSecret3",
                "-punknownShapedSecret4",
                "--",
                "--unknownshapedsecret5",
            ]
            .map(str::to_owned)
            .to_vec(),
        )
        .encode();
        let request = serde_json_lenient::json!({
            "timestamp": "2026-07-15T00:00:00Z",
            "level": "INFO",
            "fields": {"message": "exec request", "command": command},
        });
        let inside = serde_json_lenient::json!({
            "timestamp": "2026-07-15T00:00:01Z",
            "level": "INFO",
            "fields": {"message": "exec started"},
            "command": command,
        });
        std::fs::write(
            log_dir.join("minimald.log.2026-07-15"),
            format!("{request}\n{inside}\n"),
        )
        .unwrap();

        let files = fetch_bundle(&server).await;
        let contents = String::from_utf8_lossy(&files["logs/minimald.log.2026-07-15"]);
        for secret in [
            "unknownShapedSecret3",
            "unknownShapedSecret4",
            "unknownshapedsecret5",
        ] {
            assert!(
                !contents.contains(secret),
                "{secret} travels in the log tail: {contents}"
            );
        }
        let masked = r#"min://argv ["deploy","<redacted:len=20>","-p<redacted:len=20>","--","<redacted:len=22>"]"#;
        let lines: Vec<serde_json_lenient::Value> = contents
            .lines()
            .map(|line| serde_json_lenient::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{contents}");
        assert_eq!(lines[0]["fields"]["command"], masked);
        assert_eq!(lines[0]["fields"]["message"], "exec request");
        assert_eq!(lines[1]["command"], masked);
    }

    #[tokio::test]
    async fn diag_bundle_reads_the_decision_log_across_a_rotation() {
        let server = TestServer::new().await;
        let state_dir = server.state.minimal_state_dir().await;
        let state_dir = state_dir.as_utf8_path().as_std_path();
        let record = |port: u16| crate::audit::DecisionRecord {
            ts: chrono::Utc::now().to_rfc3339(),
            box_name: "web".to_string(),
            port,
            decision: boxes::DynamicIngress::Allow,
            decided_by: crate::audit::DecidedBy::BoxPolicy,
            outcome: crate::audit::DecisionOutcome::Published,
            reason: None,
        };
        // A cap of one line per file: every append past the first rotates.
        let cap = serde_json_lenient::to_string(&record(3000)).unwrap().len() as u64 + 1;
        for port in [3000, 3001, 3002] {
            crate::audit::try_append_capped(state_dir, &record(port), cap)
                .await
                .unwrap();
        }

        let files = fetch_bundle(&server).await;
        let live = String::from_utf8_lossy(&files[crate::audit::LOG_RELATIVE]);
        assert!(
            live.contains("\"port\":3002"),
            "the live log's tail carries the newest decision: {live}"
        );
        let rotated = String::from_utf8_lossy(&files[crate::audit::ROTATED_RELATIVE]);
        assert!(
            rotated.contains("\"port\":3001"),
            "the rotated generation carries the decision before it: {rotated}"
        );
    }
}
