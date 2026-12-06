//! `min bug` — collect a diagnostic bundle for the minimal dev team, and
//! optionally hand it to the portal that diagnoses one (see [`upload`]).
//!
//! One command, one artifact: a `minimal-diag-<timestamp>.tar.zst` containing
//! the logs, config (redacted), state listings, process/network state, and
//! per-host daemon bundles needed to root-cause field issues. Every
//! collector is independent and failure-isolated: a fully broken install
//! still yields a valid archive whose `manifest.json` explains what's
//! missing. Nothing here mutates state or autospawns daemons — diagnosing a
//! wedged system must not change it.
//!
//! Collecting is local and stays local; only `--upload` sends anything, and
//! only after the archive is safely on disk.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context as _;
use clap::{Args, Subcommand};

pub mod answerer;
pub mod collect;
pub mod guest;
pub mod net;
pub mod project;
pub mod redact;
pub mod upload;

use collect::DiagPaths;
use diagnostics::{BundleWriter, LOG_TAIL_CAP, MAX_LOG_TAIL_BYTES, Redaction};

use crate::GlobalArgs;
use upload::DEFAULT_ENDPOINT;

#[derive(Debug, Args)]
pub struct DiagArgs {
    #[command(subcommand)]
    pub command: DiagCommand,
}

#[derive(Debug, Subcommand)]
pub enum DiagCommand {
    /// Collect a diagnostic bundle for a bug report
    ///
    /// It is the same command as min bug, with the same flags.
    Collect(BugArgs),
    /// Send a bundle you collected before to the diag portal
    ///
    /// min prints the report URL and the command that deletes the bundle.
    /// Use it for a bundle that someone gave you, or for one you collected
    /// while the portal was out of reach. min diag collect --upload
    /// collects and sends in one step.
    Upload(UploadArgs),
    /// Delete a bundle from the diag portal before it expires
    ///
    /// Give the id and the delete token that the upload printed. The
    /// portal deletes the bundle and any diagnosis made from it.
    Delete(DeleteArgs),
}

#[derive(Debug, Args)]
pub struct UploadArgs {
    /// The bundle file to send
    pub path: PathBuf,
    #[command(flatten)]
    pub portal: PortalArgs,
}

#[derive(Debug, Args)]
pub struct DeleteArgs {
    /// The id that the upload printed
    pub id: String,
    /// The delete token that the upload printed
    pub token: String,
    /// Use the diag portal at this base URL
    #[arg(long, default_value = DEFAULT_ENDPOINT)]
    pub endpoint: String,
}

/// How to reach the portal, shared by the two commands that upload.
///
/// Flattened rather than repeated so that `min diag collect --upload` and
/// `min diag upload` cannot drift into spelling the same things differently.
/// The upload sends no credential: the portal stores the bundle, and a
/// person signs in on the report page to start its diagnosis.
#[derive(Debug, Args)]
pub struct PortalArgs {
    /// Say in one sentence what went wrong
    ///
    /// The report shows it, and the agent that reads the bundle gets it.
    /// The bundle tells the agent what ran, but not what you were doing
    /// when it broke.
    #[arg(long)]
    pub context: Option<String>,
    /// Send the bundle as a security report
    ///
    /// Use it for a suspected vulnerability. Only the portal owners can
    /// read the report. Its description is never public, it is never filed
    /// on public GitHub, and the results go to a private channel. The
    /// report page only confirms that the portal got it. min bug and min
    /// diag collect refuse --security without --upload.
    #[arg(long)]
    pub security: bool,
    /// Use the diag portal at this base URL
    #[arg(long, default_value = DEFAULT_ENDPOINT)]
    pub endpoint: String,
}

#[derive(Debug, Args)]
pub struct BugArgs {
    /// Write the bundle to this file
    ///
    /// The default is minimal-diag-<timestamp>.tar.zst in the current
    /// directory.
    #[arg(long, short)]
    pub output: Option<PathBuf>,
    /// Collect from this computer only, and ask no daemon for its bundle
    #[arg(long)]
    pub no_guest: bool,
    /// Wait this many seconds for each daemon's bundle
    #[arg(long, default_value_t = 60)]
    pub guest_timeout_secs: u64,
    /// Keep this many bytes from the end of each log file
    ///
    /// Raise it when the problem happened earlier than the default keeps.
    /// A daemon with RUST_LOG=debug writes a lot, and today's log file
    /// does not rotate by size. So the end of the file can start well after
    /// the problem.
    #[arg(long, default_value_t = LOG_TAIL_CAP, value_parser = parse_log_tail_bytes)]
    pub log_tail_bytes: u64,
    /// Send the bundle to the diag portal and print its report URL
    ///
    /// The bundle leaves this computer. It is the same file that min bug
    /// writes without --upload. It holds logs, config, state and process
    /// and network listings from this computer and from each daemon. min
    /// redacts values that look like secrets, such as tokens. It lists the
    /// files of boxes and projects by name and size, and never copies their
    /// contents.
    /// The portal keeps it for the Minimal team for 7 days. No one
    /// diagnoses it until someone signs in at the report URL and starts the
    /// diagnosis. min also prints the min diag delete command that removes
    /// it sooner.
    #[arg(long)]
    pub upload: bool,
    #[command(flatten)]
    pub portal: PortalArgs,
}

/// Parses `--log-tail-bytes`, refusing anything the bundle writer cannot
/// honor.
///
/// Refusing rather than clamping is the point. A clamp reports success while
/// quietly capturing less than was asked for, so the resulting short log
/// reads as a fact about the system instead of a fact about the flag — the
/// exact shape of mistake that makes a diagnostic bundle actively misleading.
fn parse_log_tail_bytes(raw: &str) -> Result<u64, String> {
    let bytes: u64 = raw
        .parse()
        .map_err(|_| format!("`{raw}` is not a whole number of bytes"))?;
    match bytes {
        0 => Err("must be at least 1 byte; 0 would collect empty log files".to_string()),
        b if b > MAX_LOG_TAIL_BYTES => Err(format!(
            "{b} exceeds the maximum of {MAX_LOG_TAIL_BYTES} bytes ({} MiB)",
            MAX_LOG_TAIL_BYTES / (1024 * 1024)
        )),
        b => Ok(b),
    }
}

/// Process names (argv0 basenames) that mark a process as one of ours. This is
/// minimal's policy — the *data*; the matching mechanic lives in
/// [`diagnostics::procs`], which takes this list as an argument so the same
/// code serves the daemon-side capture.
const PROCESS_MARKERS: &[&str] = &[
    "min",
    "minimal",
    "minimald",
    "minvmd",
    "__krun-vmm",
    // Both names: `gvproxy-min` is what an install stamps into `bin/` (see
    // `switch::GVPROXY_FILE`); a dev checkout and a system package still run
    // the binary under its upstream name.
    "gvproxy-min",
    "gvproxy",
];

// The collector-step contract — the deadline, the manifest recording, the
// failure isolation — is `diagnostics::collect_step!`, shared with the daemon
// bundle so the two cannot drift. The CLI takes the silent form: a collector
// failure is already in the manifest and in the summary line `cmd_bug` prints,
// and this binary's tracing goes to the user's terminal.
use diagnostics::collect_step;

pub async fn cmd_bug(global: &GlobalArgs, args: BugArgs) -> Result<(), anyhow::Error> {
    // Refused rather than ignored: without `--upload` nothing is sent, and a
    // reporter who asked for `--security` must not read that as a report made.
    // Not a clap `requires`, because `min diag upload` shares the flag and has
    // no `--upload` to require.
    if args.portal.security && !args.upload {
        anyhow::bail!("--security marks an upload, so it needs --upload; nothing was collected");
    }

    let created_at = chrono::Utc::now();
    let started = std::time::Instant::now();

    let bundle_name = format!("minimal-diag-{}", created_at.format("%Y%m%dT%H%M%SZ"));
    let out_path = args
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{bundle_name}.tar.zst")));

    let paths = resolve_paths(global);
    let mut w = BundleWriter::create(&out_path, &bundle_name, version::LONG_VERSION).await?;

    // ── Host-side collectors: independent, each failure becomes a
    // manifest error rather than aborting the run.
    collect_step!(w, "host.system", collect::system(&mut w, &paths));
    collect_step!(
        w,
        "host.answerer",
        answerer::answerer(&mut w, created_at, args.log_tail_bytes)
    );
    collect_step!(w, "host.terminal", collect::terminal(&mut w));
    collect_step!(w, "host.env", collect::env(&mut w));
    collect_step!(w, "host.dirs", dirs_report(&mut w, global));
    // Which project this bundle is *about*. Runs early: it sets the
    // manifest's project scope, and a bundle that cannot be attributed to a
    // project is the failure this collector exists to prevent (#1211).
    collect_step!(
        w,
        "project",
        project::project(&mut w, &paths.cwd, global.repo_dir.as_deref())
    );
    // Incident collectors: the wedged-system captures. The mechanics live in
    // `diagnostics`; minimal supplies the marker list and the "host" group.
    collect_step!(
        w,
        "host.process-tree",
        diagnostics::procs::process_tree(&mut w, "host", PROCESS_MARKERS)
    );
    collect_step!(
        w,
        "host.hang-triage",
        diagnostics::procs::hang_triage(&mut w, "host", PROCESS_MARKERS)
    );
    collect_step!(
        w,
        "host.net.listening",
        diagnostics::net::listening_sockets(&mut w, "host")
    );
    collect_step!(
        w,
        "host.net.interfaces",
        diagnostics::net::interfaces(&mut w, "host")
    );
    collect_step!(
        w,
        "host.net.routes",
        diagnostics::net::routes(&mut w, "host")
    );
    collect_step!(w, "host.power", diagnostics::power::power(&mut w, "host"));
    collect_step!(
        w,
        "host.panic-report",
        diagnostics::power::panic_report(&mut w, "host")
    );
    collect_step!(w, "config", collect::config(&mut w, &paths));
    collect_step!(w, "state", collect::state(&mut w, &paths));
    // Log prefixes that matched nothing on the host come back rather than
    // becoming skips here: whether "not under <state>/logs" also means "not in
    // this bundle" is not known until the host loop below has run.
    let mut absent_log_prefixes = Vec::new();
    collect_step!(
        w,
        "logs",
        collect::logs(
            &mut w,
            &paths,
            args.log_tail_bytes,
            &mut absent_log_prefixes
        )
    );
    collect_step!(
        w,
        "telemetry-spool",
        collect::spool(&mut w, &paths, args.log_tail_bytes)
    );
    collect_step!(w, "telemetry-state", collect::telemetry(&mut w, &paths));

    // ── Per-host: files and liveness, then the staged socket probe, then
    // (when the probe handshook and --no-guest wasn't given) the daemon's own
    // bundle over the connection the probe already opened. An unreadable
    // providers dir is an error, not absence.
    let hosts_started = std::time::Instant::now();
    // `None` is "the listing failed", which is not the same fact as an empty
    // listing: one leaves host existence unknown, the other settles it.
    // The log skips below turn on that difference.
    let hosts = match collect::host_dirs(&paths.state).await {
        Ok(hosts) => {
            if hosts.is_empty() {
                w.skip(
                    "providers/",
                    "no provider instances found — no daemon was ever spawned here",
                );
            }
            Some(hosts)
        }
        Err(e) => {
            w.error(
                "providers".to_string(),
                format!("listing provider dirs: {e}"),
                hosts_started.elapsed(),
            );
            None
        }
    };
    let mut carriers: Vec<&str> = Vec::new();
    let mut unconfirmed: Vec<&str> = Vec::new();
    for (name, dir) in hosts.iter().flatten() {
        collect_step!(
            w,
            format!("providers.{name}"),
            collect::host_files(&mut w, name, dir)
        );
        match collect_guest(&mut w, &args, name, dir).await {
            guest::GuestOutcome::BundleWithDaemonLogs => carriers.push(name),
            guest::GuestOutcome::BundleUnconfirmed => unconfirmed.push(name),
            guest::GuestOutcome::NoBundle => {}
        }
    }

    // The held-back log skips, now that the guest side has reported. A daemon
    // that logs inside the microVM leaves nothing under `<state>/logs`, and
    // saying so as plain absence would contradict the nested bundle this run
    // just collected.
    collect::explain_absent_log_prefixes(
        &mut w,
        &paths,
        &absent_log_prefixes,
        daemon_log_sources(hosts.as_deref(), &carriers, &unconfirmed),
    );

    let entries = w.entry_count();
    let errors = w.error_count();
    w.finish(created_at, started.elapsed())
        .await
        .context("finalizing diagnostic bundle")?;

    println!(
        "Wrote {} ({entries} entries, {errors} error{}{})",
        out_path.display(),
        if errors == 1 { "" } else { "s" },
        if errors > 0 {
            " — see manifest.json"
        } else {
            ""
        },
    );
    if !args.upload {
        println!("Review the contents before sharing; send it to the minimal dev team.");
        return Ok(());
    }
    // After the bundle is on disk, never instead of it. An upload that fails
    // — a refusal, no network from a machine broken enough to be worth
    // diagnosing — must still leave the archive behind, because collecting
    // it again is the expensive half.
    let sent = send(&out_path, &args.portal).await?;
    for line in sent.receipt() {
        println!("{line}");
    }
    Ok(())
}

/// `min diag upload` — hand a bundle collected earlier to the portal.
pub async fn cmd_diag_upload(args: UploadArgs) -> Result<(), anyhow::Error> {
    let sent = send(&args.path, &args.portal).await?;
    println!("Sent {}", args.path.display());
    for line in sent.receipt() {
        println!("{line}");
    }
    Ok(())
}

/// `min diag delete` — take an uploaded bundle back before it expires.
pub async fn cmd_diag_delete(args: DeleteArgs) -> Result<(), anyhow::Error> {
    upload::delete(&args.endpoint, &args.id, &args.token).await?;
    println!("Deleted {}", args.id);
    Ok(())
}

/// The upload both commands do.
async fn send(
    path: &std::path::Path,
    portal: &PortalArgs,
) -> Result<upload::Uploaded, anyhow::Error> {
    upload::upload(
        path,
        &portal.endpoint,
        portal.context.as_deref().unwrap_or_default(),
        portal.security,
    )
    .await
}

/// Reduces what the host loop learned to the single fact the held-back log
/// skips are read against.
///
/// `hosts` is `None` when the listing itself failed. A confirmed carrier
/// outranks an unconfirmed one: if any nested bundle demonstrably holds the
/// daemon's logs, naming it is true whatever the others managed.
fn daemon_log_sources<'a>(
    hosts: Option<&[(String, PathBuf)]>,
    carriers: &'a [&'a str],
    unconfirmed: &'a [&'a str],
) -> collect::DaemonLogSources<'a> {
    match (hosts, carriers, unconfirmed) {
        (None, ..) => collect::DaemonLogSources::HostsUnknown,
        (Some([]), ..) => collect::DaemonLogSources::NoHosts,
        (Some(_), [], []) => collect::DaemonLogSources::NoneFetched,
        (Some(_), [], names) => collect::DaemonLogSources::NestedUnconfirmed(names),
        (Some(_), names, _) => collect::DaemonLogSources::Nested(names),
    }
}

/// Probes one host's daemon socket and, when it answers, nests the
/// daemon's own bundle; otherwise falls back to the data volume image.
///
/// Never fails: every outcome — including "this collector itself broke" —
/// becomes a manifest record. The download is not wrapped in
/// [`collect_step!`]: it carries its own, longer `--guest-timeout-secs`
/// deadline, since a large bundle over a slow bridge is not a hang.
///
/// Returns what the archive can now be said to hold for this host, which
/// is what the log collector's held-back skips are read against: not merely
/// whether a bundle arrived, but whether it was confirmed to carry the
/// daemon's own logs.
async fn collect_guest(
    w: &mut BundleWriter,
    args: &BugArgs,
    name: &str,
    dir: &std::path::Path,
) -> guest::GuestOutcome {
    // `--no-guest` means "collect host-side state only" — the socket probe
    // handshakes with the daemon (a GetVersion RPC), so it is a guest contact
    // and must be skipped too, not just the bundle download (R7.4).
    let started = std::time::Instant::now();
    if args.no_guest {
        if let Err(e) = guest::record_skipped(w, name, "guest collection skipped: --no-guest").await
        {
            w.error(format!("guest.{name}"), format!("{e:#}"), started.elapsed());
        }
        return guest::GuestOutcome::NoBundle;
    }

    let sock = dir.join(paths::SSH_SOCK_FILE);
    let (probe, client) = net::probe_socket(&sock).await;
    collect_step!(
        w,
        format!("providers.{name}.socket-probe"),
        net::add_probe(w, name, &probe)
    );

    let started = std::time::Instant::now();
    let result = match client {
        // The daemon being unreachable is the volume fallback's marquee case:
        // nothing else can say what the guest was doing when it died (R7.5).
        None => match guest::record_skipped(
            w,
            name,
            "guest collection skipped: daemon not reachable (see socket-probe.json)",
        )
        .await
        {
            Ok(()) => guest::volume_fallback(w, name, dir)
                .await
                .map(|()| guest::GuestOutcome::NoBundle),
            Err(e) => Err(e),
        },
        Some(mut client) => {
            guest::collect(
                w,
                name,
                dir,
                &mut client,
                Duration::from_secs(args.guest_timeout_secs),
            )
            .await
        }
    };
    result.unwrap_or_else(|e| {
        w.error(format!("guest.{name}"), format!("{e:#}"), started.elapsed());
        guest::GuestOutcome::NoBundle
    })
}

/// Resolve every base path the collectors need, honoring the same overrides
/// (`--minimal-dir`, `--config-dir`) the rest of the CLI uses.
fn resolve_paths(global: &GlobalArgs) -> DiagPaths {
    DiagPaths {
        config: crate::config::resolve_minimal_config_dir(global),
        state: match &global.minimal_dir {
            Some(dir) => dir.clone(),
            None => paths::minimal_state_dir()
                .as_utf8_path()
                .as_std_path()
                .to_path_buf(),
        },
        cache: paths::minimal_cache_dir()
            .as_utf8_path()
            .as_std_path()
            .to_path_buf(),
        mesh_enrolment: crate::mesh_enrolment_path(global),
        cwd: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    }
}

/// The `min dirs` table, captured as `host/dirs.txt`.
async fn dirs_report(w: &mut BundleWriter, global: &GlobalArgs) -> Result<(), anyhow::Error> {
    let report = crate::dirs::report(global);
    w.add_bytes("host/dirs.txt", report.as_bytes(), Redaction::None)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;
    use std::collections::BTreeMap;
    use tokio::io::AsyncReadExt as _;
    use tokio_stream::StreamExt as _;

    /// Parses `min bug`'s arguments the way the real CLI does, so these
    /// assertions cover the `value_parser` wiring and not just the function.
    #[derive(Debug, clap::Parser)]
    struct Harness {
        #[command(flatten)]
        args: BugArgs,
    }

    fn parse(argv: &[&str]) -> Result<BugArgs, clap::Error> {
        Harness::try_parse_from(std::iter::once("bug").chain(argv.iter().copied())).map(|h| h.args)
    }

    /// The flag tracks the shared default rather than restating it, so
    /// raising `LOG_TAIL_CAP` raises what an unflagged `min bug` collects.
    #[test]
    fn omitting_the_flag_uses_the_shared_default() {
        assert_eq!(parse(&[]).unwrap().log_tail_bytes, LOG_TAIL_CAP);
    }

    #[test]
    fn a_cap_within_the_contract_is_accepted_verbatim() {
        for bytes in [1, LOG_TAIL_CAP, MAX_LOG_TAIL_BYTES] {
            let args = parse(&["--log-tail-bytes", &bytes.to_string()]).unwrap();
            assert_eq!(args.log_tail_bytes, bytes, "{bytes} must survive intact");
        }
    }

    /// The whole point of the flag's validation: an over-large cap fails the
    /// command rather than being quietly reduced to the ceiling.
    #[test]
    fn an_over_large_cap_is_rejected_not_clamped() {
        for bytes in [MAX_LOG_TAIL_BYTES + 1, u64::MAX] {
            let Err(err) = parse(&["--log-tail-bytes", &bytes.to_string()]) else {
                panic!("{bytes} is above the ceiling and must be rejected, not clamped");
            };
            let err = err.to_string();
            assert!(
                err.contains(&MAX_LOG_TAIL_BYTES.to_string()) && err.contains("exceeds"),
                "the error must name the ceiling it broke: {err}"
            );
        }
    }

    /// `--upload` is off unless asked for, and the portal's address is a
    /// default rather than something every caller has to know.
    #[test]
    fn collecting_does_not_upload_unless_asked() {
        let plain = parse(&[]).unwrap();
        assert!(!plain.upload);
        assert_eq!(plain.portal.endpoint, DEFAULT_ENDPOINT);
        assert_eq!(plain.portal.context, None);
        assert!(!plain.portal.security);
        assert!(parse(&["--upload"]).unwrap().upload);
    }

    /// Both commands that upload take `--security`, because it lives on the
    /// arguments they share.
    #[test]
    fn both_commands_that_upload_take_security() {
        use crate::cli::{Cli, Command};
        assert!(parse(&["--upload", "--security"]).unwrap().portal.security);
        let Some(Command::Diag(DiagArgs {
            command: DiagCommand::Upload(args),
        })) = Cli::try_parse_from(["min", "diag", "upload", "b.tar.zst", "--security"])
            .unwrap()
            .command
        else {
            panic!("`min diag upload` must take --security");
        };
        assert!(args.portal.security);
    }

    #[test]
    fn the_portal_can_be_pointed_somewhere_else() {
        let args = parse(&[
            "--upload",
            "--endpoint",
            "http://localhost:8787",
            "--context",
            "min up hangs",
        ])
        .unwrap();
        assert_eq!(args.portal.endpoint, "http://localhost:8787");
        assert_eq!(args.portal.context.as_deref(), Some("min up hangs"));
    }

    /// The two spellings are the same command, and `min bug` keeps working:
    /// it is what every existing bug report asks for.
    #[test]
    fn min_bug_and_min_diag_collect_are_one_command() {
        use crate::cli::{Cli, Command};
        let bug = Cli::try_parse_from(["min", "bug", "--upload"])
            .unwrap()
            .command;
        let collect = Cli::try_parse_from(["min", "diag", "collect", "--upload"])
            .unwrap()
            .command;
        let (
            Some(Command::Bug(bug)),
            Some(Command::Diag(DiagArgs {
                command: DiagCommand::Collect(collect),
            })),
        ) = (bug, collect)
        else {
            panic!("`min bug` and `min diag collect` must parse to the same arguments");
        };
        assert!(bug.upload && collect.upload);
        assert_eq!(bug.portal.endpoint, collect.portal.endpoint);
    }

    /// `min diag upload` takes the bundle to send as its one positional, so
    /// an agent that already has a bundle does not have to collect another.
    #[test]
    fn uploading_a_bundle_collected_earlier_takes_its_path() {
        use crate::cli::{Cli, Command};
        let Some(Command::Diag(DiagArgs {
            command: DiagCommand::Upload(args),
        })) = Cli::try_parse_from(["min", "diag", "upload", "b.tar.zst"])
            .unwrap()
            .command
        else {
            panic!("`min diag upload <path>` must parse");
        };
        assert_eq!(args.path, PathBuf::from("b.tar.zst"));
        // A path is not optional: uploading "whatever is lying around" is a
        // guess, and the bundle is named after the minute it was collected.
        assert!(Cli::try_parse_from(["min", "diag", "upload"]).is_err());
    }

    /// `min diag delete <id> <token>` takes both positionals the upload
    /// printed, and the portal's address like the upload does.
    #[test]
    fn deleting_takes_the_id_and_token_the_upload_printed() {
        use crate::cli::{Cli, Command};
        let parsed = |argv: &[&str]| {
            let Some(Command::Diag(DiagArgs {
                command: DiagCommand::Delete(args),
            })) = Cli::try_parse_from(argv).unwrap().command
            else {
                panic!("`min diag delete <id> <token>` must parse: {argv:?}");
            };
            args
        };
        let args = parsed(&["min", "diag", "delete", "d-123", "tok-xyz"]);
        assert_eq!(
            (args.id.as_str(), args.token.as_str()),
            ("d-123", "tok-xyz")
        );
        assert_eq!(args.endpoint, DEFAULT_ENDPOINT);
        let args = parsed(&[
            "min",
            "diag",
            "delete",
            "d-123",
            "tok-xyz",
            "--endpoint",
            "http://localhost:8787",
        ]);
        assert_eq!(args.endpoint, "http://localhost:8787");
        // Both are required: a delete without its token would be refused
        // by the portal, so it is refused here first.
        assert!(Cli::try_parse_from(["min", "diag", "delete", "d-123"]).is_err());
    }

    #[test]
    fn a_zero_or_non_numeric_cap_is_rejected() {
        // 0 is the wire contract's "use the default" sentinel; taken
        // literally here it would bundle empty logs labelled tail-capped.
        assert!(parse(&["--log-tail-bytes", "0"]).is_err());
        assert!(parse(&["--log-tail-bytes", "5MiB"]).is_err());
        assert!(parse(&["--log-tail-bytes", "-1"]).is_err());
    }

    // ── cmd_bug integration tests ─────────────────────────────────────────

    /// Unpacks a written bundle to `bundle-relative path -> contents`.
    ///
    /// `cmd_bug` writes entries under a single top-level directory (the
    /// timestamped bundle name), so the first path component is stripped to
    /// yield the collector-relative keys the assertions use. The `root`
    /// parameter is accepted for symmetry with the `collect.rs` helper but is
    /// not used: the bundle name is timestamped and unknown to the caller.
    async fn unpack(out: &std::path::Path, _root: &str) -> BTreeMap<String, Vec<u8>> {
        let bytes = tokio::fs::read(out).await.unwrap();
        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&bytes[..]);
        let mut entries = async_tar::Archive::new(decoder).entries().unwrap();
        let mut files = BTreeMap::new();
        while let Some(entry) = entries.next().await {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let mut contents = Vec::new();
            entry.read_to_end(&mut contents).await.unwrap();
            // Drop the leading `<bundle-name>/` component.
            let key = path
                .split_once('/')
                .map(|(_, rest)| rest.to_string())
                .unwrap_or(path);
            files.insert(key, contents);
        }
        files
    }

    /// `cmd_bug` with `--no-guest` produces a valid bundle with a manifest
    /// and the expected host-side collectors.
    #[tokio::test]
    async fn cmd_bug_no_guest_produces_valid_bundle() {
        let state = tempfile::TempDir::new().unwrap();
        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        assert!(
            files.contains_key("manifest.json"),
            "bundle must contain manifest.json"
        );
        assert!(
            files.contains_key("host/system.json"),
            "bundle must contain host/system.json"
        );
        assert!(
            files.contains_key("host/terminal.json"),
            "bundle must contain host/terminal.json"
        );
        assert!(
            files.contains_key("host/env.json"),
            "bundle must contain host/env.json"
        );
        assert!(
            files.contains_key("host/dirs.txt"),
            "bundle must contain host/dirs.txt"
        );
        assert!(
            files.contains_key("project/project.json"),
            "bundle must contain project/project.json"
        );

        let manifest: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["manifest.json"]).unwrap();
        assert_eq!(manifest["schema_version"], 1);
        assert!(manifest["duration_ms"].as_u64().unwrap() > 0);
        assert!(!manifest["collected"].as_array().unwrap().is_empty());
    }

    /// `cmd_bug` with `--no-guest` records the skip reason in the manifest.
    #[tokio::test]
    async fn cmd_bug_no_guest_records_skip() {
        let state = tempfile::TempDir::new().unwrap();
        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        let manifest: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["manifest.json"]).unwrap();
        let skipped = manifest["skipped"].as_array().unwrap();
        let guest_skip = skipped
            .iter()
            .find(|s| s["what"].as_str().unwrap().starts_with("providers/"))
            .or_else(|| {
                skipped
                    .iter()
                    .find(|s| s["reason"].as_str().unwrap().contains("no-guest"))
            });
        assert!(
            guest_skip.is_some(),
            "manifest must record that guest collection was skipped: {skipped:?}"
        );
    }

    /// `cmd_bug` with a state dir that has a `logs/` directory collects log
    /// tails.
    #[tokio::test]
    async fn cmd_bug_collects_log_tails_when_log_dir_exists() {
        let state = tempfile::TempDir::new().unwrap();
        let log_dir = state.path().join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("minimald.log"), b"daemon log content\n").unwrap();
        std::fs::write(log_dir.join("minvmd.log"), b"vmm log content\n").unwrap();

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        assert!(
            files.contains_key("logs/minimald.log"),
            "bundle must contain minimald.log"
        );
        assert!(
            files.contains_key("logs/minvmd.log"),
            "bundle must contain minvmd.log"
        );
        assert_eq!(
            &files["logs/minimald.log"][..],
            b"daemon log content\n",
            "log content must be captured verbatim"
        );
    }

    /// `cmd_bug` with a missing log directory records the absence as a skip,
    /// not an error.
    #[tokio::test]
    async fn cmd_bug_missing_log_dir_is_skip_not_error() {
        let state = tempfile::TempDir::new().unwrap();
        // No logs/ directory at all.

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        let manifest: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["manifest.json"]).unwrap();
        let skipped = manifest["skipped"].as_array().unwrap();
        let log_skip = skipped
            .iter()
            .find(|s| s["what"].as_str().unwrap() == "logs/");
        assert!(
            log_skip.is_some(),
            "missing log dir must be recorded as a skip: {skipped:?}"
        );
        assert!(
            log_skip.unwrap()["reason"]
                .as_str()
                .unwrap()
                .contains("no log directory"),
            "skip reason must explain absence"
        );
    }

    /// `cmd_bug` with a state dir that has host directories records
    /// host files.
    #[tokio::test]
    async fn cmd_bug_collects_host_files() {
        let state = tempfile::TempDir::new().unwrap();
        let host_dir = state.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();
        // A minvmd.toml so the host-files collector has something to
        // read.
        std::fs::write(
            host_dir.join("minvmd.toml"),
            b"state = \"running\"\npid = 42\n",
        )
        .unwrap();

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        assert!(
            files.contains_key("providers/local-minvmd0/dir-listing.txt"),
            "bundle must contain provider dir listing"
        );
        assert!(
            files.contains_key("providers/local-minvmd0/minvmd.toml"),
            "bundle must contain minvmd.toml"
        );
    }

    /// `cmd_bug` with a state dir that has no hosts records the absence
    /// as a skip.
    #[tokio::test]
    async fn cmd_bug_no_hosts_is_skip() {
        let state = tempfile::TempDir::new().unwrap();
        // No providers/ directory.

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        let manifest: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["manifest.json"]).unwrap();
        let skipped = manifest["skipped"].as_array().unwrap();
        let hosts_skip = skipped
            .iter()
            .find(|s| s["what"].as_str().unwrap() == "providers/");
        assert!(
            hosts_skip.is_some(),
            "no providers must be recorded as a skip: {skipped:?}"
        );
    }

    /// `cmd_bug` with `--no-guest` records the skip for each host.
    #[tokio::test]
    async fn cmd_bug_no_guest_records_per_host_skip() {
        let state = tempfile::TempDir::new().unwrap();
        let host_dir = state.path().join("providers").join("local-minvmd0");
        std::fs::create_dir_all(&host_dir).unwrap();

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        assert!(
            files.contains_key("providers/local-minvmd0/guest/error.txt"),
            "bundle must contain guest skip record"
        );
        let error_txt =
            String::from_utf8(files["providers/local-minvmd0/guest/error.txt"].clone()).unwrap();
        assert!(
            error_txt.contains("no-guest"),
            "guest skip must mention --no-guest: {error_txt}"
        );
    }

    /// `cmd_bug` with `--log-tail-bytes` set to a small value tail-caps
    /// large log files.
    #[tokio::test]
    async fn cmd_bug_tail_caps_large_logs() {
        let state = tempfile::TempDir::new().unwrap();
        let log_dir = state.path().join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        // A log file larger than the cap, with the first and last 1024 bytes
        // made of different characters: a read from the head would fail the
        // tail assertion below, so this test can tell the two apart.
        let mut content = vec![b'H'; 1024];
        content.extend(std::iter::repeat_n(b'T', 1024));
        std::fs::write(log_dir.join("minimald.log"), &content).unwrap();

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: 1024,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        let log_contents = &files["logs/minimald.log"];
        assert_eq!(
            log_contents.len(),
            1024,
            "log must be tail-capped to 1024 bytes"
        );
        // The tail of the file (its last 1024 bytes, all 'T's — the 'H' head
        // must not have been captured).
        assert!(
            log_contents.iter().all(|&b| b == b'T'),
            "tail-capped content must be the last bytes of the file: {log_contents:?}"
        );

        let manifest: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["manifest.json"]).unwrap();
        let collected = manifest["collected"].as_array().unwrap();
        let log_entry = collected
            .iter()
            .find(|e| e["path"].as_str().unwrap() == "logs/minimald.log")
            .unwrap();
        assert_eq!(
            log_entry["redaction"].as_str().unwrap(),
            "tail-capped",
            "large log must be marked tail-capped"
        );
    }

    /// `cmd_bug` with a config dir that has a `config.toml` collects it
    /// redacted. `--config-dir` names the *parent* of the `minimal/`
    /// subdirectory, so the file lives at `<config-dir>/minimal/config.toml`.
    #[tokio::test]
    async fn cmd_bug_collects_config_redacted() {
        let state = tempfile::TempDir::new().unwrap();
        let config_parent = state.path().join("config");
        let config_dir = config_parent.join("minimal");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.toml"),
            b"token = \"secret-value\"\n",
        )
        .unwrap();

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            config_dir: Some(config_parent),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        assert!(
            files.contains_key("config/config.toml.redacted"),
            "bundle must contain redacted config"
        );
        let redacted = String::from_utf8(files["config/config.toml.redacted"].clone()).unwrap();
        assert!(
            !redacted.contains("secret-value"),
            "redacted config must not contain the secret: {redacted}"
        );
    }

    /// `cmd_bug` with a state dir that has a `state/` subdirectory collects
    /// a state listing.
    #[tokio::test]
    async fn cmd_bug_collects_state_listing() {
        let state = tempfile::TempDir::new().unwrap();
        // Create a minimal state structure.
        std::fs::create_dir_all(state.path().join("sessions")).unwrap();
        std::fs::write(state.path().join("sessions").join("active"), b"session-1\n").unwrap();

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        assert!(
            files.contains_key("state/listing.txt"),
            "bundle must contain state listing"
        );
    }

    /// `cmd_bug` with a state dir that has a `mesh-enrolment` file collects
    /// it under `config/mesh-enrolment`.
    #[tokio::test]
    async fn cmd_bug_collects_mesh_enrolment() {
        let state = tempfile::TempDir::new().unwrap();
        std::fs::write(
            state.path().join("mesh-enrolment"),
            b"mesh enrolment data\n",
        )
        .unwrap();

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        assert!(
            files.contains_key("config/mesh-enrolment"),
            "bundle must contain mesh-enrolment under config/"
        );
        assert_eq!(
            &files["config/mesh-enrolment"][..],
            b"mesh enrolment data\n",
            "mesh-enrolment must be captured verbatim"
        );
    }

    /// `cmd_bug` with no `mesh-enrolment` file omits it without error: an
    /// un-enrolled install is a normal state, not a finding.
    #[tokio::test]
    async fn cmd_bug_missing_mesh_enrolment_is_absent_not_error() {
        let state = tempfile::TempDir::new().unwrap();
        // No mesh-enrolment file.

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        assert!(
            !files.contains_key("config/mesh-enrolment"),
            "an un-enrolled install must not produce a mesh-enrolment entry"
        );
        let manifest: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["manifest.json"]).unwrap();
        // Scoped to mesh-enrolment on purpose: the manifest's error list is
        // fed by every host collector (net, procs, power read the live
        // system), and this test's subject is only the missing-enrolment
        // handling. An error from an unrelated collector must not fail it.
        let errors = manifest["errors"].as_array().unwrap();
        assert!(
            !errors
                .iter()
                .any(|e| e.to_string().contains("mesh-enrolment")),
            "missing mesh-enrolment must not be recorded as an error: {errors:?}"
        );
    }

    /// `cmd_bug` with a `config/loadouts/` directory under the resolved
    /// config dir collects loadout definitions.
    #[tokio::test]
    async fn cmd_bug_collects_loadout_definitions() {
        let state = tempfile::TempDir::new().unwrap();
        // `--config-dir` names the *parent* of the `minimal/` subdirectory.
        let loadouts_dir = state.path().join("minimal").join("loadouts");
        std::fs::create_dir_all(&loadouts_dir).unwrap();
        std::fs::write(loadouts_dir.join("default.toml"), b"name = \"default\"\n").unwrap();

        let out_dir = tempfile::TempDir::new().unwrap();
        let out = out_dir.path().join("diag.tar.zst");

        let global = GlobalArgs {
            minimal_dir: Some(state.path().to_path_buf()),
            config_dir: Some(state.path().to_path_buf()),
            ..Default::default()
        };
        let args = BugArgs {
            output: Some(out.clone()),
            no_guest: true,
            guest_timeout_secs: 60,
            log_tail_bytes: diagnostics::LOG_TAIL_CAP,
            upload: false,
            portal: PortalArgs {
                context: None,
                security: false,
                endpoint: DEFAULT_ENDPOINT.to_string(),
            },
        };

        cmd_bug(&global, args).await.unwrap();

        let files = unpack(&out, "r").await;
        assert!(
            files.contains_key("config/loadouts/default.toml.redacted"),
            "bundle must contain redacted loadout definition"
        );
    }
}
