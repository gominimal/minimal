//! Fetches the daemon's own diagnostic bundle for `min bug` and stores it raw, so what the daemon
//! said stays distinct from what the host saw. When the daemon cannot be reached, reads the data
//! volume image instead.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use serde::Serialize;
use tokio::io::AsyncReadExt as _;
use tokio_stream::StreamExt as _;

use crate::client::Client;
use diagnostics::{BundleWriter, LOG_TAIL_CAP, Redaction};

pub const GUEST_BUNDLE_MAX_BYTES: usize = 256 * 1024 * 1024;

const DEBUGFS_TIMEOUT: Duration = Duration::from_secs(10);
/// `rdump` writes the whole `/logs` tree before any per-file cap applies, so this bounds the host
/// disk it stages.
const VOLUME_HARVEST_MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Homebrew keeps e2fsprogs keg-only, and `/sbin` is not on a non-root user's `PATH`. A bare
/// `debugfs` lookup then fails with ENOENT on exec, which reads as a missing tool.
const DEBUGFS_FALLBACK_PATHS: [&str; 4] = [
    "/opt/homebrew/opt/e2fsprogs/sbin/debugfs",
    "/usr/local/opt/e2fsprogs/sbin/debugfs",
    "/usr/sbin/debugfs",
    "/sbin/debugfs",
];

/// Falls back to the bare name when nothing is found, so an "unavailable" diagnosis still comes
/// from a real exec attempt.
async fn debugfs_program() -> PathBuf {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let candidates = std::env::split_paths(&path_var)
        .map(|dir| dir.join("debugfs"))
        .chain(DEBUGFS_FALLBACK_PATHS.iter().map(PathBuf::from));
    for candidate in candidates {
        if tokio::fs::metadata(&candidate)
            .await
            .is_ok_and(|m| m.is_file())
        {
            return candidate;
        }
    }
    PathBuf::from("debugfs")
}

// A malicious or corrupt daemon must not make `min bug` decode an unbounded amount from the blob it
// hands over. The blob is stored raw either way, and verification only decides whether the manifest
// records it as trustworthy. The decode streams into a sink that counts the bytes and drops them,
// and it stops when a cap trips.

/// Bounds the header dimension of a bomb, which the byte budget does not charge for.
const NESTED_MAX_ENTRIES: usize = 10_000;
const NESTED_EXPANSION_RATIO: u64 = 4;
/// Below this the ratio is not a meaningful bomb signal. Real diagnostic content expands about 15x,
/// so a 4x budget alone rejects healthy bundles. A bundle past about 17 MiB compressed outgrows
/// this floor, fails the size check and is stored unverified.
const NESTED_MIN_BUDGET: u64 = 256 * 1024 * 1024;
const NESTED_MAX_DECOMPRESSED: u64 = 1024 * 1024 * 1024;
/// Headroom over the content budget for the tar headers and padding it does not charge for. Without
/// it the stream cap trips before the per-entry accounting and an oversize bundle is reported as an
/// unreadable stream.
const NESTED_STREAM_SLACK: u64 = (NESTED_MAX_ENTRIES as u64 + 1) * 1024;

/// Only `BundleWithDaemonLogs` may be named as the carrier of `logs/minimald.log*`. Naming a
/// carrier that lacks them is a manifest claim the archive does not back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestOutcome {
    BundleWithDaemonLogs,
    /// The download was truncated, verification failed, or the stream had no `logs/minimald.log*`
    /// entry.
    BundleUnconfirmed,
    NoBundle,
}

/// Only meaningful for a verification that ran to completion. The checks return the instant a cap
/// trips, so a failed verdict has seen only a prefix of the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonLogs {
    Present,
    Absent,
}

/// The daemon streams rootless, so nested entries are bare paths with no bundle-name directory
/// above them.
const NESTED_DAEMON_LOG_PREFIX: &str = "logs/minimald.log";

pub async fn collect(
    w: &mut BundleWriter,
    host: &str,
    host_dir: &Path,
    client: &mut Client,
    timeout: Duration,
) -> Result<GuestOutcome, anyhow::Error> {
    let started = Instant::now();
    let req = minimald_rpc::DiagBundleRequest::default();

    let result = tokio::time::timeout(
        timeout,
        client.download_diag_bundle(&req, GUEST_BUNDLE_MAX_BYTES),
    )
    .await;

    let dest = format!("providers/{host}/guest/daemon-diag.tar.zst");
    let failure = match result {
        Ok(Ok((bytes, truncated))) => {
            // Record the bundle even when it fails verification, since it is still the only word
            // from the daemon.
            let verdict = verify_nested_bundle(&bytes).await;
            let redaction = if truncated {
                Redaction::Truncated
            } else {
                Redaction::None
            };
            w.add_bytes(&dest, &bytes, redaction).await?;
            return Ok(match verdict {
                // A truncated download is never a confirmed carrier, because the lost tail may
                // hold the logs.
                Ok(DaemonLogs::Present) if !truncated => GuestOutcome::BundleWithDaemonLogs,
                Ok(_) => GuestOutcome::BundleUnconfirmed,
                Err(failed) => {
                    w.error(
                        format!("guest.{host}.verify"),
                        format!("nested bundle stored unverified — {failed}"),
                        started.elapsed(),
                    );
                    GuestOutcome::BundleUnconfirmed
                }
            });
        }
        Ok(Err(e)) => format!("guest bundle download failed: {e:#}"),
        Err(_) => format!("guest bundle download timed out after {timeout:?}"),
    };

    w.error(format!("guest.{host}"), &failure, started.elapsed());
    w.add_bytes(
        &format!("providers/{host}/guest/error.txt"),
        failure.as_bytes(),
        Redaction::None,
    )
    .await?;
    volume_fallback(w, host, host_dir)
        .await
        .map(|()| GuestOutcome::NoBundle)
}

/// Byte accounting covers entry content only. Tar headers and padding are bounded by
/// [`NESTED_MAX_ENTRIES`] instead.
async fn verify_nested_bundle(bytes: &[u8]) -> Result<DaemonLogs, String> {
    // `clamp` cannot panic here: the floor is a compile-time constant below the
    // ceiling (256 MiB < 1 GiB).
    let budget = (bytes.len() as u64)
        .saturating_mul(NESTED_EXPANSION_RATIO)
        .clamp(NESTED_MIN_BUDGET, NESTED_MAX_DECOMPRESSED);

    let decoder = async_compression::tokio::bufread::ZstdDecoder::new(bytes);
    // `async_tar` reads GNU longname and PAX extension bodies to completion inside `entries()`
    // before yielding their entry, so those bytes bypass the byte budget and the entry count.
    // Capping the decompressed stream at its source is the only bound that covers them. The cap
    // sits above the budget by the tar structure's headroom, because headers come out of the same
    // allowance.
    let limited =
        tokio::io::AsyncReadExt::take(decoder, budget.saturating_add(NESTED_STREAM_SLACK));
    let mut entries = async_tar::Archive::new(limited)
        .entries()
        .map_err(|e| format!("decode check: not a readable tar stream: {e}"))?;

    let mut decompressed: u64 = 0;
    let mut count: usize = 0;
    let mut has_manifest = false;
    let mut has_daemon_logs = false;
    while let Some(entry) = entries.next().await {
        let entry =
            entry.map_err(|e| format!("decode check: entry {} unreadable: {e}", count + 1))?;
        count += 1;
        if count > NESTED_MAX_ENTRIES {
            return Err(format!(
                "entry-count check: more than {NESTED_MAX_ENTRIES} entries"
            ));
        }
        // Both observations require a *regular file*: a directory or symlink
        // wearing the name is not the thing a reader would be sent to find.
        if entry.header().entry_type().is_file()
            && let Ok(path) = entry.path()
        {
            has_manifest |= path.as_os_str() == std::ffi::OsStr::new("manifest.json");
            has_daemon_logs |= path.to_string_lossy().starts_with(NESTED_DAEMON_LOG_PREFIX);
        }
        // One byte past what is left of the budget: enough to observe the
        // breach, never enough to be one.
        let room = budget - decompressed;
        decompressed += tokio::io::copy(&mut entry.take(room + 1), &mut tokio::io::sink())
            .await
            .map_err(|e| format!("decode check: entry {count} body unreadable: {e}"))?;
        if decompressed > budget {
            return Err(format!(
                "size check: decompressed past the {budget}-byte budget \
                 ({NESTED_EXPANSION_RATIO}x of {} compressed, clamped to \
                 [{NESTED_MIN_BUDGET}, {NESTED_MAX_DECOMPRESSED}])",
                bytes.len()
            ));
        }
    }
    if !has_manifest {
        return Err("manifest check: no manifest.json in the nested bundle".to_string());
    }
    Ok(if has_daemon_logs {
        DaemonLogs::Present
    } else {
        DaemonLogs::Absent
    })
}

#[derive(Serialize)]
struct VolumeMeta {
    path: String,
    exists: bool,
    bytes: Option<u64>,
    allocated_bytes: Option<u64>,
    mtime_unix: Option<u64>,
}

/// Used when the daemon's own bundle could not be fetched. The data volume is plain ext4 and safe
/// to read read-only while the VM runs.
pub async fn volume_fallback(
    w: &mut BundleWriter,
    host: &str,
    host_dir: &Path,
) -> Result<(), anyhow::Error> {
    let image = host_dir.join("data-vol.raw");
    // Absent and unreadable are different diagnoses and must not both show as `exists: false`.
    let meta = match tokio::fs::metadata(&image).await {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            w.error(
                format!("guest.{host}.volume_fallback"),
                format!("stat {}: {e}", image.display()),
                std::time::Duration::ZERO,
            );
            None
        }
    };
    let info = VolumeMeta {
        path: image.display().to_string(),
        exists: meta.is_some(),
        bytes: meta.as_ref().map(std::fs::Metadata::len),
        allocated_bytes: meta
            .as_ref()
            .map(|m| std::os::unix::fs::MetadataExt::blocks(m) * 512),
        mtime_unix: meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs()),
    };
    let json = serde_json_lenient::to_vec_pretty(&info).context("serializing volume meta")?;
    w.add_bytes(
        &format!("providers/{host}/guest/volume-meta.json"),
        &json,
        Redaction::None,
    )
    .await?;
    if meta.is_none() {
        return Ok(());
    }

    let dest_dir = format!("providers/{host}/guest/volume-logs");
    // The hint quotes the resolved path, not one that depends on the reader's `PATH`.
    let debugfs = debugfs_program().await;
    let hint = format!(
        "harvest offline with: {} -c -R 'rdump /logs .' {}",
        debugfs.display(),
        image.display()
    );
    // The deadline bounds only how long `rdump` runs, not how much it writes, so size `/logs` first
    // and decline a harvest that does not fit.
    match logs_tree_bytes(&debugfs, &image).await {
        Ok(total) if total > VOLUME_HARVEST_MAX_BYTES => {
            w.skip(
                &dest_dir,
                format!(
                    "/logs is {total} bytes, over the {VOLUME_HARVEST_MAX_BYTES}-byte \
                     harvest budget — not spending that much host disk here; {hint}"
                ),
            );
            return Ok(());
        }
        Ok(_) => {}
        // Unsized is not a reason to refuse: `ls -l` may fail on a corrupt
        // image that `rdump` can still salvage something from, and that is
        // exactly the case this fallback exists for. The deadline still caps it.
        Err(e) => w.skip(
            format!("{dest_dir}/.size-check"),
            format!("could not size /logs before harvesting ({e}); proceeding"),
        ),
    }

    let tmp = tempfile::TempDir::new().context("tempdir for volume harvest")?;
    let rdump = format!("rdump /logs {}", tmp.path().display());
    let result = tokio::time::timeout(
        DEBUGFS_TIMEOUT,
        tokio::process::Command::new(&debugfs)
            .args(["-c", "-R", &rdump])
            .arg(&image)
            // On timeout the dropped future must not leave debugfs scanning a
            // large image after its target TempDir is gone.
            .kill_on_drop(true)
            .output(),
    )
    .await;
    match result {
        Ok(Ok(out)) => {
            let harvested = harvest_dir(w, &dest_dir, &tmp.path().join("logs")).await;
            // Only treat as successful if debugfs succeeded (zero exit) AND files
            // were harvested; a nonzero exit means the dump may be partial/corrupt.
            if !out.status.success() {
                let code = out.status.code().unwrap_or(-1);
                let first_err = String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .next()
                    .unwrap_or("no stderr")
                    .to_string();
                w.skip(
                    &dest_dir,
                    format!("debugfs exited with code {code} ({first_err}); {hint}"),
                );
            } else if harvested == 0 {
                let first_err = String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .next()
                    .unwrap_or("no debugfs output")
                    .to_string();
                w.skip(
                    &dest_dir,
                    format!("debugfs harvested nothing ({first_err}); {hint}"),
                );
            }
        }
        Ok(Err(e)) => w.skip(&dest_dir, format!("debugfs unavailable ({e}); {hint}")),
        Err(_) => w.skip(
            &dest_dir,
            format!("debugfs timed out after {DEBUGFS_TIMEOUT:?}; {hint}"),
        ),
    }
    Ok(())
}

/// `ls -l` prints the mode in column 2 and the size in column 6. Only `100***` rows (regular
/// files) count, because directories and `.`/`..` carry sizes that are not payload. Rows that do
/// not parse are ignored, since this is a pre-flight estimate.
async fn logs_tree_bytes(debugfs: &Path, image: &Path) -> Result<u64, String> {
    let out = tokio::time::timeout(
        DEBUGFS_TIMEOUT,
        tokio::process::Command::new(debugfs)
            .args(["-c", "-R", "ls -l /logs"])
            .arg(image)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| format!("timed out after {DEBUGFS_TIMEOUT:?}"))?
    .map_err(|e| e.to_string())?;

    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            match cols.as_slice() {
                [_, mode, ..] if !mode.starts_with("100") => None,
                [_, _, _, _, _, size, ..] => size.parse::<u64>().ok(),
                _ => None,
            }
        })
        .sum())
}

async fn harvest_dir(w: &mut BundleWriter, dest_dir: &str, src: &Path) -> usize {
    let Ok(mut entries) = tokio::fs::read_dir(src).await else {
        return 0;
    };
    let mut added = 0usize;
    while let Ok(Some(entry)) = entries.next_entry().await {
        if !entry.file_type().await.is_ok_and(|t| t.is_file()) {
            continue;
        }
        let dest = format!("{dest_dir}/{}", entry.file_name().to_string_lossy());
        match w.add_file_tail(&dest, &entry.path(), LOG_TAIL_CAP).await {
            Ok(()) => added += 1,
            Err(e) => w.skip(&dest, format!("unreadable: {e}")),
        }
    }
    added
}

pub async fn record_skipped(
    w: &mut BundleWriter,
    host: &str,
    reason: &str,
) -> Result<(), anyhow::Error> {
    w.add_bytes(
        &format!("providers/{host}/guest/error.txt"),
        reason.as_bytes(),
        Redaction::None,
    )
    .await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;

    pub(crate) async fn pack(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let encoder = async_compression::tokio::write::ZstdEncoder::new(Vec::new());
        let mut builder = async_tar::Builder::new(encoder);
        for (path, contents) in entries {
            let mut header = async_tar::Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(async_tar::EntryType::Regular);
            header.set_cksum();
            builder
                .append_data(&mut header, path, *contents)
                .await
                .unwrap();
        }
        let mut encoder = builder.into_inner().await.unwrap();
        encoder.shutdown().await.unwrap();
        encoder.into_inner()
    }

    #[tokio::test]
    async fn a_well_formed_bundle_verifies() {
        let bytes = pack(&[("meta.json", b"{}"), ("manifest.json", b"{}")]).await;
        verify_nested_bundle(&bytes).await.unwrap();
    }

    #[tokio::test]
    async fn a_bundle_expanding_past_64_mib_verifies() {
        let body = vec![0u8; 80 * 1024 * 1024];
        let bytes = pack(&[("manifest.json", b"{}"), ("logs/minimald.log", &body)]).await;
        verify_nested_bundle(&bytes).await.unwrap();
    }

    #[tokio::test]
    async fn a_bundle_without_a_manifest_fails_the_manifest_check() {
        let bytes = pack(&[("meta.json", b"{}"), ("logs/minimald.log", b"hi")]).await;
        let err = verify_nested_bundle(&bytes).await.unwrap_err();
        assert!(err.starts_with("manifest check:"), "got: {err}");
    }

    #[tokio::test]
    async fn a_decompression_bomb_fails_the_size_check() {
        let bomb = vec![0u8; (NESTED_MIN_BUDGET + 8 * 1024 * 1024) as usize];
        let bytes = pack(&[("manifest.json", b"{}"), ("bomb.bin", &bomb)]).await;
        assert!(
            (bytes.len() as u64).saturating_mul(NESTED_EXPANSION_RATIO) < NESTED_MIN_BUDGET,
            "test bomb must compress below the budget floor, got {} bytes",
            bytes.len()
        );
        let err = verify_nested_bundle(&bytes).await.unwrap_err();
        assert!(err.starts_with("size check:"), "got: {err}");
    }

    #[tokio::test]
    async fn too_many_entries_fails_the_entry_check() {
        let names: Vec<String> = (0..=NESTED_MAX_ENTRIES).map(|i| format!("f{i}")).collect();
        let entries: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
        let bytes = pack(&entries).await;
        let err = verify_nested_bundle(&bytes).await.unwrap_err();
        assert!(err.starts_with("entry-count check:"), "got: {err}");
    }

    #[tokio::test]
    async fn a_pax_extension_bomb_is_stopped_by_the_stream_cap() {
        let body = vec![0u8; (NESTED_MIN_BUDGET + NESTED_STREAM_SLACK + 8 * 1024 * 1024) as usize];
        let encoder = async_compression::tokio::write::ZstdEncoder::new(Vec::new());
        let mut builder = async_tar::Builder::new(encoder);
        let mut header = async_tar::Header::new_ustar();
        header.set_path("PaxHeaders/bomb").unwrap();
        header.set_entry_type(async_tar::EntryType::XHeader);
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &body[..]).await.unwrap();
        let mut encoder = builder.into_inner().await.unwrap();
        encoder.shutdown().await.unwrap();
        let bytes = encoder.into_inner();

        assert!(
            (bytes.len() as u64).saturating_mul(NESTED_EXPANSION_RATIO) < NESTED_MIN_BUDGET,
            "the bomb must compress below the budget floor, got {} bytes",
            bytes.len()
        );
        let err = verify_nested_bundle(&bytes).await.unwrap_err();
        assert!(err.starts_with("decode check:"), "got: {err}");
    }

    #[tokio::test]
    async fn verification_reports_whether_the_daemon_logs_are_present() {
        let with = pack(&[
            ("manifest.json", b"{}"),
            ("logs/minimald.log.2026-07-16", b"guest daemon log\n"),
        ])
        .await;
        assert_eq!(
            verify_nested_bundle(&with).await.unwrap(),
            DaemonLogs::Present
        );

        let without = pack(&[
            ("manifest.json", b"{}"),
            ("logs/minvmd.log.2026-07-16", b"host daemon log\n"),
        ])
        .await;
        assert_eq!(
            verify_nested_bundle(&without).await.unwrap(),
            DaemonLogs::Absent
        );
    }

    #[tokio::test]
    async fn a_truncated_stream_fails_the_decode_check() {
        let bytes = pack(&[("manifest.json", b"{}"), ("logs/a.log", &[b'x'; 4096])]).await;
        let err = verify_nested_bundle(&bytes[..bytes.len() / 2])
            .await
            .unwrap_err();
        assert!(err.starts_with("decode check:"), "got: {err}");
    }

    #[tokio::test]
    async fn volume_fallback_records_meta_for_a_missing_image() {
        let tmp = tempfile::TempDir::new().unwrap();
        let out = tmp.path().join("b.tar.zst");
        let mut w = BundleWriter::create(&out, "r", "v").await.unwrap();
        volume_fallback(&mut w, "local-minvmd0", tmp.path())
            .await
            .unwrap();
        w.finish(chrono::Utc::now(), Duration::ZERO).await.unwrap();

        let bytes = tokio::fs::read(&out).await.unwrap();
        let mut entries = async_tar::Archive::new(
            async_compression::tokio::bufread::ZstdDecoder::new(&bytes[..]),
        )
        .entries()
        .unwrap();
        let mut meta = None;
        while let Some(entry) = entries.next().await {
            let mut entry = entry.unwrap();
            if entry.path().unwrap().ends_with("volume-meta.json") {
                let mut buf = Vec::new();
                entry.read_to_end(&mut buf).await.unwrap();
                meta = Some(
                    serde_json_lenient::from_slice::<serde_json_lenient::Value>(&buf).unwrap(),
                );
            }
        }
        assert_eq!(meta.expect("volume-meta.json")["exists"], false);
    }
}
