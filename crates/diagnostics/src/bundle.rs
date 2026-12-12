//! Tar+zstd writer for diagnostic bundles.
//!
//! File mode (`create`) writes an owner-only file with entries under one top-level directory.
//! Stream mode (`stream`) writes entries at the archive top level. Both modes append the manifest
//! last, so a run whose collectors all failed still produces a valid archive.

use std::path::Path;

use anyhow::Context as _;
use async_compression::tokio::write::ZstdEncoder;
use async_tar::{Builder, EntryType, Header};
use tokio::io::{AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::manifest::{
    CollectedEntry, CollectorError, Manifest, ProjectScope, Redaction, SkippedEntry,
};

/// Default per-file tail cap for bundled logs.
///
/// `add_file_tail` buffers a whole tail in memory and a bundle collects up to about 16 log files,
/// so this value sets peak allocation per file and bounds extraction at about 512 MiB.
pub const LOG_TAIL_CAP: u64 = 32 * 1024 * 1024;

/// Largest per-file tail cap [`BundleWriter::add_file_tail`] can honor.
///
/// `add_file_tail` seeks `-(cap as i64)` from the end, so a cap past `i64::MAX` is a nonsense
/// seek, and any very large cap is an unbounded read into memory. A caller that takes this value
/// from a user must reject anything above it rather than clamp, because a clamped cap reports
/// success while capturing less than was asked for.
pub const MAX_LOG_TAIL_BYTES: u64 = 64 * 1024 * 1024;

/// The default must leave room to ask for more, or a knob validated against
/// [`MAX_LOG_TAIL_BYTES`] can only go down.
const _: () = assert!(LOG_TAIL_CAP * 2 <= MAX_LOG_TAIL_BYTES);

mod sealed {
    pub trait Sealed {}
    impl Sealed for tokio::fs::File {}
    impl Sealed for tokio::io::DuplexStream {}
}

/// A writer a [`BundleWriter`] can finalize.
///
/// Sealed. `async_tar::Builder` requires `Sync`, so a bundle cannot wrap a non-`Sync` transport
/// writer directly. Daemons pump through a [`tokio::io::DuplexStream`] instead.
pub trait BundleSink: AsyncWrite + Unpin + Send + Sync + sealed::Sealed {
    #[doc(hidden)]
    fn finalize(self) -> impl Future<Output = std::io::Result<()>> + Send
    where
        Self: Sized;
}

impl BundleSink for tokio::fs::File {
    /// Durability matters for a file artifact: flush and fsync.
    async fn finalize(mut self) -> std::io::Result<()> {
        self.flush().await?;
        self.sync_all().await
    }
}

impl BundleSink for tokio::io::DuplexStream {
    /// A pipe has no durability to guarantee; flush and half-close so the
    /// reading side sees EOF.
    async fn finalize(mut self) -> std::io::Result<()> {
        self.flush().await?;
        self.shutdown().await
    }
}

pub struct BundleWriter<W: BundleSink = tokio::fs::File> {
    tar: Builder<ZstdEncoder<W>>,
    /// Top-level directory for every entry; `None` in stream mode (rootless).
    root: Option<String>,
    /// Producer version recorded in the manifest.
    version: String,
    /// The project the bundle is attributable to; [`ProjectScope::unrecorded`] until set.
    project: ProjectScope,
    collected: Vec<CollectedEntry>,
    skipped: Vec<SkippedEntry>,
    errors: Vec<CollectorError>,
    /// Set for the duration of a tar write and cleared once it completes.
    /// A writer observed with this still set was dropped mid-record — see
    /// [`BundleWriter::append`].
    writing: bool,
}

impl BundleWriter<tokio::fs::File> {
    /// Creates the output file at `out_path`, with `root` as the single top-level directory inside
    /// the archive.
    pub async fn create(out_path: &Path, root: &str, version: &str) -> Result<Self, anyhow::Error> {
        // 0600: the bundle carries session records and process state, and lands in the cwd by
        // default.
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file = opts
            .open(out_path)
            .await
            .with_context(|| format!("creating {}", out_path.display()))?;
        // mode() only applies when create() makes the file; a pre-existing
        // 0644 file keeps its bits, so pin them explicitly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .await
                .with_context(|| format!("securing {}", out_path.display()))?;
        }
        Ok(Self::new(file, Some(root.to_string()), version))
    }
}

impl<W: BundleSink> BundleWriter<W> {
    /// Streams the archive through `writer` with entries at the top level and no root directory.
    /// Consumers of a nested bundle do exact-key lookups like `meta.json`.
    pub fn stream(writer: W, version: &str) -> Self {
        Self::new(writer, None, version)
    }

    fn new(writer: W, root: Option<String>, version: &str) -> Self {
        Self {
            tar: Builder::new(ZstdEncoder::new(writer)),
            root,
            version: version.to_string(),
            project: ProjectScope::unrecorded(),
            collected: Vec::new(),
            skipped: Vec::new(),
            errors: Vec::new(),
            writing: false,
        }
    }

    /// Adds `bytes` at `path` (bundle-relative) and records it in the
    /// manifest with the given redaction level.
    pub async fn add_bytes(
        &mut self,
        path: &str,
        bytes: &[u8],
        redaction: Redaction,
    ) -> Result<(), anyhow::Error> {
        self.append(path, bytes).await?;
        self.collected.push(CollectedEntry {
            path: path.to_string(),
            redaction,
            bytes: bytes.len() as u64,
        });
        Ok(())
    }

    /// Copies up to the last `cap` bytes of `src` to `path`, scrubbed line by line through
    /// [`crate::redact::scrub_secrets`] and [`crate::redact::mask_exec_record_line`].
    ///
    /// The manifest records [`Redaction::TailCapped`] for a file over the cap, and
    /// [`Redaction::Scrubbed`] or [`Redaction::TailCappedScrubbed`] when any line changed.
    pub async fn add_file_tail(
        &mut self,
        path: &str,
        src: &Path,
        cap: u64,
    ) -> Result<(), anyhow::Error> {
        self.add_tail_scrubbed(path, src, cap, scrub_lines).await
    }

    /// [`add_file_tail`](Self::add_file_tail) for a telemetry spool file:
    /// each line goes through [`crate::redact::scrub_spool_line`] with
    /// `header_values` before the log scrub, so neither an exporter header
    /// value nor a secret-shaped attribute's value reaches the bundle.
    pub async fn add_spool_tail(
        &mut self,
        path: &str,
        src: &Path,
        cap: u64,
        header_values: &[String],
    ) -> Result<(), anyhow::Error> {
        self.add_tail_scrubbed(path, src, cap, |b| scrub_spool_lines(b, header_values))
            .await
    }

    async fn add_tail_scrubbed(
        &mut self,
        path: &str,
        src: &Path,
        cap: u64,
        scrub: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Result<(), anyhow::Error> {
        let (mut file, meta) = open_regular_nofollow(src).await?;
        let len = meta.len();
        let capped = len > cap;
        if capped {
            use tokio::io::AsyncSeekExt as _;
            file.seek(std::io::SeekFrom::End(-(cap as i64)))
                .await
                .with_context(|| format!("seeking {}", src.display()))?;
        }
        // Bound the read at the reader, not just the seek: the file may be a
        // live log appended to between the stat and the read.
        let mut contents = Vec::with_capacity(len.min(cap) as usize);
        (&mut file)
            .take(cap)
            .read_to_end(&mut contents)
            .await
            .with_context(|| format!("reading {}", src.display()))?;

        let scrubbed = scrub(&contents);
        let was_scrubbed = scrubbed != contents;
        let redaction = match (capped, was_scrubbed) {
            (true, true) => Redaction::TailCappedScrubbed,
            (true, false) => Redaction::TailCapped,
            (false, true) => Redaction::Scrubbed,
            (false, false) => Redaction::None,
        };
        self.add_bytes(path, &scrubbed, redaction).await
    }

    /// Records something withheld from the bundle.
    pub fn skip(&mut self, what: impl Into<String>, reason: impl Into<String>) {
        self.skipped.push(SkippedEntry {
            what: what.into(),
            reason: reason.into(),
        });
    }

    /// Records a failed collector; the bundle carries on without it.
    pub fn error(
        &mut self,
        collector: impl Into<String>,
        error: impl std::fmt::Display,
        duration: std::time::Duration,
    ) {
        self.errors.push(CollectorError {
            collector: collector.into(),
            error: error.to_string(),
            duration_ms: duration.as_millis() as u64,
        });
    }

    /// Records the project this bundle was collected from, or an
    /// [unknown][ProjectScope::Unknown] scope that carries the reason.
    pub fn set_project(&mut self, project: ProjectScope) {
        self.project = project;
    }

    pub fn error_count(&self) -> usize {
        self.errors.len()
    }

    pub fn entry_count(&self) -> usize {
        self.collected.len()
    }

    /// Writes `manifest.json` from the accumulated record and finalizes the
    /// archive. Must be the last call.
    pub async fn finish(
        mut self,
        created_at: chrono::DateTime<chrono::Utc>,
        duration: std::time::Duration,
    ) -> Result<(), anyhow::Error> {
        let manifest = Manifest {
            schema_version: crate::manifest::SCHEMA_VERSION,
            created_at,
            version: std::mem::take(&mut self.version),
            duration_ms: duration.as_millis() as u64,
            project: std::mem::replace(&mut self.project, ProjectScope::unrecorded()),
            collected: std::mem::take(&mut self.collected),
            skipped: std::mem::take(&mut self.skipped),
            errors: std::mem::take(&mut self.errors),
        };
        // No `?` until the Builder has been consumed. `async_tar`'s Drop panics on a Builder that
        // was never finalized, so an early return would abort the process instead of surfacing the
        // error.
        let recorded = match serde_json_lenient::to_vec_pretty(&manifest) {
            Ok(json) => self.append("manifest.json", &json).await,
            Err(e) => Err(anyhow::Error::new(e).context("serializing manifest")),
        };

        let closed = async {
            let mut encoder = self
                .tar
                .into_inner()
                .await
                .context("finalizing tar archive")?;
            encoder.shutdown().await.context("flushing zstd encoder")?;
            encoder
                .into_inner()
                .finalize()
                .await
                .context("finalizing bundle writer")?;
            Ok::<(), anyhow::Error>(())
        }
        .await;

        // The manifest failure is the more informative of the two.
        recorded.and(closed)
    }

    /// Appends one tar record.
    ///
    /// `append_data` writes the header and the body in a single `await`. A bounded pipe whose
    /// client stopped reading parks the write mid-record, and a caller racing a deadline
    /// (`collect_step!` does) then drops the future with a partial record already on the wire. The
    /// next entry would splice into that record's declared body and the archive would be
    /// unreadable.
    ///
    /// A dropped future runs no code, so `writing` is raised before the await and lowered after
    /// it, and a raised flag on entry means the previous write never returned. The bundle then
    /// ends short with an error instead of arriving unparseable.
    async fn append(&mut self, path: &str, bytes: &[u8]) -> Result<(), anyhow::Error> {
        anyhow::ensure!(
            !self.writing,
            "archive stream abandoned: a previous entry write was cancelled \
             part-way through its tar record, so nothing further can be \
             appended without corrupting it"
        );
        let mut header = Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_entry_type(EntryType::Regular);
        header.set_cksum();
        let full = match &self.root {
            Some(root) => format!("{root}/{path}"),
            None => path.to_string(),
        };
        self.writing = true;
        let written = self.tar.append_data(&mut header, &full, bytes).await;
        self.writing = false;
        written.with_context(|| format!("adding {full}"))
    }
}

/// Runs [`crate::redact::scrub_secrets`] on each line of `input`,
/// preserving line endings byte for byte. A line left unchanged is copied verbatim. The daemon's
/// exec record in a JSON log record is first masked by [`crate::redact::mask_exec_record_line`].
///
/// A line that is not valid UTF-8 (a tail cut mid-character, a binary write) is scrubbed through a
/// lossy decoding, and if that finds a credential the lossy, scrubbed line is written, so one bad
/// byte cannot carry a secret through.
fn scrub_lines(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for line in input.split_inclusive(|&b| b == b'\n') {
        let body_len = line.strip_suffix(b"\n").map_or(line.len(), <[u8]>::len);
        let (body, ending) = line.split_at(body_len);
        let text = String::from_utf8_lossy(body);
        let record = crate::redact::mask_exec_record_line(&text);
        match (&record, crate::redact::scrub_secrets(&record)) {
            (std::borrow::Cow::Borrowed(_), std::borrow::Cow::Borrowed(_)) => {
                out.extend_from_slice(body);
            }
            (_, scrubbed) => out.extend_from_slice(scrubbed.as_bytes()),
        }
        out.extend_from_slice(ending);
    }
    out
}

/// [`scrub_lines`] for a spool file: each line is first made safe by
/// [`crate::redact::scrub_spool_line`], then scrubbed like a log line.
fn scrub_spool_lines(input: &[u8], header_values: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for line in input.split_inclusive(|&b| b == b'\n') {
        let body_len = line.strip_suffix(b"\n").map_or(line.len(), <[u8]>::len);
        let (body, ending) = line.split_at(body_len);
        let text = String::from_utf8_lossy(body);
        let safe = crate::redact::scrub_spool_line(&text, header_values);
        out.extend_from_slice(crate::redact::scrub_secrets(&safe).as_bytes());
        out.extend_from_slice(ending);
    }
    out
}

/// Joins a caller-supplied group with a collector's fixed relative path.
///
/// An empty group means the entry sits at the bundle root, as in the daemon's rootless stream.
/// Joining it blindly would emit an absolute `/net/routes.txt` tar path.
pub(crate) fn scoped(dest: &str, rel: &str) -> String {
    if dest.is_empty() {
        rel.to_string()
    } else {
        format!("{dest}/{rel}")
    }
}

/// Opens `src` for reading without following symlinks and verifies on the
/// descriptor that it is a regular file.
///
/// A symlink planted in a tool-owned dir must not steer an unrelated target (a host key, another
/// user's log) into a bundle the user then shares. `O_NOFOLLOW` refuses the link at open time with
/// no check-then-open race, and the fstat rejects directories and devices. It guards the final
/// path component only, because the intermediate directories are the tool's own.
pub async fn open_regular_nofollow(
    src: &Path,
) -> Result<(tokio::fs::File, std::fs::Metadata), anyhow::Error> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts
        .open(src)
        .await
        .with_context(|| format!("opening {}", src.display()))?;
    let meta = file
        .metadata()
        .await
        .with_context(|| format!("statting {}", src.display()))?;
    if !meta.is_file() {
        anyhow::bail!("{} is not a regular file", src.display());
    }
    Ok((file, meta))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    pub(crate) async fn bundle_entries(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        use tokio_stream::StreamExt as _;
        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(bytes);
        let archive = async_tar::Archive::new(decoder);
        let mut out = Vec::new();
        let mut entries = archive.entries().unwrap();
        while let Some(entry) = entries.next().await {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let mut contents = Vec::new();
            entry.read_to_end(&mut contents).await.unwrap();
            out.push((path, contents));
        }
        out
    }

    /// Unpacks a bundle file and returns `bundle-relative path -> contents`,
    /// stripping `root/` when given.
    pub(crate) async fn unpack_bundle(path: &Path, root: &str) -> BTreeMap<String, Vec<u8>> {
        let bytes = tokio::fs::read(path).await.unwrap();
        let prefix = if root.is_empty() {
            String::new()
        } else {
            format!("{root}/")
        };
        bundle_entries(&bytes)
            .await
            .into_iter()
            .map(|(p, c)| (p.strip_prefix(&prefix).unwrap_or(&p).to_string(), c))
            .collect()
    }

    #[tokio::test]
    async fn bundle_round_trips_with_manifest_last() {
        let tmp = tempfile::TempDir::new().unwrap();
        let out = tmp.path().join("b.tar.zst");

        let mut w = BundleWriter::create(&out, "minimal-diag-test", "test-version")
            .await
            .unwrap();
        w.add_bytes("host/system.json", b"{}", Redaction::None)
            .await
            .unwrap();
        w.skip("config/client.key", "private key material");
        w.error(
            "net.listening",
            "ss not found",
            std::time::Duration::from_millis(3),
        );
        w.finish(chrono::Utc::now(), std::time::Duration::from_secs(1))
            .await
            .unwrap();

        let bytes = tokio::fs::read(&out).await.unwrap();
        let entries = bundle_entries(&bytes).await;
        assert_eq!(
            entries.last().unwrap().0,
            "minimal-diag-test/manifest.json",
            "file-backed manifest lands last, under the root"
        );

        let files = unpack_bundle(&out, "minimal-diag-test").await;
        assert_eq!(files["host/system.json"], b"{}");

        let manifest: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["manifest.json"]).unwrap();
        assert_eq!(manifest["schema_version"], 1);
        assert_eq!(manifest["version"], "test-version");
        assert_eq!(manifest["collected"][0]["path"], "host/system.json");
        assert_eq!(manifest["collected"][0]["redaction"], "none");
        assert_eq!(manifest["skipped"][0]["what"], "config/client.key");
        assert_eq!(manifest["errors"][0]["collector"], "net.listening");
    }

    #[tokio::test]
    async fn stream_mode_is_rootless_and_matches_file_mode() {
        let tmp = tempfile::TempDir::new().unwrap();
        let out = tmp.path().join("f.tar.zst");
        let mut w = BundleWriter::create(&out, "r", "v").await.unwrap();
        w.add_bytes("meta.json", b"{}", Redaction::None)
            .await
            .unwrap();
        let created = chrono::Utc::now();
        w.finish(created, std::time::Duration::ZERO).await.unwrap();
        let file_entries = bundle_entries(&tokio::fs::read(&out).await.unwrap()).await;

        let (tx, mut rx) = tokio::io::duplex(64 * 1024);
        let reader = tokio::spawn(async move {
            let mut buf = Vec::new();
            rx.read_to_end(&mut buf).await.unwrap();
            buf
        });
        let mut w = BundleWriter::stream(tx, "v");
        w.add_bytes("meta.json", b"{}", Redaction::None)
            .await
            .unwrap();
        w.finish(created, std::time::Duration::ZERO).await.unwrap();
        let stream_entries = bundle_entries(&reader.await.unwrap()).await;

        assert_eq!(stream_entries[0].0, "meta.json");
        assert_eq!(stream_entries.last().unwrap().0, "manifest.json");
        let stripped: Vec<_> = file_entries
            .iter()
            .map(|(p, c)| (p.strip_prefix("r/").unwrap().to_string(), c.clone()))
            .collect();
        assert_eq!(stripped, stream_entries);
    }

    #[tokio::test]
    async fn add_file_tail_caps_large_files() {
        let tmp = tempfile::TempDir::new().unwrap();
        let big = tmp.path().join("big.log");
        std::fs::write(&big, [b'a'; 100].as_slice()).unwrap();
        let out = tmp.path().join("b.tar.zst");

        let mut w = BundleWriter::create(&out, "r", "test-version")
            .await
            .unwrap();
        w.add_file_tail("logs/big.log", &big, 10).await.unwrap();
        w.finish(chrono::Utc::now(), std::time::Duration::ZERO)
            .await
            .unwrap();

        let files = unpack_bundle(&out, "r").await;
        assert_eq!(files["logs/big.log"].len(), 10);
        let manifest: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["manifest.json"]).unwrap();
        assert_eq!(manifest["collected"][0]["redaction"], "tail-capped");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn add_file_tail_rejects_symlinks_at_open() {
        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("target.log");
        std::fs::write(&target, "sensitive").unwrap();
        let link = tmp.path().join("minimald.log.evil");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let out = tmp.path().join("b.tar.zst");
        let mut w = BundleWriter::create(&out, "r", "v").await.unwrap();
        let err = w.add_file_tail("logs/evil", &link, 1024).await.unwrap_err();
        assert!(
            err.to_string().contains("opening"),
            "symlink must be refused at open time, got: {err:#}"
        );
        w.finish(chrono::Utc::now(), std::time::Duration::ZERO)
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bundle_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::TempDir::new().unwrap();
        let out = tmp.path().join("b.tar.zst");
        let w = BundleWriter::create(&out, "r", "v").await.unwrap();
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        w.finish(chrono::Utc::now(), std::time::Duration::ZERO)
            .await
            .unwrap();
    }

    #[test]
    fn scrub_lines_keeps_lines_apart_and_scrubs_invalid_utf8() {
        let input = b"first\r\nsecond\ntoken=abc\nlast";
        assert_eq!(
            scrub_lines(input),
            b"first\r\nsecond\ntoken=<redacted:len=3>\nlast".to_vec()
        );

        let clean = b"a\n\xff\xfe binary\n";
        assert_eq!(scrub_lines(clean), clean.to_vec());

        let out = scrub_lines(b"\xffcut password=hunter2\n");
        assert!(
            !out.windows(7).any(|w| w == b"hunter2"),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }

    #[tokio::test]
    async fn add_file_tail_scrubs_credentials() {
        let tmp = tempfile::TempDir::new().unwrap();
        let log = tmp.path().join("minimald.log");
        std::fs::write(
            &log,
            "2024-01-01T00:00:00Z  INFO exec request command=min://argv [\"sh\",\"-c\",\"curl -H 'Authorization: Bearer ghp_FAKETOKEN' https://x/\"]\n",
        )
        .unwrap();
        let out = tmp.path().join("b.tar.zst");

        let mut w = BundleWriter::create(&out, "r", "test-version")
            .await
            .unwrap();
        w.add_file_tail("logs/minimald.log", &log, 1024)
            .await
            .unwrap();
        w.add_file_tail("logs/capped.log", &log, 40).await.unwrap();
        w.finish(chrono::Utc::now(), std::time::Duration::ZERO)
            .await
            .unwrap();

        let files = unpack_bundle(&out, "r").await;
        let contents = std::str::from_utf8(&files["logs/minimald.log"]).unwrap();
        assert!(
            !contents.contains("ghp_FAKETOKEN"),
            "token must be scrubbed, got: {contents}"
        );
        assert!(
            contents.contains("<redacted:len=13>"),
            "token must be replaced with placeholder, got: {contents}"
        );
        let manifest: serde_json_lenient::Value =
            serde_json_lenient::from_slice(&files["manifest.json"]).unwrap();
        assert_eq!(
            manifest["collected"][0]["redaction"], "scrubbed",
            "manifest must record scrubbed redaction"
        );
        let capped = std::str::from_utf8(&files["logs/capped.log"]).unwrap();
        assert!(!capped.contains("FAKETOKEN"), "got: {capped}");
        assert_eq!(
            manifest["collected"][1]["redaction"], "tail-capped-scrubbed",
            "a capped, scrubbed tail must still read as partial"
        );
    }

    #[tokio::test]
    async fn a_cancelled_write_refuses_further_entries() {
        // Held, never read: writes fill the pipe and park rather than erroring.
        let (tx, rx) = tokio::io::duplex(64);
        let mut w = BundleWriter::stream(tx, "test");

        // Incompressible, so zstd cannot swallow it into its own buffer and the
        // write genuinely reaches the full pipe.
        let payload: Vec<u8> = (0..2u32 << 20)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 16) as u8)
            .collect();

        let parked = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            w.add_bytes("first.txt", &payload, Redaction::None),
        )
        .await;
        assert!(
            parked.is_err(),
            "expected the write to park on the unread pipe"
        );

        let err = w
            .add_bytes("second.txt", b"after", Redaction::None)
            .await
            .expect_err("appending after a cancelled record must fail");
        assert!(
            format!("{err:#}").contains("abandoned"),
            "error should name the abandoned stream: {err:#}"
        );

        // The reader is dropped first, as the daemon's pump does on a deadline: `finish` must still
        // consume the tar Builder, and its trailer write would park forever against a live unread
        // pipe. Dropping the reader turns that into `BrokenPipe`.
        drop(rx);
        let err = w
            .finish(chrono::Utc::now(), std::time::Duration::ZERO)
            .await
            .expect_err("finish must refuse a poisoned archive");
        assert!(format!("{err:#}").contains("abandoned"), "{err:#}");
    }
}
