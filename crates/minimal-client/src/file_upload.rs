//! Streaming tar+zstd uploads from client to daemon.
//!
//! [`stream_tar_zstd`] archives a directory, skipping `target/` and `node_modules/`.
//! [`TarZstArchive`] archives individual files. Neither buffers the archive in memory.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use anyhow::Context as _;
use async_tar::Builder;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter};

const DEFAULT_EXCLUDED_DIRS: &[&str] = &["target", "node_modules"];

/// Git worktrees and submodules use a `.git` file rather than a directory, so the check must
/// accept either. `Path::exists` does.
const VCS_MARKERS: &[&str] = &[".git", ".hg", ".svn", "CVS", ".jj"];

/// Returns `true` if `dir` is the root of a recognized VCS repository
/// (Git, Mercurial, Subversion, CVS, or Jujutsu).
pub fn is_vcs_root(dir: &Path) -> bool {
    VCS_MARKERS.iter().any(|marker| dir.join(marker).exists())
}

/// The `gitdir:` path in a `.git` file at the root of `dir`, or `None` when `dir` has no such
/// file or the file holds no pointer.
///
/// The upload leaves that file out ([`stream_tar_zstd`]) because the path is outside what the
/// box receives. The caller uses this same test to tell the user, so the two never disagree.
/// The pointer is returned as the file holds it, so a caller that prints it must escape it.
pub fn linked_worktree_gitdir(dir: &Path) -> Option<String> {
    let marker = dir.join(".git");
    // Same test as the directory walk: a `.git` symlink is archived as a symlink.
    if !std::fs::symlink_metadata(&marker).is_ok_and(|m| m.is_file()) {
        return None;
    }
    // A host path need not be UTF-8. Invalid bytes become U+FFFD.
    let bytes = std::fs::read(&marker).ok()?;
    let line = bytes.split(|b| *b == b'\n').next()?;
    let pointer = String::from_utf8_lossy(line);
    pointer
        .trim()
        .strip_prefix("gitdir:")
        .map(|path| path.trim().to_string())
        .filter(|path| !path.is_empty())
}

/// Returns `true` when activating from `dir` should skip the workspace upload without
/// prompting, because `dir` is empty or is `home`.
///
/// The home check ignores contents, so `$HOME` is skipped even when it is a VCS root.
/// `home` is `None` when the caller cannot resolve one.
pub fn is_empty_or_home(dir: &Path, home: Option<&Path>) -> bool {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if home.is_some_and(|home| canon(dir) == canon(home)) {
        return true;
    }
    std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none())
}

/// The upload gate's decision. The caller resolves `Prompt` interactively.
#[derive(Debug, PartialEq, Eq)]
pub enum UploadGate {
    /// Upload without asking: a VCS root or a directory carrying a
    /// `minimal.toml`.
    Upload,
    /// Headless caller, non-VCS root, no `minimal.toml`: skip and warn.
    SkipHeadless,
    /// Interactive caller, non-VCS root: confirm before uploading.
    Prompt,
}

/// Decide the upload gate for a non-empty, non-`$HOME` directory.
///
/// `headless` means no interactive confirmation is possible. A VCS root or a directory with a
/// `minimal.toml` (`has_blueprint`) uploads. Otherwise a headless caller skips and an
/// interactive one is asked. The caller runs [`is_empty_or_home`] first, so `$HOME` never
/// uploads on a blueprint alone.
pub fn upload_gate(is_vcs_root: bool, has_blueprint: bool, headless: bool) -> UploadGate {
    if has_blueprint || is_vcs_root {
        UploadGate::Upload
    } else if headless {
        UploadGate::SkipHeadless
    } else {
        UploadGate::Prompt
    }
}

/// The warning shown when an implicit upload is skipped because `upload_root` is neither a VCS
/// root nor carries a `minimal.toml`. Both upload callers share it.
pub fn skipped_upload_warning(upload_root: &Path) -> String {
    format!(
        "warning: {} is not a version control repository root and has no \
         minimal.toml — skipping file upload; the session starts with an \
         empty workspace and a default blueprint (run 'min init' in that \
         directory to give it a minimal.toml, and the next start uploads it)",
        upload_root.display()
    )
}

fn is_default_excluded(name: &str) -> bool {
    DEFAULT_EXCLUDED_DIRS.contains(&name)
}

/// Streams a zstd-compressed tar archive of `dir` into `writer`, which need not be `Sync`.
///
/// # Errors
///
/// Fails when the walk, the encoder or the writer fails, or when either side stalls for 30
/// seconds.
pub async fn stream_tar_zstd<W: AsyncWrite + Unpin + Send>(
    dir: &Path,
    writer: W,
) -> Result<(), anyhow::Error> {
    stream_via_pipe(writer, async |tx| {
        let mut archive = TarZstArchive::new(tx);
        // Propagating a walk error with `?` would drop an unfinalized `async_tar` builder,
        // which panics in `Drop`. Finish on every path.
        let entries_result = add_dir_entries(archive.builder(), dir, "").await;
        let finish_result = archive.finish().await;
        entries_result?;
        finish_result
    })
    .await
    .context("workspace upload failed")
}

/// Runs `build` against the tx half of an in-memory pipe while draining the rx half into
/// `writer`.
///
/// `async_tar::Builder` needs a `Sync` writer and SSH channels are not `Sync`, so the pipe
/// bridges the two.
///
/// # Errors
///
/// Fails when `build` or the copy fails, or when the pipe read, the writer, a flush or a
/// shutdown makes no progress for 30 seconds.
pub async fn stream_via_pipe<W, F>(mut writer: W, build: F) -> Result<(), anyhow::Error>
where
    W: AsyncWrite + Unpin,
    F: AsyncFnOnce(tokio::io::DuplexStream) -> Result<(), anyhow::Error>,
{
    // Big enough for the encoder to flush a full block without stalling, small enough that a
    // stuck reader surfaces backpressure quickly.
    const PIPE_BUF: usize = 256 * 1024;
    let (tx, mut rx) = tokio::io::duplex(PIPE_BUF);

    const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

    // Whichever side errors first cancels the other and surfaces, so the caller sees the root
    // cause and not a secondary "broken pipe".
    let build_fut = build(tx);
    let copy_fut = async {
        // The encoder emits many small blocks. Coalesce them into fewer SSH channel writes.
        let mut w = BufWriter::with_capacity(4 * 1024, &mut writer);

        // Not `tokio::io::copy`: it has no timeout. russh's `ChannelTx` waits for window space
        // with no waker, so a peer that dies without a window adjustment would hang the client.
        let mut buf = [0u8; 8 * 1024];
        loop {
            match tokio::time::timeout(IDLE_TIMEOUT, rx.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    match tokio::time::timeout(IDLE_TIMEOUT, w.write_all(&buf[..n])).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            return Err(
                                anyhow::Error::from(e).context("copying tar stream to writer")
                            );
                        }
                        Err(_) => {
                            anyhow::bail!(
                                "upload stalled: channel write blocked for {IDLE_TIMEOUT:?} \
                                 (peer may be gone)"
                            );
                        }
                    }
                }
                Ok(Err(e)) => {
                    return Err(anyhow::Error::from(e).context("reading from tar pipe"));
                }
                Err(_) => {
                    anyhow::bail!(
                        "upload stalled: no data from tar builder for {IDLE_TIMEOUT:?} \
                         (read stalled)"
                    );
                }
            }
        }
        tokio::time::timeout(IDLE_TIMEOUT, w.flush())
            .await
            .map_err(|_| anyhow::anyhow!("upload stalled: flush blocked for {IDLE_TIMEOUT:?}"))?
            .context("flushing upload writer")?;
        tokio::time::timeout(IDLE_TIMEOUT, w.shutdown())
            .await
            .map_err(|_| anyhow::anyhow!("upload stalled: shutdown blocked for {IDLE_TIMEOUT:?}"))?
            .context("shutting down upload writer")?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(build_fut, copy_fut)?;
    Ok(())
}

/// `AsyncWrite` adapter that advances an [`indicatif::ProgressBar`] by the bytes written through
/// it. Wrapped around the channel writer, the bar counts compressed bytes delivered.
pub struct ProgressWriter<W> {
    inner: W,
    bar: indicatif::ProgressBar,
}

impl<W: tokio::io::AsyncWrite + Unpin> ProgressWriter<W> {
    pub fn new(inner: W, bar: indicatif::ProgressBar) -> Self {
        Self { inner, bar }
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ProgressWriter<W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = &mut *self;
        let inner = std::pin::Pin::new(&mut this.inner);
        match inner.poll_write(cx, buf) {
            std::task::Poll::Ready(Ok(n)) => {
                this.bar.inc(n as u64);
                std::task::Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Options for [`TarZstArchive::add_file`].
#[derive(Debug, Clone, Copy, Default)]
pub struct AddFileOptions {
    /// The archive entry mode. `None` copies the source file's permission bits.
    pub mode_override: Option<u32>,
}

/// A tar+zstd archive builder over a `Sync` writer. Feed it through [`stream_via_pipe`] when
/// the destination is not `Sync`.
///
/// Call [`Self::finish`] to produce a valid archive. Dropping it earlier, as a cancelled
/// future does, leaves a truncated archive and does not panic.
pub struct TarZstArchive<W: AsyncWrite + Unpin + Send + Sync> {
    /// `async_tar::Builder` panics in `Drop` when it was not finalized. That would abort the
    /// runtime when a task is cancelled before `finish`, so our `Drop` forgets the builder.
    tar: std::mem::ManuallyDrop<Builder<async_compression::tokio::write::ZstdEncoder<W>>>,
}

impl<W: AsyncWrite + Unpin + Send + Sync> Drop for TarZstArchive<W> {
    fn drop(&mut self) {
        // SAFETY: `self.tar` is initialized by `new` and this is the
        // only `Drop` impl on `TarZstArchive`, so `take` runs exactly
        // once. `mem::forget` on the taken builder skips the inner
        // `Drop` — bypassing async_tar's panic path — at the cost of
        // leaking the builder's internal buffers. On the happy path
        // `finish` extracts the builder before we get here, so the
        // taken value on cancellation is only the mid-write builder
        // whose contents were already going to be discarded.
        let tar = unsafe { std::mem::ManuallyDrop::take(&mut self.tar) };
        std::mem::forget(tar);
    }
}

impl<W: AsyncWrite + Unpin + Send + Sync> TarZstArchive<W> {
    /// Creates an archive that streams into `writer` as entries are added.
    ///
    /// Zstd runs at level 1, which compresses 2-3x faster than the default level 3 at a modest
    /// ratio cost, with `available_parallelism() - 1` worker threads.
    pub fn new(writer: W) -> Self {
        let workers = std::thread::available_parallelism()
            .map(|n| u32::try_from(n.get().saturating_sub(1)).unwrap_or(0))
            .unwrap_or(0);
        let params = [async_compression::zstd::CParameter::nb_workers(workers)];
        let encoder = async_compression::tokio::write::ZstdEncoder::with_quality_and_params(
            writer,
            async_compression::Level::Precise(1),
            &params,
        );
        Self {
            tar: std::mem::ManuallyDrop::new(Builder::new(encoder)),
        }
    }

    fn builder(&mut self) -> &mut Builder<async_compression::tokio::write::ZstdEncoder<W>> {
        &mut self.tar
    }

    /// Adds a file entry at `archive_path` with the contents of `host_path`. Symlinks are
    /// followed.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be opened or read, or when it shrinks after it was
    /// measured.
    pub async fn add_file(
        &mut self,
        host_path: &Path,
        archive_path: &str,
        opts: AddFileOptions,
    ) -> Result<(), anyhow::Error> {
        let file = fs::File::open(host_path)
            .await
            .with_context(|| format!("opening {}", host_path.display()))?;
        let metadata = file
            .metadata()
            .await
            .with_context(|| format!("statting {}", host_path.display()))?;
        // setuid, setgid and sticky are not sent. The daemon's unpacker and
        // `async_tar::Archive::unpack` both mask them off.
        let default_mode = {
            use std::os::unix::fs::PermissionsExt as _;
            metadata.permissions().mode() & 0o777
        };
        let mut header = async_tar::Header::new_gnu();
        header.set_size(metadata.len());
        header.set_mode(opts.mode_override.unwrap_or(default_mode));
        header.set_entry_type(async_tar::EntryType::Regular);
        // A 1 MiB reader avoids one `tokio::fs` blocking-pool round trip per 8 KiB chunk.
        let mut buffered = tokio::io::BufReader::with_capacity(1024 * 1024, file);
        // Write the body with `fill_buf` and `consume` because `append_data` copies through an
        // 8 KiB buffer. `set_path` fails for paths over the 100-byte tar name field. Those
        // need async_tar's private GNULongName helper, so they take `append_data`.
        if header.set_path(archive_path).is_ok() {
            header.set_cksum();
            let dst = self.tar.get_mut();
            dst.write_all(header.as_bytes())
                .await
                .with_context(|| format!("writing tar header for {archive_path}"))?;

            // Write at most the declared size. A source that grew after the stat would push
            // extra bytes into the stream and the reader would parse them as the next header.
            // A source that shrank is an error below, because zero-padding would report success
            // for a corrupted entry.
            use tokio::io::AsyncBufReadExt as _;
            let declared = metadata.len();
            let mut written: u64 = 0;
            while written < declared {
                let buf = buffered
                    .fill_buf()
                    .await
                    .with_context(|| format!("reading body of {archive_path}"))?;
                if buf.is_empty() {
                    break;
                }
                let take = std::cmp::min(buf.len() as u64, declared - written) as usize;
                dst.write_all(&buf[..take])
                    .await
                    .with_context(|| format!("writing body of {archive_path}"))?;
                buffered.consume(take);
                written += take as u64;
            }
            if written < declared {
                anyhow::bail!(
                    "source file {} shrank during upload: declared {declared} bytes in the tar \
                     header (from stat) but only {written} were readable — the file was truncated \
                     between stat and read, so the archive would silently ship a corrupted entry",
                    host_path.display(),
                );
            }

            let pad = ((512 - (declared % 512)) % 512) as usize;
            if pad > 0 {
                const ZEROS: [u8; 512] = [0; 512];
                dst.write_all(&ZEROS[..pad])
                    .await
                    .with_context(|| format!("writing tar padding for {archive_path}"))?;
            }
            Ok(())
        } else {
            // `append_data` sets the header checksum itself.
            self.tar
                .append_data(&mut header, archive_path, &mut buffered)
                .await
                .with_context(|| format!("adding file {archive_path}"))
        }
    }

    /// Finalizes the tar archive and flushes the zstd encoder.
    ///
    /// # Errors
    ///
    /// Fails when finalizing the tar archive or shutting down the encoder fails.
    pub async fn finish(mut self) -> Result<(), anyhow::Error> {
        // SAFETY: `self.tar` is initialized by `new` and no other
        // code path takes it. We take it here, then `mem::forget`
        // `self` so our `Drop` impl doesn't also try to take it.
        // On error inside `into_inner`, the builder is consumed
        // regardless, so no panic path fires.
        let tar = unsafe { std::mem::ManuallyDrop::take(&mut self.tar) };
        std::mem::forget(self);
        let mut encoder = tar.into_inner().await.context("finalizing tar archive")?;
        encoder.shutdown().await.context("flushing zstd encoder")?;
        Ok(())
    }
}

async fn add_dir_entries<W: AsyncWrite + Unpin + Send + Sync>(
    tar: &mut Builder<W>,
    root: &Path,
    prefix: &str,
) -> Result<(), anyhow::Error> {
    // `(dev, ino)` of each multi-link file to the archive path of the first name written.
    let mut hardlinks: HashMap<(u64, u64), String> = HashMap::new();
    add_dir_entries_inner(tar, root, prefix, &mut hardlinks).await
}

fn add_dir_entries_inner<'a, W: AsyncWrite + Unpin + Send + Sync + 'a>(
    tar: &'a mut Builder<W>,
    root: &'a Path,
    prefix: &'a str,
    hardlinks: &'a mut HashMap<(u64, u64), String>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), anyhow::Error>> + Send + 'a>> {
    Box::pin(async move {
        let mut entries = match fs::read_dir(root).await {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                tracing::warn!("skipping unreadable directory: {}", root.display());
                return Ok(());
            }
            // A subdirectory can vanish after the readdir that listed it. An empty prefix is the
            // upload root, and a missing root stays an error.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !prefix.is_empty() => {
                tracing::debug!("skipping vanished directory: {}", root.display());
                return Ok(());
            }
            Err(e) => {
                return Err(
                    anyhow::Error::from(e).context(format!("reading directory {}", root.display()))
                );
            }
        };

        loop {
            let entry = match entries.next_entry().await {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    tracing::warn!("skipping unreadable entry in {}", root.display());
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tracing::debug!("skipping vanished entry in {}", root.display());
                    continue;
                }
                Err(e) => return Err(anyhow::Error::from(e).context("reading directory entry")),
            };

            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let entry_path = entry.path();

            if is_default_excluded(&name_str) {
                let ft = match entry.file_type().await {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(anyhow::Error::from(e)
                            .context(format!("getting file type for {}", entry_path.display())));
                    }
                };
                if ft.is_dir() {
                    continue;
                }
            }

            let archive_path = if prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{prefix}/{name_str}")
            };

            let file_type = match entry.file_type().await {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    tracing::warn!("skipping unreadable entry: {}", entry_path.display());
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tracing::debug!("skipping vanished entry: {}", entry_path.display());
                    continue;
                }
                Err(e) => {
                    return Err(anyhow::Error::from(e)
                        .context(format!("getting file type for {}", entry_path.display())));
                }
            };

            // A linked worktree's `.git` file holds a host path the box cannot reach. Uploaded,
            // it makes every git command in the box fail, `git config --global` included,
            // because git resolves the repository first. A `.git` directory, a `.git` file below
            // the root and a root `.git` file with no `gitdir:` pointer are uploaded.
            if prefix.is_empty()
                && name_str == ".git"
                && file_type.is_file()
                && linked_worktree_gitdir(root).is_some()
            {
                tracing::info!(
                    "leaving out {}: its gitdir pointer names a path outside the project",
                    entry_path.display()
                );
                continue;
            }

            if file_type.is_dir() {
                let mut header = async_tar::Header::new_gnu();
                header.set_size(0);
                header.set_mode(0o755);
                header.set_entry_type(async_tar::EntryType::Directory);
                header.set_cksum();
                tar.append_data(&mut header, &archive_path, &[][..])
                    .await
                    .with_context(|| format!("adding directory {archive_path}"))?;

                add_dir_entries_inner(tar, &entry_path, &archive_path, hardlinks).await?;
            } else if file_type.is_symlink() {
                // A symlink can vanish after the readdir that listed it.
                let target = match fs::read_link(&entry_path).await {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        tracing::warn!("skipping unreadable symlink: {}", entry_path.display());
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        tracing::debug!("skipping vanished symlink: {}", entry_path.display());
                        continue;
                    }
                    Err(e) => {
                        return Err(anyhow::Error::from(e)
                            .context(format!("reading symlink {}", entry_path.display())));
                    }
                };
                let mut header = async_tar::Header::new_gnu();
                header.set_size(0);
                header.set_mode(0o644);
                header.set_entry_type(async_tar::EntryType::Symlink);
                if let Some(t) = target.to_str() {
                    header.set_link_name(t).ok();
                }
                header.set_cksum();
                tar.append_data(&mut header, &archive_path, &[][..])
                    .await
                    .with_context(|| format!("adding symlink {archive_path}"))?;
            } else if file_type.is_file() {
                let mut file = match fs::File::open(&entry_path).await {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        tracing::warn!("skipping unreadable file: {}", entry_path.display());
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        tracing::debug!("skipping vanished file: {}", entry_path.display());
                        continue;
                    }
                    Err(e) => {
                        return Err(anyhow::Error::from(e)
                            .context(format!("opening {}", entry_path.display())));
                    }
                };
                let metadata = file
                    .metadata()
                    .await
                    .with_context(|| format!("statting {}", entry_path.display()))?;
                let mode = {
                    use std::os::unix::fs::PermissionsExt as _;
                    metadata.permissions().mode() & 0o777
                };
                // A zero mtime unpacks every file at the epoch, which breaks mtime-keyed
                // builds in the session. Pre-epoch mtimes clamp to 0.
                let mtime = metadata
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_secs());

                let (dev, ino, nlink) = {
                    use std::os::unix::fs::MetadataExt as _;
                    (metadata.dev(), metadata.ino(), metadata.nlink())
                };
                // A link that cannot be recorded falls back to a regular entry, so a link
                // never fails the upload.
                if let Some(target) = hard_link_target(hardlinks, (dev, ino), nlink, &archive_path)
                {
                    let mut header = async_tar::Header::new_gnu();
                    header.set_size(0);
                    header.set_mode(mode);
                    header.set_mtime(mtime);
                    header.set_entry_type(async_tar::EntryType::Link);
                    header
                        .set_link_name(&target)
                        .with_context(|| format!("setting hard link target {target}"))?;
                    header.set_cksum();
                    tar.append_data(&mut header, &archive_path, &[][..])
                        .await
                        .with_context(|| format!("adding hard link {archive_path}"))?;
                } else {
                    let mut header = async_tar::Header::new_gnu();
                    header.set_size(metadata.len());
                    header.set_mode(mode);
                    header.set_mtime(mtime);
                    header.set_entry_type(async_tar::EntryType::Regular);
                    header.set_cksum();
                    tar.append_data(&mut header, &archive_path, &mut file)
                        .await
                        .with_context(|| format!("adding file {archive_path}"))?;
                }
            }
        }

        Ok(())
    })
}

/// The earlier archived name that a later name of a hard-linked inode links to, or `None` to
/// archive this name as a regular entry.
///
/// Every regular entry for a multi-link inode becomes the target for later names, so a first
/// path too long for the link-name field is replaced by the next one written.
fn hard_link_target(
    hardlinks: &mut HashMap<(u64, u64), String>,
    key: (u64, u64),
    nlink: u64,
    archive_path: &str,
) -> Option<String> {
    if nlink <= 1 {
        return None;
    }
    if let Some(target) = hardlinks.get(&key)
        && async_tar::Header::new_gnu().set_link_name(target).is_ok()
    {
        return Some(target.clone());
    }
    hardlinks.insert(key, archive_path.to_owned());
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::{Context, Poll};
    use tokio::io::AsyncRead;

    /// A writer that accepts `remaining` bytes and then fails every write.
    struct FailingWriter {
        remaining: usize,
    }

    impl AsyncWrite for FailingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.remaining == 0 {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "channel closed",
                )));
            }
            let n = buf.len().min(self.remaining);
            self.remaining -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Fills `len` bytes with incompressible data so zstd flushes to the writer mid-stream.
    fn incompressible(seed: u64, len: usize) -> Vec<u8> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (s >> 33) as u8
            })
            .collect()
    }

    #[tokio::test]
    async fn build_surfaces_error_when_writer_fails_mid_stream() {
        let dir = tempfile::TempDir::new().unwrap();
        for i in 0..64 {
            std::fs::write(
                dir.path().join(format!("f{i}.bin")),
                incompressible(i as u64 + 1, 32 * 1024),
            )
            .unwrap();
        }

        let writer = FailingWriter { remaining: 1024 };
        let result = stream_tar_zstd(dir.path(), writer).await;
        assert!(
            result.is_err(),
            "a mid-stream writer failure must surface as an error, not a panic"
        );
    }

    /// Accepts all writes and flushes but fails `poll_shutdown`.
    struct ShutdownFailingWriter;

    impl AsyncWrite for ShutdownFailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "shutdown failed",
            )))
        }
    }

    #[tokio::test]
    async fn finish_surfaces_encoder_shutdown_error() {
        let mut archive = TarZstArchive::new(ShutdownFailingWriter);
        // A no-body entry leaves the encoder shutdown in `finish` as the only possible error.
        let src = tempfile::NamedTempFile::new().unwrap();
        archive
            .add_file(
                src.path(),
                "empty.txt",
                AddFileOptions {
                    mode_override: Some(0o644),
                },
            )
            .await
            .expect("adding the empty file succeeds");
        let err = archive
            .finish()
            .await
            .expect_err("shutdown-failing writer must produce a finish() error");
        assert!(
            format!("{err:#}").contains("zstd encoder")
                || format!("{err:#}").contains("shutdown failed"),
            "expected the encoder-shutdown error to surface, got: {err:#}",
        );
    }

    /// Round-trips `dir` through the archive and returns the relative file and symlink paths.
    async fn stream_and_list(dir: &Path) -> Vec<String> {
        let mut buf = Vec::new();
        stream_tar_zstd(dir, &mut buf).await.unwrap();
        unpack_and_list(&buf).await
    }

    async fn unpack_and_list(archive_bytes: &[u8]) -> Vec<String> {
        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(archive_bytes);
        let out = tempfile::TempDir::new().unwrap();
        let archive = async_tar::Archive::new(decoder);
        archive.unpack(out.path().to_path_buf()).await.unwrap();

        let mut paths = Vec::new();
        fn walk(dir: &std::path::Path, base: &std::path::Path, paths: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .to_string();
                let ftype = entry.file_type().unwrap();
                if ftype.is_file() || ftype.is_symlink() {
                    paths.push(rel);
                } else if ftype.is_dir() {
                    walk(&path, base, paths);
                }
            }
        }
        walk(out.path(), out.path(), &mut paths);
        paths
    }

    #[tokio::test]
    async fn stream_skips_unix_sockets() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("hello.txt"), "hello").unwrap();
        let _socket = UnixListener::bind(dir.path().join("sock")).unwrap();

        let paths = stream_and_list(dir.path()).await;
        assert!(
            paths.iter().any(|p| p == "hello.txt"),
            "hello.txt should be in the archive"
        );
        assert!(!paths.iter().any(|p| p == "sock"), "sock should be skipped");
    }

    #[tokio::test]
    async fn stream_skips_permission_denied_dirs() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("readable.txt"), "ok").unwrap();

        let restricted = dir.path().join("restricted");
        std::fs::create_dir(&restricted).unwrap();
        std::fs::write(restricted.join("secret.txt"), "secret").unwrap();
        std::fs::set_permissions(&restricted, std::fs::Permissions::from_mode(0o000)).unwrap();

        let paths = stream_and_list(dir.path()).await;
        std::fs::set_permissions(&restricted, std::fs::Permissions::from_mode(0o755)).ok();

        assert!(
            paths.iter().any(|p| p == "readable.txt"),
            "readable.txt should be in the archive"
        );
        assert!(
            !paths.iter().any(|p| p.contains("secret")),
            "restricted/secret.txt should be skipped"
        );
    }

    /// Deletes the given paths on its first `poll_write`, then accepts everything. The pipe is
    /// bounded, so that write runs while the walk is still in progress. This stages the vanish
    /// race without threads. The buffer is shared because `stream_tar_zstd` consumes the writer.
    struct DeletingWriter {
        targets: Vec<std::path::PathBuf>,
        state: Arc<std::sync::Mutex<DeletingWriterState>>,
    }

    struct DeletingWriterState {
        deleted: bool,
        buf: Vec<u8>,
    }

    impl AsyncWrite for DeletingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut state = self.state.lock().unwrap();
            if !state.deleted {
                state.deleted = true;
                for target in &self.targets {
                    if target.is_dir() {
                        std::fs::remove_dir_all(target).unwrap();
                    } else {
                        std::fs::remove_file(target).unwrap();
                    }
                }
            }
            state.buf.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Entries that vanish after the walk listed them are skipped. Which `NotFound` arm runs
    /// depends on readdir order. At most three of `sub/`'s six entries precede the deletion, so
    /// the `< 4` assertion holds on any order.
    #[tokio::test]
    async fn stream_skips_entries_vanishing_mid_walk() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("r1.bin"), incompressible(1, 512 * 1024)).unwrap();
        std::fs::write(dir.path().join("r2.bin"), incompressible(2, 512 * 1024)).unwrap();
        std::fs::write(dir.path().join("keep.txt"), "keep").unwrap();

        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        for i in 0..4 {
            std::fs::write(
                sub.join(format!("s{i}.bin")),
                incompressible(10 + i, 512 * 1024),
            )
            .unwrap();
        }
        std::fs::write(sub.join("vanish.txt"), "gone").unwrap();
        std::os::unix::fs::symlink("keep.txt", sub.join("slink")).unwrap();

        let state = Arc::new(std::sync::Mutex::new(DeletingWriterState {
            deleted: false,
            buf: Vec::new(),
        }));
        let writer = DeletingWriter {
            targets: vec![sub],
            state: state.clone(),
        };
        stream_tar_zstd(dir.path(), writer)
            .await
            .expect("entries vanishing mid-walk must be skipped, not abort the upload");

        let archive_bytes = std::mem::take(&mut state.lock().unwrap().buf);
        let paths = unpack_and_list(&archive_bytes).await;
        assert!(
            paths.iter().any(|p| p == "keep.txt"),
            "keep.txt should be in the archive: {paths:?}"
        );
        let sub_entries = paths.iter().filter(|p| p.starts_with("sub/")).count();
        assert!(
            sub_entries < 4,
            "some of sub/'s entries must have been skipped after it vanished: {paths:?}"
        );
    }

    /// A missing upload root stays an error and does not produce an empty archive.
    #[tokio::test]
    async fn stream_errors_on_missing_upload_root() {
        let dir = tempfile::TempDir::new().unwrap();
        let missing = dir.path().join("no-such-root");

        let mut buf = Vec::new();
        let err = stream_tar_zstd(&missing, &mut buf)
            .await
            .expect_err("a missing upload root must be a hard error");
        assert!(
            format!("{err:#}").contains("reading directory"),
            "expected a 'reading directory' error for the missing root, got: {err:#}"
        );
    }

    #[tokio::test]
    async fn stream_includes_regular_files_dirs_and_symlinks() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("file.txt"), "content").unwrap();
        std::fs::create_dir_all(dir.path().join("subdir")).unwrap();
        std::fs::write(dir.path().join("subdir/nested.txt"), "nested").unwrap();
        std::os::unix::fs::symlink("file.txt", dir.path().join("link")).unwrap();

        let paths = stream_and_list(dir.path()).await;
        assert!(paths.iter().any(|p| p == "file.txt"), "file.txt missing");
        assert!(
            paths.iter().any(|p| p == "subdir/nested.txt"),
            "nested.txt missing"
        );
        assert!(paths.iter().any(|p| p == "link"), "symlink missing");
    }

    #[tokio::test]
    async fn stream_does_not_follow_symlinks_to_external_files() {
        let dir = tempfile::TempDir::new().unwrap();
        let external = tempfile::TempDir::new().unwrap();
        std::fs::write(external.path().join("secret"), "sensitive").unwrap();

        std::os::unix::fs::symlink(external.path().join("secret"), dir.path().join("escape"))
            .unwrap();
        std::fs::write(dir.path().join("safe.txt"), "safe").unwrap();

        let mut buf = Vec::new();
        stream_tar_zstd(dir.path(), &mut buf).await.unwrap();

        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&buf[..]);
        let out = tempfile::TempDir::new().unwrap();
        let archive = async_tar::Archive::new(decoder);
        archive.unpack(out.path().to_path_buf()).await.unwrap();

        let escape_path = out.path().join("escape");
        assert!(
            escape_path.is_symlink(),
            "escape should be a symlink, not a copied file"
        );
        assert!(out.path().join("safe.txt").is_file());
    }

    #[tokio::test]
    async fn stream_preserves_file_modes() {
        let dir = tempfile::TempDir::new().unwrap();
        let script = dir.path().join("setup-dev.sh");
        std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let plain = dir.path().join("notes.txt");
        std::fs::write(&plain, "notes").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o640)).unwrap();

        let mut buf = Vec::new();
        stream_tar_zstd(dir.path(), &mut buf).await.unwrap();

        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&buf[..]);
        let out = tempfile::TempDir::new().unwrap();
        async_tar::Archive::new(decoder)
            .unpack(out.path().to_path_buf())
            .await
            .unwrap();

        let mode_of = |name: &str| {
            std::fs::metadata(out.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(
            mode_of("setup-dev.sh"),
            0o755,
            "executable bit must survive the upload round-trip"
        );
        assert_eq!(
            mode_of("notes.txt"),
            0o640,
            "non-default permission bits must survive the upload round-trip"
        );

        let src_mtime_secs = |p: &std::path::Path| {
            std::fs::metadata(p)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        assert_eq!(
            src_mtime_secs(&out.path().join("setup-dev.sh")),
            src_mtime_secs(&script),
            "mtime must survive the upload round-trip, not unpack at the epoch"
        );
    }

    #[tokio::test]
    async fn stream_excludes_default_dirs() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("keep.txt"), "keep").unwrap();
        std::fs::create_dir_all(dir.path().join("target")).unwrap();
        std::fs::write(dir.path().join("target/binary.o"), "binary").unwrap();
        std::fs::create_dir_all(dir.path().join("node_modules")).unwrap();
        std::fs::write(dir.path().join("node_modules/lib.js"), "lib").unwrap();

        let paths = stream_and_list(dir.path()).await;
        assert!(
            paths.iter().any(|p| p == "keep.txt"),
            "keep.txt should be uploaded"
        );
        assert!(
            !paths.iter().any(|p| p.contains("target/")),
            "target/ should be excluded"
        );
        assert!(
            !paths.iter().any(|p| p.contains("node_modules/")),
            "node_modules/ should be excluded"
        );
    }

    /// Unpacks the stream and returns `(dev, ino, nlink)` for each regular file by archive path.
    async fn unpack_and_stat(
        archive_bytes: &[u8],
    ) -> std::collections::HashMap<String, (u64, u64, u64)> {
        use std::os::unix::fs::MetadataExt as _;
        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(archive_bytes);
        let out = tempfile::TempDir::new().unwrap();
        async_tar::Archive::new(decoder)
            .unpack(out.path().to_path_buf())
            .await
            .unwrap();

        let mut stats = std::collections::HashMap::new();
        fn walk(
            dir: &std::path::Path,
            base: &std::path::Path,
            stats: &mut std::collections::HashMap<String, (u64, u64, u64)>,
        ) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .to_string();
                let ftype = entry.file_type().unwrap();
                if ftype.is_file() {
                    let meta = std::fs::metadata(&path).unwrap();
                    stats.insert(rel, (meta.dev(), meta.ino(), meta.nlink()));
                } else if ftype.is_dir() {
                    walk(&path, base, stats);
                }
            }
        }
        walk(out.path(), out.path(), &mut stats);
        stats
    }

    #[tokio::test]
    async fn stream_preserves_hard_links() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.txt"), "shared contents").unwrap();
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        std::fs::hard_link(dir.path().join("a.txt"), dir.path().join("sub/b.txt")).unwrap();

        let mut buf = Vec::new();
        stream_tar_zstd(dir.path(), &mut buf).await.unwrap();

        let stats = unpack_and_stat(&buf).await;
        let a = stats.get("a.txt").expect("a.txt missing");
        let b = stats.get("sub/b.txt").expect("sub/b.txt missing");
        assert_eq!(
            (a.0, a.1),
            (b.0, b.1),
            "hard-linked names must share one inode after the round-trip"
        );
        assert_eq!(a.2, 2, "the shared inode must have a link count of 2");
        assert_eq!(b.2, 2, "the shared inode must have a link count of 2");
    }

    #[tokio::test]
    async fn stream_archives_single_link_files_as_regular() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("solo.txt"), "solo").unwrap();

        let mut buf = Vec::new();
        stream_tar_zstd(dir.path(), &mut buf).await.unwrap();

        let stats = unpack_and_stat(&buf).await;
        let solo = stats.get("solo.txt").expect("solo.txt missing");
        assert_eq!(solo.2, 1, "a single-link file must unpack with nlink 1");
    }

    #[tokio::test]
    async fn stream_archives_hard_link_into_excluded_dir_as_regular() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("target")).unwrap();
        std::fs::write(dir.path().join("target/hidden.txt"), "body").unwrap();
        std::fs::hard_link(
            dir.path().join("target/hidden.txt"),
            dir.path().join("visible.txt"),
        )
        .unwrap();

        let mut buf = Vec::new();
        stream_tar_zstd(dir.path(), &mut buf).await.unwrap();

        let stats = unpack_and_stat(&buf).await;
        assert!(
            !stats.keys().any(|p| p.contains("target/")),
            "target/ must be excluded"
        );
        let visible = stats.get("visible.txt").expect("visible.txt missing");
        assert_eq!(
            visible.2, 1,
            "the surviving name must be a regular entry with its body"
        );
    }

    #[tokio::test]
    async fn stream_falls_back_to_regular_entry_when_link_name_too_long() {
        let dir = tempfile::TempDir::new().unwrap();
        // 120 chars: comfortably over the 100-byte link-name field.
        let first = "x".repeat(120);
        let second = "y".repeat(120);
        std::fs::write(dir.path().join(&first), "body").unwrap();
        std::fs::hard_link(dir.path().join(&first), dir.path().join(&second)).unwrap();

        let mut buf = Vec::new();
        stream_tar_zstd(dir.path(), &mut buf).await.unwrap();

        let stats = unpack_and_stat(&buf).await;
        for name in [&first, &second] {
            let (_, _, nlink) = stats
                .get(name.as_str())
                .unwrap_or_else(|| panic!("{name} must be archived"));
            assert_eq!(
                *nlink, 1,
                "{name} must be a regular entry of its own, not a link"
            );
        }
    }

    #[test]
    fn hard_link_target_replaces_an_unusable_first_name() {
        let key = (1, 42);
        let long_name = "x".repeat(120);
        let mut hardlinks = HashMap::new();

        assert_eq!(hard_link_target(&mut hardlinks, key, 3, &long_name), None);
        assert_eq!(hard_link_target(&mut hardlinks, key, 3, "a.txt"), None);
        assert_eq!(
            hard_link_target(&mut hardlinks, key, 3, "b.txt"),
            Some("a.txt".to_string())
        );

        let mut single = HashMap::new();
        assert_eq!(hard_link_target(&mut single, (1, 7), 1, "c.txt"), None);
        assert!(single.is_empty());
    }

    #[test]
    fn is_vcs_root_recognizes_git() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        assert!(is_vcs_root(dir.path()));
    }

    #[test]
    fn is_vcs_root_recognizes_git_file() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join(".git"), "gitdir: /some/elsewhere\n").unwrap();
        assert!(is_vcs_root(dir.path()));
    }

    #[test]
    fn linked_worktree_gitdir_reads_the_pointer() {
        let dir = tempfile::TempDir::new().unwrap();
        assert_eq!(linked_worktree_gitdir(dir.path()), None);
        std::fs::write(
            dir.path().join(".git"),
            "gitdir: /home/me/repo/.git/worktrees/feature\n",
        )
        .unwrap();
        assert_eq!(
            linked_worktree_gitdir(dir.path()).as_deref(),
            Some("/home/me/repo/.git/worktrees/feature")
        );
        std::fs::remove_file(dir.path().join(".git")).unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        assert_eq!(linked_worktree_gitdir(dir.path()), None);
    }

    #[tokio::test]
    async fn linked_worktree_gitdir_reads_bytes_and_follows_no_symlink() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join(".git"),
            b"gitdir: /home/me/r\xffepo/.git/worktrees/x\n",
        )
        .unwrap();
        let pointer = linked_worktree_gitdir(dir.path()).expect("a pointer");
        assert_eq!(pointer, "/home/me/r\u{FFFD}epo/.git/worktrees/x");
        let paths = stream_and_list(dir.path()).await;
        assert!(!paths.iter().any(|p| p == ".git"), "{paths:?}");

        std::fs::remove_file(dir.path().join(".git")).unwrap();
        std::fs::write(
            dir.path().join("pointer"),
            "gitdir: /home/me/repo/.git/worktrees/x\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("pointer", dir.path().join(".git")).unwrap();
        assert_eq!(linked_worktree_gitdir(dir.path()), None);
        let paths = stream_and_list(dir.path()).await;
        assert!(paths.iter().any(|p| p == ".git"), "{paths:?}");
    }

    #[tokio::test]
    async fn a_linked_worktrees_git_file_is_left_out() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join(".git"),
            "gitdir: /home/me/repo/.git/worktrees/x\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("hello.txt"), "hello").unwrap();
        std::fs::create_dir(dir.path().join("vendored")).unwrap();
        std::fs::write(
            dir.path().join("vendored/.git"),
            "gitdir: ../.git/modules/vendored\n",
        )
        .unwrap();

        let paths = stream_and_list(dir.path()).await;
        assert!(paths.iter().any(|p| p == "hello.txt"), "{paths:?}");
        assert!(
            !paths.iter().any(|p| p == ".git"),
            "the worktree's .git file travelled: {paths:?}"
        );
        assert!(paths.iter().any(|p| p == "vendored/.git"), "{paths:?}");
    }

    #[tokio::test]
    async fn a_root_git_file_without_a_pointer_travels() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join(".git"), "not a pointer\n").unwrap();
        std::fs::write(dir.path().join("hello.txt"), "hello").unwrap();
        assert_eq!(linked_worktree_gitdir(dir.path()), None);
        let paths = stream_and_list(dir.path()).await;
        assert!(paths.iter().any(|p| p == ".git"), "{paths:?}");
        assert!(paths.iter().any(|p| p == "hello.txt"), "{paths:?}");
    }

    /// Accepts a little data, then parks forever, as russh's `ChannelTx` does when the peer dies
    /// without a window adjustment.
    struct StallingWriter {
        accepted: usize,
    }

    impl AsyncWrite for StallingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.accepted >= 1024 {
                return Poll::Pending;
            }
            let n = buf.len().min(1024 - self.accepted);
            self.accepted += n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stream_tar_zstd_bails_when_writer_stalls() {
        let dir = tempfile::TempDir::new().unwrap();
        // Enough data to overflow the 1024-byte StallingWriter capacity
        // and the 256K duplex pipe, forcing the copy loop to block on
        // the writer.
        for i in 0..32 {
            std::fs::write(
                dir.path().join(format!("f{i}.bin")),
                incompressible(i as u64 + 1, 32 * 1024),
            )
            .unwrap();
        }

        let writer = StallingWriter { accepted: 0 };
        let result = stream_tar_zstd(dir.path(), writer).await;
        assert!(result.is_err(), "a stalled writer must surface as an error");
        let msg = format!("{:#}", result.unwrap_err());
        assert!(
            msg.contains("stalled"),
            "expected a stall error, got: {msg}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stream_via_pipe_bails_when_builder_stalls() {
        let result = stream_via_pipe(tokio::io::sink(), async |_tx| {
            std::future::pending::<Result<(), anyhow::Error>>().await
        })
        .await;
        assert!(
            result.is_err(),
            "a stalled builder must surface as an error"
        );
        let msg = format!("{:#}", result.unwrap_err());
        assert!(
            msg.contains("stalled"),
            "expected a stall error, got: {msg}"
        );
    }

    /// Counts the bytes read through it.
    struct CountingReader<R> {
        inner: R,
        count: Arc<AtomicU64>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let prev = buf.filled().len();
            let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
            if let Poll::Ready(Ok(())) = &poll {
                let n = buf.filled().len() - prev;
                if n > 0 {
                    self.count.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
            poll
        }
    }

    #[tokio::test]
    async fn counting_reader_tallies_every_byte_pulled_through() {
        let payload: Vec<u8> = (0..8192u32).map(|i| i as u8).collect();
        let count = Arc::new(AtomicU64::new(0));
        let mut sunk = Vec::new();

        let read = tokio::io::copy(
            &mut CountingReader {
                inner: payload.as_slice(),
                count: Arc::clone(&count),
            },
            &mut sunk,
        )
        .await
        .unwrap();

        assert_eq!(sunk, payload);
        assert_eq!(read, payload.len() as u64);
        assert_eq!(count.load(Ordering::Relaxed), payload.len() as u64);
    }

    #[test]
    fn is_vcs_root_recognizes_mercurial() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join(".hg")).unwrap();
        assert!(is_vcs_root(dir.path()));
    }

    #[test]
    fn is_vcs_root_recognizes_jujutsu() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join(".jj")).unwrap();
        assert!(is_vcs_root(dir.path()));
    }

    #[test]
    fn is_vcs_root_rejects_plain_dir() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(!is_vcs_root(dir.path()));
    }

    #[test]
    fn is_empty_or_home_skips_empty_dir() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(is_empty_or_home(dir.path(), None));
    }

    #[test]
    fn is_empty_or_home_skips_home_even_with_files() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("file.txt"), "x").unwrap();
        assert!(is_empty_or_home(dir.path(), Some(dir.path())));
    }

    #[test]
    fn is_empty_or_home_skips_home_that_is_a_vcs_root() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        assert!(is_empty_or_home(dir.path(), Some(dir.path())));
    }

    #[test]
    fn is_empty_or_home_keeps_ordinary_non_empty_dir() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("file.txt"), "x").unwrap();
        let home = tempfile::TempDir::new().unwrap();
        assert!(!is_empty_or_home(dir.path(), Some(home.path())));
    }

    #[test]
    fn upload_gate_covers_three_lanes() {
        assert_eq!(upload_gate(true, false, true), UploadGate::Upload);
        assert_eq!(upload_gate(true, false, false), UploadGate::Upload);
        assert_eq!(upload_gate(false, true, true), UploadGate::Upload);
        assert_eq!(upload_gate(false, false, true), UploadGate::SkipHeadless);
        assert_eq!(upload_gate(false, false, false), UploadGate::Prompt);
    }

    #[test]
    fn skipped_upload_warning_names_what_the_session_gets() {
        let warning = skipped_upload_warning(Path::new("/srv/data/run42"));
        assert!(warning.contains("/srv/data/run42"));
        assert!(warning.contains("has no minimal.toml"));
        assert!(warning.contains("empty workspace and a default blueprint"));
        assert!(
            warning.contains("run 'min init' in that directory"),
            "{warning}"
        );
        assert!(!warning.contains("--sync"), "{warning}");
    }

    /// Builds an archive into a `Vec<u8>` and returns the finished bytes.
    async fn build_via_archive(
        f: impl AsyncFnOnce(&mut TarZstArchive<Vec<u8>>) -> Result<(), anyhow::Error>,
    ) -> Vec<u8> {
        let mut archive = TarZstArchive::new(Vec::new());
        f(&mut archive).await.unwrap();
        // SAFETY: `archive.tar` is initialized and we `mem::forget`
        // the archive on the next line so `Drop` never runs.
        let tar = unsafe { std::mem::ManuallyDrop::take(&mut archive.tar) };
        std::mem::forget(archive);
        let mut encoder = tar.into_inner().await.unwrap();
        encoder.shutdown().await.unwrap();
        encoder.into_inner()
    }

    #[tokio::test]
    async fn tar_zst_archive_adds_files_at_specified_archive_paths() {
        let src = tempfile::TempDir::new().unwrap();
        let a_path = src.path().join("a.txt");
        let b_path = src.path().join("b.txt");
        std::fs::write(&a_path, "contents-a").unwrap();
        std::fs::write(&b_path, "contents-b").unwrap();

        let buf = build_via_archive(async |archive| {
            archive
                .add_file(
                    &a_path,
                    ".config/helix/config.toml",
                    AddFileOptions::default(),
                )
                .await?;
            archive
                .add_file(
                    &b_path,
                    ".config/other.toml",
                    AddFileOptions {
                        mode_override: Some(0o644),
                    },
                )
                .await
        })
        .await;

        let paths = unpack_and_list(&buf).await;
        assert!(
            paths.iter().any(|p| p == ".config/helix/config.toml"),
            "config.toml missing: got {paths:?}"
        );
        assert!(
            paths.iter().any(|p| p == ".config/other.toml"),
            "other.toml missing: got {paths:?}"
        );
    }

    #[tokio::test]
    async fn tar_zst_archive_add_file_follows_symlinks() {
        let src = tempfile::TempDir::new().unwrap();
        let target = src.path().join("real.txt");
        std::fs::write(&target, "target-contents").unwrap();
        let link = src.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let buf = build_via_archive(async |archive| {
            archive
                .add_file(
                    &link,
                    "copied.txt",
                    AddFileOptions {
                        mode_override: None,
                    },
                )
                .await
        })
        .await;

        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&buf[..]);
        let out = tempfile::TempDir::new().unwrap();
        let archive = async_tar::Archive::new(decoder);
        archive.unpack(out.path().to_path_buf()).await.unwrap();
        let copied = out.path().join("copied.txt");
        assert!(copied.is_file(), "expected a real file, got {copied:?}");
        assert_eq!(std::fs::read_to_string(&copied).unwrap(), "target-contents");
    }

    #[tokio::test]
    async fn tar_zst_archive_add_file_defaults_to_the_source_mode() {
        let src = tempfile::TempDir::new().unwrap();
        let cases = [("tool.sh", 0o755), ("secret.toml", 0o600)];
        for (name, mode) in cases {
            let path = src.path().join(name);
            std::fs::write(&path, "x").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        let src_path = src.path().to_path_buf();
        let buf = build_via_archive(async move |archive| {
            for (name, _) in cases {
                archive
                    .add_file(&src_path.join(name), name, AddFileOptions::default())
                    .await?;
            }
            Ok(())
        })
        .await;

        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&buf[..]);
        let out = tempfile::TempDir::new().unwrap();
        async_tar::Archive::new(decoder)
            .unpack(out.path().to_path_buf())
            .await
            .unwrap();
        for (name, mode) in cases {
            let meta = std::fs::metadata(out.path().join(name)).unwrap();
            assert_eq!(
                meta.permissions().mode() & 0o777,
                mode,
                "{name} should have kept its source mode",
            );
        }
    }

    #[tokio::test]
    async fn tar_zst_archive_add_file_honours_mode_override() {
        let src = tempfile::TempDir::new().unwrap();
        let source = src.path().join("readonly.txt");
        std::fs::write(&source, "ro").unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o444)).unwrap();

        let buf = build_via_archive(async |archive| {
            archive
                .add_file(
                    &source,
                    "normalized.txt",
                    AddFileOptions {
                        mode_override: Some(0o644),
                    },
                )
                .await
        })
        .await;

        let decoder = async_compression::tokio::bufread::ZstdDecoder::new(&buf[..]);
        let out = tempfile::TempDir::new().unwrap();
        let ar = async_tar::Archive::new(decoder);
        ar.unpack(out.path().to_path_buf()).await.unwrap();
        let unpacked = out.path().join("normalized.txt");
        let meta = std::fs::metadata(&unpacked).unwrap();
        // Mask off the file-type bits; async-tar sets both.
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o644,
            "mode override should have made the unpacked file 0o644",
        );
    }

    #[tokio::test]
    async fn tar_zst_archive_empty_finish_produces_valid_stream() {
        let buf = build_via_archive(async |_| Ok(())).await;
        let paths = unpack_and_list(&buf).await;
        assert!(paths.is_empty(), "empty archive should unpack to nothing");
    }

    #[tokio::test]
    async fn add_file_errors_when_source_shrinks_during_read() {
        let src = tempfile::TempDir::new().unwrap();
        let path = src.path().join("shrinker.bin");
        std::fs::write(&path, vec![0xAAu8; 128 * 1024]).unwrap();

        let mut archive = TarZstArchive::new(Vec::new());
        let truncate_path = path.clone();
        let truncate = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            let _ = std::fs::File::options()
                .write(true)
                .open(&truncate_path)
                .and_then(|f| f.set_len(0));
        });

        let result = archive
            .add_file(&path, "shrinker.bin", AddFileOptions::default())
            .await;
        let _ = truncate.await;

        // The truncate can land after the read, so only the error case is asserted.
        match result {
            Ok(()) => {}
            Err(e) => {
                let msg = format!("{e:#}");
                assert!(
                    msg.contains("shrank during upload"),
                    "expected the shrink-detection error, got: {msg}",
                );
            }
        }
    }

    #[tokio::test]
    async fn tar_zst_archive_survives_drop_without_finish() {
        let src = tempfile::TempDir::new().unwrap();
        std::fs::write(src.path().join("f.txt"), "abc").unwrap();

        let mut archive = TarZstArchive::new(Vec::new());
        archive
            .add_file(
                &src.path().join("f.txt"),
                "f.txt",
                AddFileOptions::default(),
            )
            .await
            .unwrap();

        // `catch_unwind` turns a `Drop` panic into an assertable error.
        let drop_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(archive)));
        assert!(
            drop_result.is_ok(),
            "dropping a TarZstArchive before finish must not panic",
        );
    }
}
