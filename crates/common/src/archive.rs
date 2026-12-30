//! Common code for working with archives.

use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf, StripPrefixError};

const ZSTD_LEVEL: i32 = 5;

/// Cap on how many bytes an xz stream may decompress to before extraction. Only xz needs one,
/// because it is the one arm that buffers the whole decompressed tar to disk first. 4 GiB clears
/// the largest source tarballs in common use (LLVM, the kernel) and still bounds a hostile stream.
const MAX_XZ_DECOMPRESSED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// A [`Write`] wrapper that stops accepting bytes past a cap.
/// `lzma_rs` wraps write errors in its own error type, so overflow is reported through
/// [`Self::overflowed`] instead of only the `io::Error`.
struct LimitedWriter<W> {
    inner: W,
    written: u64,
    max: u64,
    overflowed: bool,
}

impl<W: Write> LimitedWriter<W> {
    fn new(inner: W, max: u64) -> Self {
        Self {
            inner,
            written: 0,
            max,
            overflowed: false,
        }
    }

    fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let remaining = self.max.saturating_sub(self.written);
        if (buf.len() as u64) > remaining {
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("decompressed output exceeds {} bytes", self.max),
            ));
        }
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Errors which can occur when working with archives.
#[derive(Debug)]
#[non_exhaustive]
pub enum ArchiveError {
    IO(std::io::Error),
    StripPrefix(StripPrefixError),
    CompressionError(String),
    /// A tar entry's path resolved outside the destination directory.
    PathTraversal(PathBuf),
    /// An xz stream decompressed past [`MAX_XZ_DECOMPRESSED_BYTES`].
    DecompressedTooLarge {
        /// The cap that was exceeded, in bytes.
        max: u64,
    },
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchiveError::IO(e) => write!(f, "I/O error: {}", e),
            ArchiveError::StripPrefix(e) => write!(f, "strip prefix error: {}", e),
            ArchiveError::CompressionError(s) => write!(f, "compression error: {}", s),
            ArchiveError::PathTraversal(p) => {
                write!(
                    f,
                    "tar entry {} escapes the destination directory",
                    p.display()
                )
            }
            ArchiveError::DecompressedTooLarge { max } => {
                write!(f, "xz stream decompressed too large: over {max} bytes")
            }
        }
    }
}

impl std::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ArchiveError::IO(e) => Some(e),
            ArchiveError::StripPrefix(e) => Some(e),
            ArchiveError::CompressionError(_) => None,
            ArchiveError::PathTraversal(_) => None,
            ArchiveError::DecompressedTooLarge { .. } => None,
        }
    }
}

impl From<StripPrefixError> for ArchiveError {
    fn from(spe: StripPrefixError) -> Self {
        Self::StripPrefix(spe)
    }
}

impl From<std::io::Error> for ArchiveError {
    fn from(e: std::io::Error) -> Self {
        Self::IO(e)
    }
}

impl From<lzma_rs::error::Error> for ArchiveError {
    fn from(e: lzma_rs::error::Error) -> Self {
        match e {
            lzma_rs::error::Error::HeaderTooShort(e) | lzma_rs::error::Error::IoError(e) => {
                Self::IO(e)
            }
            lzma_rs::error::Error::LzmaError(s) | lzma_rs::error::Error::XzError(s) => {
                Self::CompressionError(s)
            }
        }
    }
}

/// Compresses files in the given directory into a .tar.zst, returning the compressed file + its sha256.
///
/// A symlink to a directory is written as a link when its target stays inside `dir`, as a symlink
/// to a file always is, so the extracted tree has the links `dir` has. A link to a directory
/// outside `dir` would be skipped at extraction ([`extract_compressed_tar`]), so the files it
/// leads to are written in its place.
pub fn compress_dir<P: AsRef<Path>>(
    dir: P,
    override_level: Option<i32>,
    match_globs: &Option<globset::GlobSet>,
) -> Result<(std::fs::File, [u8; 32]), std::io::Error> {
    let root = std::fs::canonicalize(dir.as_ref())?;
    let mut tar_file = tempfile::tempfile()?;
    let mut hasher = super::HashWriter(Sha256::new());
    {
        let mut w = super::Tee::new(&mut tar_file, &mut hasher);
        let encoder = zstd::stream::Encoder::new(&mut w, override_level.unwrap_or(ZSTD_LEVEL))?;
        let mut tar_builder = tar::Builder::new(encoder);
        tar_builder.mode(tar::HeaderMode::Deterministic);
        tar_builder.follow_symlinks(false);
        add_tree(
            &mut tar_builder,
            dir.as_ref(),
            ".",
            match_globs,
            DirLinks::KeepInner(&root),
        )?;
        tar_builder.into_inner()?.finish()?;
    }
    use std::io::Seek;
    tar_file.seek(std::io::SeekFrom::Start(0))?;

    Ok((tar_file, hasher.0.finalize().into()))
}

/// What becomes of a symlink to a directory when a tree is written to a tarball.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirLinks<'a> {
    /// A link that leads to the same directory in the extracted tree as in the tree at this
    /// canonical path is written as a link. Any other is followed, and so is every link beneath
    /// it: what it leads to moves to the link's place, where a relative target means another path.
    KeepInner(&'a Path),
    /// Every one is followed: a directory is written with the files the link leads to.
    Follow,
}

/// Whether the symlink to a directory at `link`, packed as `tar_path`, leads to the same directory
/// of the tree at `root` (a canonical path) once extracted. Extraction reads the target by its
/// text alone, so the path the text gives has to be the one the filesystem gives.
fn link_stays_inside(link: &Path, tar_path: &Path, root: &Path) -> std::io::Result<bool> {
    let target = std::fs::read_link(link)?;
    let base = tar_path.parent().unwrap_or_else(|| Path::new(""));
    let Some(by_text) = normalize_within_root(&base.join(target)) else {
        return Ok(false);
    };
    let real = std::fs::canonicalize(link)?;
    Ok(real.starts_with(root)
        && std::fs::canonicalize(root.join(by_text)).is_ok_and(|path| path == real))
}

/// Gives the files and directories under `dir` the permissions and the files the modification time
/// that [`compress_dir`] writes and [`extract_compressed_tar`] restores: `0o755` for a directory or
/// a file its owner can execute, `0o644` for any other file, and one fixed time.
///
/// A tree that has been through this looks the same to a build as the tree fetched from the cache
/// after it was packed. `dir` itself is left as it is. The files must not be hard links of files
/// elsewhere, which would change with them.
pub fn settle_tree(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let mtime =
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(tar::DETERMINISTIC_TIMESTAMP);

    for entry in super::walk::new(dir).min_depth(1) {
        let entry = entry.map_err(super::walk::io_error)?;
        let file_type = entry.file_type();
        if !file_type.is_file() && !file_type.is_dir() {
            continue;
        }
        let path = entry.path();
        let mode = std::fs::symlink_metadata(path)?.permissions().mode();
        let settled = if file_type.is_dir() || mode & 0o100 != 0 {
            0o755
        } else {
            0o644
        };
        // The mode first: a file its owner cannot read could not be opened to set its time.
        if mode & 0o7777 != settled {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(settled))?;
        }
        if file_type.is_file() {
            std::fs::File::open(path)?.set_times(std::fs::FileTimes::new().set_modified(mtime))?;
        }
    }
    Ok(())
}

/// Recursively adds the specified directory to the given tarball.
///
/// A symlink to a directory is followed: the tarball gets a directory with the files it leads to.
/// An image layer relies on that, because a link in one layer would replace a directory of the
/// same path in the layers below it.
///
/// Arguments:
///  * `tar_prefix` should be the "." or a prefix to prepend to all entries being written.
///  * `match_globs` if set, only file paths which match the glob will be written.
///
/// Entries are written in deterministic order, regardless of the iteration order of
/// the underlying filesystem.
pub fn add_dir_to_tar<W: Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    tar_prefix: &str,
    match_globs: &Option<globset::GlobSet>,
) -> std::io::Result<()> {
    add_tree(tar, src_dir, tar_prefix, match_globs, DirLinks::Follow)
}

fn add_tree<W: Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    tar_prefix: &str,
    match_globs: &Option<globset::GlobSet>,
    dir_links: DirLinks<'_>,
) -> std::io::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(src_dir)?
        .map(|e| match e {
            Ok(e) => Ok((e.file_name(), e)),
            Err(e) => Err(e),
        })
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, entry) in entries.into_iter() {
        let path = entry.path();
        let tar_path = if tar_prefix == "." {
            PathBuf::from(name)
        } else {
            PathBuf::from(tar_prefix).join(name)
        };

        let matched = match_globs
            .as_ref()
            .map(|gs| gs.is_match(&tar_path))
            .unwrap_or(true);
        // A link no glob matches is followed, since a glob may name files beneath it.
        let is_dir = path.is_dir();
        let is_dir_link = is_dir && entry.file_type()?.is_symlink();
        let keep_link = match dir_links {
            DirLinks::KeepInner(root) => {
                is_dir_link && matched && link_stays_inside(&path, &tar_path, root)?
            }
            DirLinks::Follow => false,
        };

        if is_dir && !keep_link {
            tar.append_dir(&tar_path, &path)?;
            add_tree(
                tar,
                &path,
                &tar_path.to_string_lossy(),
                match_globs,
                if is_dir_link {
                    DirLinks::Follow
                } else {
                    dir_links
                },
            )?;
        } else if matched {
            tar.append_path_with_name(&path, &tar_path)?;
        }
    }
    Ok(())
}

/// Compression formats which can wrap a tarball.
#[derive(Debug, Clone, Copy)]
pub enum Compression {
    None,
    Gzip,
    Xz,
    Zstd,
    Bz2,
}

impl Compression {
    /// Detect compression format from file extension, if recognized.
    pub fn from_extension(path: &str) -> Option<Self> {
        if path.ends_with(".tar.gz") || path.ends_with(".tgz") {
            Some(Compression::Gzip)
        } else if path.ends_with(".tar.xz") {
            Some(Compression::Xz)
        } else if path.ends_with(".tar.zst") {
            Some(Compression::Zstd)
        } else if path.ends_with(".tar.bz2") {
            Some(Compression::Bz2)
        } else if path.ends_with(".tar") {
            Some(Compression::None)
        } else {
            None
        }
    }
}

/// Extracts the given compressed tarball to the given destination directory, stripping
/// `strip_prefix` from entry paths.
///
/// On Linux, when this returns `Ok`, the extracted entries are on stable storage, so a caller may
/// publish `dest_dir` with a rename and a crash can at worst leave it unpublished. The archive is
/// synced with one flush rather than one per file, because the cost of a per-file `fsync` grows
/// with the number of files and with other I/O on the filesystem. On other platforms only regular
/// files are synced: directory entries are not, so after a crash a published `dest_dir` can be
/// missing names.
pub fn extract_compressed_tar<R: Read>(
    reader: R,
    compression: Compression,
    dest_dir: &Path,
    strip_prefix: Option<&String>,
) -> Result<(), ArchiveError> {
    match compression {
        Compression::None => extract_tar_impl(reader, dest_dir, strip_prefix),
        Compression::Gzip => {
            let decoder = flate2::read::GzDecoder::new(reader);
            extract_tar_impl(decoder, dest_dir, strip_prefix)
        }
        Compression::Zstd => {
            let decoder = zstd::Decoder::new(reader)?;
            extract_tar_impl(decoder, dest_dir, strip_prefix)
        }
        Compression::Xz => {
            // `lzma_rs` only offers a one-shot decompress, so this arm writes the whole tar to a
            // tempfile before any entry is validated. The cap stops a small hostile archive from
            // filling the disk.
            let mut decomp_buf =
                LimitedWriter::new(tempfile::tempfile()?, MAX_XZ_DECOMPRESSED_BYTES);
            // `lzma_rs` panics on some malformed streams: `backward_size + 1` in its xz footer
            // check overflows at `u32::MAX`, which aborts in overflow-checked builds. The panic is
            // caught so this function never panics.
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                lzma_rs::xz_decompress(&mut std::io::BufReader::new(reader), &mut decomp_buf)
            }))
            .unwrap_or_else(|_| {
                Err(lzma_rs::error::Error::XzError(
                    "xz decoder panicked on malformed input".to_string(),
                ))
            });
            // Check the cap first: `lzma_rs` wraps our write error and may swallow it, which would
            // extract a truncated tar.
            if decomp_buf.overflowed {
                return Err(ArchiveError::DecompressedTooLarge {
                    max: MAX_XZ_DECOMPRESSED_BYTES,
                });
            }
            res?;
            let mut decomp_buf = decomp_buf.into_inner();
            std::io::Seek::rewind(&mut decomp_buf)?;
            extract_tar_impl(decomp_buf, dest_dir, strip_prefix)
        }
        Compression::Bz2 => {
            let decoder = bzip2::read::BzDecoder::new(reader);
            extract_tar_impl(decoder, dest_dir, strip_prefix)
        }
    }
}

/// Lexically resolves `.` and `..` in a relative path without touching the filesystem.
///
/// Returns `None` if the path is absolute or a `..` would climb above the starting directory.
/// Unlike [`Path::join`], this refuses entries and link targets that resolve outside `dest_dir`.
///
/// Lexical only: it cannot see symlinks, so a caller that touches the filesystem must also check
/// the resolved path. It is public so that crates joining an untrusted relative path onto a root
/// share one check.
pub fn normalize_within_root(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => return None,
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(c) => out.push(c),
        }
    }
    Some(out)
}

fn extract_tar_impl<R: Read>(
    reader: R,
    dest_dir: &Path,
    strip_prefix: Option<&String>,
) -> Result<(), ArchiveError> {
    let mut archive = tar::Archive::new(reader);
    let mut sync = ExtractSync::new(dest_dir)?;

    // Every archive goes through this loop, with or without a prefix to strip, because
    // `Archive::unpack` writes link targets verbatim and the input is untrusted either way.
    for entry in archive.entries()? {
        let mut entry = entry?;
        let p = entry.path()?;
        if p.as_ref().as_os_str() == "pax_global_header" {
            continue;
        }
        let stripped = match strip_prefix {
            Some(prefix) => p.strip_prefix(prefix)?.to_owned(),
            None => p.into_owned(),
        };

        // `Path::join` lets `../../x` or an absolute path escape `dest_dir`, and `Entry::unpack`
        // does not contain the write.
        let safe_path = normalize_within_root(&stripped)
            .ok_or_else(|| ArchiveError::PathTraversal(stripped.clone()))?;

        // A link whose target escapes the tree would let a later entry be written through it.
        // Such links are skipped instead of failing, because upstream tarballs ship them in test
        // fixtures. The target is relative to the link's directory for a symlink and to `dest_dir`
        // for a hardlink.
        let entry_type = entry.header().entry_type();
        // A hardlink also needs the explicit creation below. `Entry::unpack` passes `target_base:
        // None` to tar, which resolves the link name against the process CWD, so `etc/shadow` would
        // link the real `/etc/shadow` into the destination. No path check can see that.
        let mut hardlink_src: Option<PathBuf> = None;
        if (entry_type.is_symlink() || entry_type.is_hard_link())
            && let Some(target) = entry.link_name()?
        {
            let base = if entry_type.is_symlink() {
                safe_path.parent().unwrap_or_else(|| Path::new(""))
            } else {
                Path::new("")
            };
            match normalize_within_root(&base.join(target.as_ref())) {
                None => {
                    tracing::warn!(
                        entry = %stripped.display(),
                        target = %target.display(),
                        "skipping tar link whose target escapes the destination"
                    );
                    continue;
                }
                Some(normalized) if entry_type.is_hard_link() => {
                    hardlink_src = Some(normalized);
                }
                Some(_) => {}
            }
        }

        // Not every tarball lists a directory entry before the files in it.
        if let Some(dirs) = safe_path.parent()
            && !dirs.as_os_str().is_empty()
        {
            let dir_path = dest_dir.join(dirs);
            if !std::fs::exists(&dir_path)? {
                std::fs::create_dir_all(dir_path)?;
            }
        }

        if let Some(rel_src) = hardlink_src {
            let link_src = dest_dir.join(&rel_src);
            match std::fs::hard_link(&link_src, dest_dir.join(&safe_path)) {
                Ok(()) => {}
                Err(e) => {
                    // The target is often not extracted yet or absent from the archive. Like an
                    // escaping link, this is skipped instead of aborting.
                    tracing::warn!(
                        entry = %stripped.display(),
                        target = %rel_src.display(),
                        error = %e,
                        "skipping tar hardlink that could not be created"
                    );
                }
            }
            continue;
        }

        // `Entry::unpack` is disallowed workspace-wide because it resolves hardlink targets against
        // the process CWD. Hardlinks were handled above, so only files, directories and checked
        // symlinks reach it.
        #[expect(clippy::disallowed_methods)]
        if let tar::Unpacked::File(f) = entry.unpack(dest_dir.join(&safe_path))? {
            sync.file_written(f)?;
        }
    }

    sync.finish(dest_dir)?;
    Ok(())
}

/// Makes an extraction durable with one flush for the whole archive instead of one per file.
///
/// - Linux: nothing per file, then one `syncfs(2)` of the filesystem holding the destination,
///   which writes back the file data and the new directory entries. `syncfs` flushes the whole
///   filesystem, so an extraction may also wait on other processes' writeback. On a filesystem
///   that does not implement `syncfs` (some FUSE and network mounts), every file and directory
///   under the destination is synced one by one instead (see [`sync_tree`]).
/// - macOS: `File::sync_all` is `F_FULLFSYNC`, which also flushes the drive's write cache. Each
///   file gets a plain `fsync(2)` (data handed to the drive) and the last one gets `F_FULLFSYNC`,
///   whose cache flush covers the writes before it.
/// - Elsewhere: `sync_all` per file.
struct ExtractSync {
    /// `dest_dir`, opened before the first entry is written. Linux tracks write-back errors per
    /// filesystem and samples that state when a descriptor is opened; `syncfs` on this descriptor
    /// reports an error recorded since then even if another process's `syncfs` has already
    /// reported it. A descriptor opened after the writes could miss it.
    #[cfg(target_os = "linux")]
    dest: std::fs::File,
    /// The last file written, kept open for the final cache flush.
    #[cfg(target_os = "macos")]
    last: Option<std::fs::File>,
}

impl ExtractSync {
    #[cfg(target_os = "linux")]
    fn new(dest_dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(dest_dir)?;
        Ok(Self {
            dest: std::fs::File::open(dest_dir)?,
        })
    }

    #[cfg(target_os = "macos")]
    fn new(_dest_dir: &Path) -> std::io::Result<Self> {
        Ok(Self { last: None })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn new(_dest_dir: &Path) -> std::io::Result<Self> {
        Ok(Self {})
    }

    #[cfg(target_os = "linux")]
    fn file_written(&mut self, _f: std::fs::File) -> std::io::Result<()> {
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn file_written(&mut self, f: std::fs::File) -> std::io::Result<()> {
        nix::unistd::fsync(&f)?;
        self.last = Some(f);
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn file_written(&mut self, f: std::fs::File) -> std::io::Result<()> {
        f.sync_all()
    }

    #[cfg(target_os = "linux")]
    fn finish(self, dest_dir: &Path) -> std::io::Result<()> {
        use nix::errno::Errno;
        // On Linux 5.8 and later, `syncfs` blocks until the filesystem's dirty data and metadata
        // are written back and reports any write-back error recorded since `self.dest` was opened.
        // Older kernels write back but report no write-back error.
        let err = match nix::unistd::syncfs(&self.dest) {
            Ok(()) => return Ok(()),
            // An unsupported operation is the filesystem's answer, not a failed write-back.
            Err(e @ (Errno::ENOSYS | Errno::EINVAL | Errno::EOPNOTSUPP)) => e,
            Err(e) => return Err(e.into()),
        };
        tracing::debug!(
            dest = %dest_dir.display(),
            error = %err,
            "syncfs unsupported here; syncing each file and directory instead"
        );
        let meta = self.dest.metadata()?;
        sync_tree(dest_dir, &meta)
    }

    #[cfg(target_os = "macos")]
    fn finish(self, _dest_dir: &Path) -> std::io::Result<()> {
        match self.last {
            Some(f) => f.sync_all(),
            None => Ok(()),
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn finish(self, _dest_dir: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

/// The Linux fallback when `syncfs` is unsupported: syncs every regular file and directory under
/// `dir`, children before the directory holding them, so the directory entries are durable too.
/// Every caller extracts into a directory of its own, so the walk covers this extraction's names
/// and nothing else.
///
/// The walk descends only into real directories as `read_dir` reports them and never follows a
/// symlink, so no path it opens resolves through a link to a directory it has not reached yet.
/// Extraction has already applied each directory's archive mode, which may deny the owner read or
/// search (`0o000`, `0o600`), so a directory is lent owner read and search as the walk enters it.
/// Its mode is restored on its open descriptor just before its own sync, after everything beneath
/// it is synced, so the sync also makes the restored mode durable. On an error the lent mode is
/// restored by path.
///
/// `meta` is `dir`'s metadata, taken without following a symlink except for the destination
/// itself, which a caller may name through one.
#[cfg(target_os = "linux")]
fn sync_tree(dir: &Path, meta: &std::fs::Metadata) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o7777;
    let lend = mode & 0o500 != 0o500;
    if lend {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode | 0o500))?;
    }
    let result = sync_dir(dir, lend.then_some(mode));
    if result.is_err()
        && lend
        && let Err(e) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
    {
        tracing::warn!(path = %dir.display(), error = %e, "could not restore directory mode");
    }
    result
}

/// Syncs everything beneath `dir`, then `dir` itself, first setting `dir` back to `restore` on its
/// open descriptor when [`sync_tree`] lent it a mode.
#[cfg(target_os = "linux")]
fn sync_dir(dir: &Path, restore: Option<u32>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // The listing is collected and its directory stream closed before descending, so the walk
    // holds no descriptor per level and a deep tree cannot run out of them.
    let children = std::fs::read_dir(dir)?
        // `DirEntry::metadata` does not follow a symlink.
        .map(|entry| entry.and_then(|e| Ok((e.path(), e.metadata()?))))
        .collect::<std::io::Result<Vec<_>>>()?;
    for (path, child) in children {
        if child.is_dir() {
            sync_tree(&path, &child)?;
        } else if child.is_file() {
            sync_by_path(&path)?;
        }
    }
    let f = std::fs::File::open(dir)?;
    if let Some(mode) = restore {
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    f.sync_all()
}

/// Syncs the regular file or directory at `path` for the Linux per-file fallback; any other kind
/// of name (a symlink, say) is skipped. Every component of `path` is a real directory the walk in
/// [`sync_tree`] has entered. Extraction has already applied the archive's mode, which may deny
/// the owner read (`0o000`, write-only, `0o300`). The entry was created by this extraction, so
/// the owner may lend itself read to open it. The mode is restored on the open
/// descriptor before the sync, so the sync also makes the restored mode durable.
#[cfg(target_os = "linux")]
fn sync_by_path(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() && !meta.is_dir() {
        return Ok(());
    }
    match std::fs::File::open(path) {
        Ok(f) => f.sync_all(),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let mode = std::fs::Permissions::from_mode(meta.permissions().mode() & 0o7777);
            let mut lent = mode.clone();
            lent.set_mode(mode.mode() | 0o400);
            std::fs::set_permissions(path, lent)?;
            let f = match std::fs::File::open(path) {
                Ok(f) => f,
                Err(e) => {
                    std::fs::set_permissions(path, mode)?;
                    return Err(e);
                }
            };
            f.set_permissions(mode)?;
            f.sync_all()
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compression_from_extension() {
        assert!(matches!(
            Compression::from_extension("file.tar.gz"),
            Some(Compression::Gzip)
        ));
        assert!(matches!(
            Compression::from_extension("file.tar.xz"),
            Some(Compression::Xz)
        ));
        assert!(matches!(
            Compression::from_extension("file.tar.zst"),
            Some(Compression::Zstd)
        ));
        assert!(matches!(
            Compression::from_extension("file.tar"),
            Some(Compression::None)
        ));
        assert!(Compression::from_extension("file.zip").is_none());
        assert!(Compression::from_extension("file.txt").is_none());
    }

    #[test]
    fn extract_uncompressed_tar() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            let content = b"Hello, World!";
            let mut header = tar::Header::new_gnu();
            header.set_path("test.txt").unwrap();
            header.set_size(content.len() as u64);
            header.set_cksum();
            builder.append(&header, &content[..]).unwrap();

            builder.finish().unwrap();
        }

        extract_compressed_tar(&tar_data[..], Compression::None, extract_dir.path(), None)?;

        let extracted_path = extract_dir.path().join("test.txt");
        assert!(extracted_path.exists());
        let contents = std::fs::read_to_string(extracted_path).unwrap();
        assert_eq!(contents, "Hello, World!");

        Ok(())
    }

    #[test]
    fn extract_with_prefix() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            let mut dir_header = tar::Header::new_gnu();
            dir_header.set_path("prefix/").unwrap();
            dir_header.set_size(0);
            dir_header.set_mode(0o755);
            dir_header.set_entry_type(tar::EntryType::Directory);
            dir_header.set_cksum();
            builder.append(&dir_header, &[][..]).unwrap();

            let mut subdir_header = tar::Header::new_gnu();
            subdir_header.set_path("prefix/subdir/").unwrap();
            subdir_header.set_size(0);
            subdir_header.set_mode(0o755);
            subdir_header.set_entry_type(tar::EntryType::Directory);
            subdir_header.set_cksum();
            builder.append(&subdir_header, &[][..]).unwrap();

            let content = b"Test content";
            let mut header = tar::Header::new_gnu();
            header.set_path("prefix/subdir/file.txt").unwrap();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &content[..]).unwrap();

            builder.finish().unwrap();
        }

        extract_compressed_tar(
            &tar_data[..],
            Compression::None,
            extract_dir.path(),
            Some(&"prefix".to_string()),
        )?;

        let extracted_path = extract_dir.path().join("subdir/file.txt");
        assert!(extracted_path.exists());
        let contents = std::fs::read_to_string(extracted_path).unwrap();
        assert_eq!(contents, "Test content");

        assert!(!extract_dir.path().join("prefix").exists());

        Ok(())
    }

    #[test]
    fn extract_rejects_parent_dir_traversal() {
        let extract_dir = tempfile::tempdir().unwrap();

        // The tar writer refuses a `..` path via `set_path`, so write the header name field
        // directly.
        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let content = b"pwned";
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            let name = b"prefix/../../evil.txt";
            header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
            header.set_cksum();
            builder.append(&header, &content[..]).unwrap();
            builder.finish().unwrap();
        }

        let err = extract_compressed_tar(
            &tar_data[..],
            Compression::None,
            extract_dir.path(),
            Some(&"prefix".to_string()),
        )
        .unwrap_err();
        assert!(
            matches!(err, ArchiveError::PathTraversal(_)),
            "expected PathTraversal, got {err:?}"
        );
        assert!(
            !extract_dir
                .path()
                .parent()
                .unwrap()
                .join("evil.txt")
                .exists()
        );
    }

    #[test]
    fn extract_skips_escaping_symlink() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_path("prefix/link").unwrap();
            link.set_link_name("../../../etc").unwrap();
            link.set_size(0);
            link.set_cksum();
            builder.append(&link, &[][..]).unwrap();

            let content = b"ok";
            let mut file = tar::Header::new_gnu();
            file.set_path("prefix/keep.txt").unwrap();
            file.set_size(content.len() as u64);
            file.set_cksum();
            builder.append(&file, &content[..]).unwrap();

            builder.finish().unwrap();
        }

        extract_compressed_tar(
            &tar_data[..],
            Compression::None,
            extract_dir.path(),
            Some(&"prefix".to_string()),
        )?;

        // `symlink_metadata` sees even a dangling link.
        assert!(extract_dir.path().join("link").symlink_metadata().is_err());
        assert_eq!(
            std::fs::read_to_string(extract_dir.path().join("keep.txt")).unwrap(),
            "ok"
        );
        Ok(())
    }

    #[test]
    fn skipping_escaping_symlink_still_contains_write_through() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);

            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Symlink);
            link.set_path("prefix/link").unwrap();
            link.set_link_name("../../../etc").unwrap();
            link.set_size(0);
            link.set_cksum();
            builder.append(&link, &[][..]).unwrap();

            let content = b"pwned";
            let mut file = tar::Header::new_gnu();
            file.set_path("prefix/link/passwd").unwrap();
            file.set_size(content.len() as u64);
            file.set_cksum();
            builder.append(&file, &content[..]).unwrap();

            builder.finish().unwrap();
        }

        extract_compressed_tar(
            &tar_data[..],
            Compression::None,
            extract_dir.path(),
            Some(&"prefix".to_string()),
        )?;

        assert_eq!(
            std::fs::read_to_string(extract_dir.path().join("link/passwd")).unwrap(),
            "pwned"
        );
        assert!(extract_dir.path().join("link").is_dir());
        Ok(())
    }

    /// Builds a tarball with an escaping symlink and optionally a write through it, under
    /// `prefix/`.
    fn escaping_symlink_tar(write_through: bool) -> Vec<u8> {
        let mut tar_data = Vec::new();
        let mut builder = tar::Builder::new(&mut tar_data);

        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_path("prefix/link").unwrap();
        link.set_link_name("../../../etc").unwrap();
        link.set_size(0);
        link.set_cksum();
        builder.append(&link, &[][..]).unwrap();

        if write_through {
            let content = b"pwned";
            let mut file = tar::Header::new_gnu();
            file.set_path("prefix/link/passwd").unwrap();
            file.set_size(content.len() as u64);
            file.set_cksum();
            builder.append(&file, &content[..]).unwrap();
        }

        builder.finish().unwrap();
        drop(builder);
        tar_data
    }

    /// A hardlink entry must resolve against `dest_dir`, never the process CWD.
    ///
    /// The fuzz oracle cannot see this escape, because it checks path containment and the resulting
    /// path is contained.
    #[test]
    fn extract_hardlink_does_not_escape_via_cwd() -> Result<(), ArchiveError> {
        use std::os::unix::fs::MetadataExt;

        // Do not change the process CWD: `set_current_dir` is global and tests run on parallel
        // threads. Cargo runs tests in the crate root, where `Cargo.toml` is reachable by a
        // relative name, as `etc/shadow` is from the daemon's CWD of `/`.
        let victim = Path::new("Cargo.toml");
        assert!(
            victim.exists(),
            "expected cargo to run tests with CWD = crate root"
        );
        let victim_meta = std::fs::metadata(victim).unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut link = tar::Header::new_gnu();
            link.set_entry_type(tar::EntryType::Link);
            link.set_path("loot").unwrap();
            link.set_link_name("Cargo.toml").unwrap();
            link.set_size(0);
            link.set_cksum();
            builder.append(&link, &[][..]).unwrap();
            builder.finish().unwrap();
        }

        let extract_dir = tempfile::tempdir().unwrap();
        extract_compressed_tar(&tar_data[..], Compression::None, extract_dir.path(), None)?;

        // Compare inodes: a hardlink escape has a contained path, so only identity shows it.
        let loot = extract_dir.path().join("loot");
        if let Ok(loot_meta) = std::fs::metadata(&loot) {
            assert!(
                !(loot_meta.ino() == victim_meta.ino() && loot_meta.dev() == victim_meta.dev()),
                "hardlink resolved against the process CWD: extracted entry shares an inode \
                 with {} outside dest_dir",
                victim.display(),
            );
        }
        Ok(())
    }

    /// The escaping-symlink defense must not depend on `strip_prefix` being set.
    #[test]
    fn extract_without_strip_prefix_skips_escaping_symlink() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        extract_compressed_tar(
            &escaping_symlink_tar(false)[..],
            Compression::None,
            extract_dir.path(),
            None,
        )?;

        assert!(
            extract_dir
                .path()
                .join("prefix/link")
                .symlink_metadata()
                .is_err(),
            "escaping symlink was created without a strip_prefix",
        );
        Ok(())
    }

    /// The tar-slip write-through vector, exercised on the `strip_prefix: None`
    /// path. Nothing may land outside the destination tree.
    #[test]
    fn extract_without_strip_prefix_contains_write_through() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        let _ = extract_compressed_tar(
            &escaping_symlink_tar(true)[..],
            Compression::None,
            extract_dir.path(),
            None,
        );

        // Assert the link was never created. Probing for the escaped file proves nothing, because
        // it may resolve to a path we could not have written anyway.
        let link = extract_dir.path().join("prefix/link");
        assert!(
            link.symlink_metadata()
                .map(|m| !m.file_type().is_symlink())
                .unwrap_or(true),
            "escaping symlink was created; a later entry could write through it",
        );

        let escaped = extract_dir
            .path()
            .join("prefix")
            .join("../../../etc/passwd");
        if let Ok(contents) = std::fs::read_to_string(&escaped) {
            assert_ne!(contents, "pwned", "write escaped the destination tree");
        }
        Ok(())
    }

    /// The cap is tested on the writer, because driving the real cap through `xz_decompress` would
    /// need gigabytes.
    #[test]
    fn limited_writer_stops_at_cap() {
        use std::io::Write as _;

        let mut w = LimitedWriter::new(Vec::new(), 8);
        assert_eq!(w.write(b"1234").unwrap(), 4);
        assert_eq!(w.write(b"5678").unwrap(), 4);
        assert!(!w.overflowed, "exactly at the cap is not an overflow");

        let err = w.write(b"9").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(w.overflowed);
        assert_eq!(w.into_inner(), b"12345678");
    }

    /// A single write larger than the whole cap is rejected outright, not partially accepted.
    #[test]
    fn limited_writer_rejects_oversized_single_write() {
        use std::io::Write as _;

        let mut w = LimitedWriter::new(Vec::new(), 4);
        assert!(w.write(b"toolong").is_err());
        assert!(w.overflowed);
        assert!(w.into_inner().is_empty());
    }

    /// A malformed xz stream must yield an `ArchiveError`, not a panic. The fuzz target cannot
    /// assert this, because the `libfuzzer-sys` panic hook aborts before `catch_unwind` runs.
    #[test]
    fn extract_xz_panic_is_contained() {
        let stream = include_bytes!("../tests/data/xz_backward_size_overflow.tar.xz");
        let extract_dir = tempfile::tempdir().unwrap();

        let err = extract_compressed_tar(&stream[..], Compression::Xz, extract_dir.path(), None)
            .expect_err("a malformed xz stream must error");
        assert!(
            matches!(err, ArchiveError::CompressionError(_) | ArchiveError::IO(_)),
            "expected a compression/IO error, got {err:?}",
        );
    }

    #[test]
    fn extract_allows_in_tree_symlink() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_path("prefix/sub/link").unwrap();
            header.set_link_name("../target").unwrap();
            header.set_size(0);
            header.set_cksum();
            builder.append(&header, &[][..]).unwrap();
            builder.finish().unwrap();
        }

        extract_compressed_tar(
            &tar_data[..],
            Compression::None,
            extract_dir.path(),
            Some(&"prefix".to_string()),
        )?;

        assert!(extract_dir.path().join("sub/link").is_symlink());
        Ok(())
    }

    /// An archive with many files across nested directories, a read-only file and a link comes
    /// out whole through the end-of-archive sync.
    #[test]
    fn extract_many_files_keeps_contents() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        let mut compressed = Vec::new();
        {
            let encoder = zstd::Encoder::new(&mut compressed, 1).unwrap();
            let mut builder = tar::Builder::new(encoder);
            for i in 0..300 {
                let content = format!("file {i}");
                let mut header = tar::Header::new_gnu();
                header
                    .set_path(format!("pkg/d{}/e{}/f{i}.txt", i % 7, i % 3))
                    .unwrap();
                header.set_size(content.len() as u64);
                header.set_mode(if i == 42 { 0o444 } else { 0o644 });
                header.set_cksum();
                builder.append(&header, content.as_bytes()).unwrap();
            }
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_path("pkg/link").unwrap();
            header.set_link_name("d0/e0/f0.txt").unwrap();
            header.set_size(0);
            header.set_cksum();
            builder.append(&header, &[][..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        extract_compressed_tar(
            &compressed[..],
            Compression::Zstd,
            extract_dir.path(),
            Some(&"pkg".to_string()),
        )?;

        for i in 0..300 {
            let p = extract_dir
                .path()
                .join(format!("d{}/e{}/f{i}.txt", i % 7, i % 3));
            assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("file {i}"));
        }
        let ro = extract_dir.path().join("d0/e0/f42.txt");
        assert!(std::fs::metadata(&ro).unwrap().permissions().readonly());
        assert_eq!(
            std::fs::read_to_string(extract_dir.path().join("link")).unwrap(),
            "file 0"
        );
        Ok(())
    }

    /// The per-file fallback reaches a file inside a directory whose mode, applied after the file
    /// was written, denies the owner search, and leaves both modes as extraction set them.
    #[cfg(target_os = "linux")]
    #[test]
    fn sync_tree_reaches_files_under_unsearchable_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dest = tempfile::tempdir().unwrap();
        let dir = dest.path().join("a");
        let file = dir.join("f");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(&file, b"x").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let result = sync_tree(dest.path(), &std::fs::metadata(dest.path()).unwrap());

        let dir_mode = std::fs::symlink_metadata(&dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file_mode = std::fs::symlink_metadata(&file)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        result.unwrap();
        assert_eq!(dir_mode, 0o000);
        assert_eq!(file_mode, 0o000);
    }

    /// The per-file fallback syncs a tree where a symlink leads to a directory that denies the owner
    /// search: symlink `c -> d`, file `c/f`, then directory entry `d` with mode `0o000`. A
    /// file named through `c` resolves through `d`, so the walk must reach it through `d` alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn sync_tree_does_not_resolve_through_a_symlink_to_an_unsearchable_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dest = tempfile::tempdir().unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let dir = |mode| {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_path("d/").unwrap();
                header.set_size(0);
                header.set_mode(mode);
                header.set_cksum();
                header
            };
            let open_dir = dir(0o755);
            let closed_dir = dir(0o000);
            builder.append(&open_dir, &[][..]).unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_path("c").unwrap();
            header.set_link_name("d").unwrap();
            header.set_size(0);
            header.set_cksum();
            builder.append(&header, &[][..]).unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_path("c/f").unwrap();
            header.set_size(1);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &b"x"[..]).unwrap();
            builder.append(&closed_dir, &[][..]).unwrap();
            builder.finish().unwrap();
        }
        extract_compressed_tar(&tar_data[..], Compression::None, dest.path(), None).unwrap();

        let result = sync_tree(dest.path(), &std::fs::metadata(dest.path()).unwrap());

        let d = dest.path().join("d");
        let d_mode = std::fs::symlink_metadata(&d).unwrap().permissions().mode() & 0o7777;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        result.unwrap();
        assert_eq!(d_mode, 0o000);
        assert_eq!(std::fs::read(dest.path().join("c/f")).unwrap(), b"x");
    }

    /// An archive with no regular files (only directories) has nothing to flush per file and
    /// must still extract cleanly.
    #[test]
    fn extract_directories_only() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        let mut tar_data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_data);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_path("a/b/").unwrap();
            header.set_size(0);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append(&header, &[][..]).unwrap();
            builder.finish().unwrap();
        }

        extract_compressed_tar(&tar_data[..], Compression::None, extract_dir.path(), None)?;

        assert!(extract_dir.path().join("a/b").is_dir());
        Ok(())
    }

    #[test]
    fn extract_gzip_tar() -> Result<(), ArchiveError> {
        let extract_dir = tempfile::tempdir().unwrap();

        let mut compressed_data = Vec::new();
        {
            let encoder =
                flate2::write::GzEncoder::new(&mut compressed_data, flate2::Compression::default());
            let mut builder = tar::Builder::new(encoder);

            let content = b"Compressed content";
            let mut header = tar::Header::new_gnu();
            header.set_path("compressed.txt").unwrap();
            header.set_size(content.len() as u64);
            header.set_cksum();
            builder.append(&header, &content[..]).unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }

        extract_compressed_tar(
            &compressed_data[..],
            Compression::Gzip,
            extract_dir.path(),
            None,
        )?;

        let extracted_path = extract_dir.path().join("compressed.txt");
        assert!(extracted_path.exists());
        let contents = std::fs::read_to_string(extracted_path).unwrap();
        assert_eq!(contents, "Compressed content");

        Ok(())
    }

    #[test]
    fn compress_dir() -> std::io::Result<()> {
        let temp_dir = tempfile::tempdir()?;

        std::fs::write(temp_dir.path().join("file1.txt"), b"Content 1")?;
        std::fs::create_dir(temp_dir.path().join("subdir"))?;
        std::fs::write(temp_dir.path().join("subdir/file2.txt"), b"Content 2")?;

        let (mut compressed_file, hash) = super::compress_dir(temp_dir.path(), None, &None)?;

        assert_eq!(hash.len(), 32);

        let mut buffer = Vec::new();
        compressed_file.read_to_end(&mut buffer)?;
        assert!(!buffer.is_empty());

        Ok(())
    }

    /// Packs `dir` as a cache entry is packed and unpacks it elsewhere.
    fn packed_and_extracted(dir: &Path) -> tempfile::TempDir {
        let (archive, _) = super::compress_dir(dir, None, &None).unwrap();
        let out = tempfile::tempdir().unwrap();
        extract_compressed_tar(archive, Compression::Zstd, out.path(), None).unwrap();
        out
    }

    #[test]
    fn a_link_to_a_directory_inside_the_tree_stays_a_link() {
        use std::os::unix::fs::symlink;
        let src = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("usr/lib/tool")).unwrap();
        std::fs::write(src.path().join("usr/lib/libx.so.1"), b"lib").unwrap();
        symlink("lib", src.path().join("usr/lib64")).unwrap();
        // A link back to a directory it is in, which a walk that follows links never leaves.
        symlink("..", src.path().join("usr/lib/tool/up")).unwrap();

        let out = packed_and_extracted(src.path());

        let link = |rel: &str| std::fs::read_link(out.path().join(rel)).unwrap();
        assert_eq!(link("usr/lib64"), Path::new("lib"));
        assert_eq!(link("usr/lib/tool/up"), Path::new(".."));
        assert_eq!(
            std::fs::read(out.path().join("usr/lib64/libx.so.1")).unwrap(),
            b"lib"
        );
    }

    #[test]
    fn a_link_to_a_directory_outside_the_tree_is_followed() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("shared.txt"), b"shared").unwrap();
        let src = tempfile::tempdir().unwrap();
        symlink(outside.path(), src.path().join("shared")).unwrap();

        let out = packed_and_extracted(src.path());

        let dir = out.path().join("shared");
        assert!(std::fs::symlink_metadata(&dir).unwrap().is_dir());
        assert_eq!(std::fs::read(dir.join("shared.txt")).unwrap(), b"shared");
    }

    #[test]
    fn a_link_whose_target_would_change_is_followed() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(outside.path().join("pkg")).unwrap();
        std::fs::create_dir(outside.path().join("dep")).unwrap();
        std::fs::write(outside.path().join("dep/file"), b"outside").unwrap();
        symlink("../dep", outside.path().join("pkg/dep")).unwrap();

        let src = tempfile::tempdir().unwrap();
        // The tree has a `dep` of its own, which a kept link would lead to instead.
        std::fs::create_dir(src.path().join("dep")).unwrap();
        std::fs::write(src.path().join("dep/file"), b"inside").unwrap();
        symlink(outside.path().join("pkg"), src.path().join("imported")).unwrap();
        symlink("imported/../dep", src.path().join("alias")).unwrap();

        let out = packed_and_extracted(src.path());

        for rel in ["imported/dep/file", "alias/file"] {
            assert_eq!(
                std::fs::read(out.path().join(rel)).unwrap(),
                b"outside",
                "{rel}"
            );
        }
    }

    #[test]
    fn add_dir_to_tar_follows_a_link_to_a_directory() {
        use std::os::unix::fs::symlink;
        let src = tempfile::tempdir().unwrap();
        std::fs::create_dir(src.path().join("lib")).unwrap();
        std::fs::write(src.path().join("lib/a"), b"a").unwrap();
        symlink("lib", src.path().join("lib64")).unwrap();

        let mut tar = tar::Builder::new(Vec::new());
        add_dir_to_tar(&mut tar, src.path(), ".", &None).unwrap();
        let bytes = tar.into_inner().unwrap();

        let mut archive = tar::Archive::new(&bytes[..]);
        let paths: Vec<_> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().into_owned())
            .collect();
        assert!(paths.contains(&PathBuf::from("lib64/a")), "{paths:?}");
    }

    #[test]
    fn a_settled_tree_has_the_modes_and_times_of_a_fetched_one() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
        let built = tempfile::tempdir().unwrap();
        let root = built.path();
        std::fs::create_dir_all(root.join("share/private")).unwrap();
        for (rel, mode) in [
            ("tool", 0o4711),
            ("share/readme", 0o444),
            ("share/private/key", 0o000),
        ] {
            std::fs::write(root.join(rel), rel).unwrap();
            std::fs::set_permissions(root.join(rel), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        std::fs::set_permissions(
            root.join("share/private"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        symlink("missing", root.join("link")).unwrap();

        settle_tree(root).unwrap();

        let (archive, _) = super::compress_dir(root, None, &None).unwrap();
        let fetched = tempfile::tempdir().unwrap();
        extract_compressed_tar(archive, Compression::Zstd, fetched.path(), None).unwrap();
        for rel in ["tool", "share/readme", "share/private/key"] {
            let a = std::fs::metadata(root.join(rel)).unwrap();
            let b = std::fs::metadata(fetched.path().join(rel)).unwrap();
            assert_eq!(a.mode(), b.mode(), "mode of {rel}");
            assert_eq!(a.mtime(), b.mtime(), "mtime of {rel}");
        }
        for rel in ["share", "share/private"] {
            let a = std::fs::metadata(root.join(rel)).unwrap();
            let b = std::fs::metadata(fetched.path().join(rel)).unwrap();
            assert_eq!(a.mode(), b.mode(), "mode of {rel}");
        }
        assert_eq!(
            std::fs::read_link(root.join("link")).unwrap(),
            Path::new("missing")
        );
    }
}
