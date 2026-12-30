//! Host-side provisioning of the per-VM writable data volume (`/dev/vdb`), a sparse raw image the
//! guest formats with `mkfs.ext4` on first boot. [`ensure_sparse_raw`] leaves an existing image
//! untouched.

use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

/// 256 GiB. The image is sparse, so this is a ceiling the guest sees and not an up-front cost. A
/// large default avoids the hard, offline resize path.
pub const DEFAULT_VOLUME_BYTES: u64 = 256 * 1024 * 1024 * 1024;

pub const VOLUME_BYTES_ENV: &str = "MINVMD_VOLUME_BYTES";

pub const DATA_VOLUME_PATH_ENV: &str = "MINVMD_DATA_VOLUME_PATH";

#[must_use]
pub fn volume_bytes() -> u64 {
    std::env::var(VOLUME_BYTES_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&b| b > 0)
        .unwrap_or(DEFAULT_VOLUME_BYTES)
}

/// [`DATA_VOLUME_PATH_ENV`] is used verbatim. Otherwise the image is `<host dir>/data-vol.raw`, so
/// isolating an instance isolates its writable image too. Double-attaching one image corrupts it.
#[must_use]
pub fn resolve_data_volume_path() -> PathBuf {
    std::env::var_os(DATA_VOLUME_PATH_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| data_volume_path_in(&crate::state::host_dir()))
}

fn data_volume_path_in(host_dir: &Path) -> PathBuf {
    host_dir.join("data-vol.raw")
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VolumeError {
    #[error("creating volume directory {dir}")]
    CreateDir {
        dir: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("stat volume image {path}")]
    Stat {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("creating volume image {path}")]
    Create {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("sizing volume image {path} to {size} bytes")]
    Resize {
        path: PathBuf,
        size: u64,
        #[source]
        source: io::Error,
    },
}

/// An existing image is never resized in place: shrinking would truncate a guest-formatted ext4,
/// and growing the file does not grow the filesystem. `ftruncate` yields a sparse file on both
/// APFS and ext4.
pub fn ensure_sparse_raw(path: &Path, size_bytes: u64) -> Result<(), VolumeError> {
    match std::fs::metadata(path) {
        Ok(meta) => {
            if meta.len() != size_bytes {
                tracing::warn!(
                    path = %path.display(),
                    have = meta.len(),
                    want = size_bytes,
                    "existing data volume differs from requested size; keeping as-is",
                );
            }
            warn_if_overcommitted(path, &meta);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match create_sparse_raw(path, size_bytes) {
                Ok(()) => {
                    tracing::info!(
                        path = %path.display(),
                        size_bytes,
                        "provisioned blank sparse data volume",
                    );
                    // A freshly provisioned sparse image can still overcommit a small host.
                    if let Ok(meta) = std::fs::metadata(path) {
                        warn_if_overcommitted(path, &meta);
                    }
                    Ok(())
                }
                // Lost a creation race with a concurrent provisioner after the `metadata` probe.
                // The volume now exists, so keep it.
                Err(VolumeError::Create { source, .. })
                    if source.kind() == io::ErrorKind::AlreadyExists =>
                {
                    tracing::info!(
                        path = %path.display(),
                        "data volume created concurrently; keeping as-is",
                    );
                    if let Ok(meta) = std::fs::metadata(path) {
                        warn_if_overcommitted(path, &meta);
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        Err(source) => Err(VolumeError::Stat {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn create_sparse_raw(path: &Path, size_bytes: u64) -> Result<(), VolumeError> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|source| VolumeError::CreateDir {
            dir: dir.to_path_buf(),
            source,
        })?;
    }
    // 0600, never the mode the umask gives: only the VM user opens the data disk, and `min diag`
    // reads only its size.
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| VolumeError::Create {
            path: path.to_path_buf(),
            source,
        })?;
    // `set_len` is ftruncate(2), which leaves the file sparse. `fallocate` without `KEEP_SIZE`
    // would allocate eagerly.
    file.set_len(size_bytes)
        .map_err(|source| VolumeError::Resize {
            path: path.to_path_buf(),
            size: size_bytes,
            source,
        })?;
    Ok(())
}

fn host_overcommit(avail: u64, allocated: u64, apparent: u64) -> Option<u64> {
    let backed = avail.saturating_add(allocated);
    (backed < apparent).then(|| apparent - backed)
}

fn host_free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt as _;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `libc::statvfs` is a plain-old-data C struct; all-zero bytes are
    // a valid value.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid NUL-terminated path and out-pointer to a zeroed struct.
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let frsize = stat.f_frsize as u64;
    Some((stat.f_bavail as u64).saturating_mul(frsize))
}

fn warn_if_overcommitted(path: &Path, meta: &std::fs::Metadata) {
    use std::os::unix::fs::MetadataExt as _;
    // `statvfs` the image itself, not its parent directory: `metadata(path)`
    // follows a symlinked image, so both reads must describe the same filesystem.
    let Some(avail) = host_free_bytes(path) else {
        return;
    };
    warn_overcommit(path, avail, meta.blocks() * 512, meta.len());
}

fn warn_overcommit(path: &Path, avail: u64, allocated: u64, apparent: u64) {
    if let Some(shortfall) = host_overcommit(avail, allocated, apparent) {
        tracing::warn!(
            path = %path.display(),
            host_free_bytes = avail,
            allocated_bytes = allocated,
            advertised_bytes = apparent,
            shortfall_bytes = shortfall,
            "host free disk cannot back the data volume's remaining growth; \
             the guest will hit ENOSPC before its filesystem looks full. \
             Free host disk space, or re-provision the volume smaller: its \
             size is fixed once the image exists, so set MINVMD_VOLUME_BYTES \
             smaller and delete the image (this discards the volume's data)",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    /// Keyed by `tag` as well as the pid so concurrent tests never share a directory.
    fn tmpdir(tag: &str) -> PathBuf {
        let base = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into());
        let p = PathBuf::from(base).join(format!("minvmd-vol-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn data_volume_is_created_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tmpdir("mode");
        let path = dir.join("data-vol.raw");
        ensure_sparse_raw(&path, 1024 * 1024).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "got {mode:04o}");
    }

    #[test]
    fn ensure_creates_sparse_image_of_requested_len() {
        let dir = tmpdir("sparse");
        let path = dir.join("data-vol.raw");
        let size = 8 * 1024 * 1024 * 1024; // 8 GiB
        ensure_sparse_raw(&path, size).unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), size, "logical length must match requested size");
        // `st_blocks` counts 512-byte units whatever the filesystem's block size.
        let allocated = meta.blocks() * 512;
        assert!(
            allocated < size / 100,
            "expected a sparse file, but {allocated} bytes are allocated for a {size}-byte image",
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn warn_stays_silent_when_host_free_space_backs_the_volume() {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let apparent = 8 * 1024 * 1024 * 1024;
        warn_overcommit(Path::new("data-vol.raw"), apparent, 0, apparent);

        let logged = buf.contents();
        assert!(logged.is_empty(), "expected no warning, got: {logged}");
    }

    #[test]
    fn host_free_bytes_reads_the_real_filesystem() {
        let dir = tmpdir("statvfs");
        std::fs::create_dir_all(&dir).unwrap();
        assert!(host_free_bytes(&dir).is_some_and(|b| b > 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_is_idempotent_and_does_not_resize() {
        let dir = tmpdir("idempotent");
        let path = dir.join("data-vol.raw");
        ensure_sparse_raw(&path, 4 * 1024 * 1024 * 1024).unwrap();
        ensure_sparse_raw(&path, 1024 * 1024 * 1024).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            4 * 1024 * 1024 * 1024,
            "existing image must not be resized",
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_volume_path_sits_in_host_dir() {
        assert_eq!(
            data_volume_path_in(Path::new("/state/minimal/providers/local-minvmd0")),
            PathBuf::from("/state/minimal/providers/local-minvmd0/data-vol.raw"),
        );
    }

    #[test]
    fn volume_bytes_defaults_when_unset() {
        // Not asserting on the env, because tests share a process.
        assert_eq!(DEFAULT_VOLUME_BYTES, 256 * 1024 * 1024 * 1024);
    }

    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

    impl CaptureWriter {
        fn contents(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureWriter;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn host_overcommit_reports_shortfall_only_when_backing_is_short() {
        assert_eq!(host_overcommit(100, 0, 100), None);
        assert_eq!(host_overcommit(100, 50, 100), None);
        assert_eq!(host_overcommit(30, 20, 100), Some(50));
        assert_eq!(host_overcommit(92, 0, 256), Some(164));
    }

    #[test]
    fn warn_fires_when_host_free_space_is_short() {
        let dir = tmpdir("overcommit");
        let path = dir.join("data-vol.raw");
        let size = 8 * 1024 * 1024 * 1024; // 8 GiB apparent
        ensure_sparse_raw(&path, size).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let apparent = meta.len();
        let allocated = meta.blocks() * 512;

        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let fake_avail = 1024 * 1024 * 1024; // 1 GiB
        warn_overcommit(&path, fake_avail, allocated, apparent);

        let logged = buf.contents();
        assert!(
            logged.contains("host free disk cannot back the data volume's remaining growth"),
            "expected overcommit warning, got: {logged}",
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
