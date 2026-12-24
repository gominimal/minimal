use crate::Tee;
use crate::fetchers::{self, FetchResponse, FetchUrl};

use either::Either;
use ot::OpTracker;
use sha2::{Digest, Sha256};

use std::fmt::{self};
use std::fs::{self};
use std::io::{ErrorKind, Write};
use std::path::PathBuf;

/// An error when using [FileCache].
#[derive(Debug)]
pub enum FileCacheError {
    IO(std::io::Error),
    BadSha,
    HashMismatch {
        want: String,
        got: String,
    },
    /// The cache is in offline mode and the requested entry is not present.
    OfflineCacheMiss {
        sha256: String,
        filename: String,
    },
    Internal(String),
}

impl From<std::io::Error> for FileCacheError {
    fn from(e: std::io::Error) -> Self {
        Self::IO(e)
    }
}

impl fmt::Display for FileCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileCacheError::IO(e) => write!(f, "I/O error: {}", e),
            FileCacheError::BadSha => write!(f, "Bad SHA256 value"),
            FileCacheError::HashMismatch { want, got } => {
                write!(f, "HashMismatch: want={}, got={}", want, got)
            }
            FileCacheError::OfflineCacheMiss { sha256, filename } => write!(
                f,
                "offline cache miss for {filename} ({sha256}) — \
                 --offline is set; pre-populate the cache or remove the flag"
            ),
            FileCacheError::Internal(e) => write!(f, "internal: {}", e),
        }
    }
}

impl std::error::Error for FileCacheError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FileCacheError::IO(e) => Some(e),
            _ => None,
        }
    }
}

/// Something that manages a cache of files on the filesystem, keyed by SHA-256 hash and filename.
#[derive(Debug, Clone)]
pub struct FileCache {
    base_dir: PathBuf,
    /// When true, [CachingDownloader] returns [FileCacheError::OfflineCacheMiss] on a cache miss
    /// instead of downloading.
    offline: bool,
}

impl FileCache {
    /// Creates a new file cache rooted at the given directory.
    pub fn new(dir: PathBuf) -> Result<Self, FileCacheError> {
        Self::new_with_offline(dir, false)
    }

    /// Creates a new file cache rooted at the given directory. In offline mode a cache miss is an
    /// error instead of a network fetch.
    pub fn new_with_offline(dir: PathBuf, offline: bool) -> Result<Self, FileCacheError> {
        match fs::create_dir_all(&dir) {
            Ok(_) => {}
            Err(e) => {
                if e.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(e.into());
                }
            }
        };

        Ok(Self {
            base_dir: dir,
            offline,
        })
    }

    /// Returns whether this cache rejects network fetches on cache miss.
    pub fn is_offline(&self) -> bool {
        self.offline
    }

    fn sha_dir(&self, sha256: &str) -> Result<PathBuf, FileCacheError> {
        if sha256.contains("/") {
            return Err(FileCacheError::BadSha);
        }

        let dir_path = self.base_dir.join(sha256);
        match fs::metadata(&dir_path) {
            Ok(stat) => {
                if stat.is_dir() {
                    Ok(dir_path)
                } else {
                    Err(FileCacheError::IO(std::io::Error::new(
                        ErrorKind::NotADirectory,
                        dir_path.to_str().unwrap(),
                    )))
                }
            }
            Err(e) => {
                if e.kind() == ErrorKind::NotFound {
                    fs::create_dir(&dir_path)?;
                    Ok(dir_path)
                } else {
                    Err(e.into())
                }
            }
        }
    }

    /// Reads a file at the given directory with the given hash and file base of the URL.
    ///
    /// This hashes the whole file and blocks the calling thread; async code calls
    /// [Self::read_cached_async] instead.
    pub fn read_cached(
        &self,
        filename: &str,
        sha256: &str,
    ) -> Result<Option<PathBuf>, FileCacheError> {
        let cached_path = self.sha_dir(sha256)?.join(filename);

        if fs::exists(&cached_path)? {
            let computed_hash = {
                let mut f = fs::File::open(&cached_path)?;
                let mut hasher = super::HashWriter(Sha256::new());
                std::io::copy(&mut f, &mut hasher)?;

                hasher.0.finalize()
            };

            if hex::encode(computed_hash) == sha256 {
                Ok(Some(cached_path))
            } else {
                fs::remove_file(&cached_path)?;
                Ok(None)
            }
        } else {
            Ok(None)
        }
    }

    /// [Self::read_cached] on tokio's blocking pool, so hashing a large cached file does not hold
    /// an async worker thread. The check and its errors are the same.
    pub async fn read_cached_async(
        &self,
        filename: &str,
        sha256: &str,
    ) -> Result<Option<PathBuf>, FileCacheError> {
        let cache = self.clone();
        let (filename, sha256) = (filename.to_owned(), sha256.to_owned());
        off_worker(move || cache.read_cached(&filename, &sha256)).await
    }

    /// [Self::adopt] on tokio's blocking pool: the copy, the hash and the `sync_all` do not hold
    /// an async worker thread. The check and its errors are the same.
    pub async fn adopt_async(
        &self,
        filename: &str,
        sha256: &str,
        from: &std::path::Path,
    ) -> Result<PathBuf, FileCacheError> {
        let cache = self.clone();
        let (filename, sha256, from) = (filename.to_owned(), sha256.to_owned(), from.to_owned());
        off_worker(move || cache.adopt(&filename, &sha256, &from)).await
    }

    /// Moves the file at `from` into the cache with the given filename and hash, after checking its
    /// SHA-256. A mismatch leaves the cache as it was.
    ///
    /// This blocks the calling thread; async code calls [Self::adopt_async] instead.
    ///
    /// # Errors
    ///
    /// [FileCacheError::BadSha] if `sha256` contains `/`, [FileCacheError::HashMismatch] if the
    /// digest differs, or [FileCacheError::IO] if the copy into the cache fails.
    pub fn adopt(
        &self,
        filename: &str,
        sha256: &str,
        from: &std::path::Path,
    ) -> Result<PathBuf, FileCacheError> {
        use std::os::unix::fs::PermissionsExt;

        let dir = self.sha_dir(sha256)?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".dl.")
            .suffix(".part")
            .permissions(fs::Permissions::from_mode(0o666))
            .tempfile_in(&dir)?;
        let mut hasher = super::HashWriter(Sha256::new());
        {
            let mut w = Tee::new(tmp.as_file_mut(), &mut hasher);
            std::io::copy(&mut fs::File::open(from)?, &mut w)?;
        }
        tmp.as_file().sync_all()?;
        let computed_hex = hex::encode(hasher.0.finalize());
        if computed_hex != sha256 {
            return Err(FileCacheError::HashMismatch {
                want: sha256.to_string(),
                got: computed_hex,
            });
        }
        let cached_path = dir.join(filename);
        tmp.persist(&cached_path).map_err(|e| e.error)?;
        Ok(cached_path)
    }

    /// Writes the response bytes into the cache under the given filename and hash and returns the
    /// cached path. The bytes go to a temp file that is renamed into place only after its SHA-256
    /// matches, so readers see either nothing or the whole verified file. `sha256` must be the
    /// lowercase hexadecimal digest.
    ///
    /// The file work (writes, hashing, `sync_all`, the rename) runs on tokio's blocking pool, in
    /// batches of [WRITE_BATCH] bytes, so it does not hold an async worker thread. Dropping the
    /// future before it returns removes the temp file and leaves the cache as it was, except that
    /// once the final step has started it still publishes the verified file.
    ///
    /// # Errors
    ///
    /// Returns `Either::Right` for response stream errors. Returns `Either::Left` for
    /// [FileCacheError::BadSha] if `sha256` contains `/`, [FileCacheError::HashMismatch] if the
    /// digest differs, or [FileCacheError::IO] if accessing or creating the cache directory,
    /// creating the temporary file, writing or syncing it, or persisting it fails. Failure to sync
    /// the directory after publication does not prevent a successful return.
    pub async fn write_through<R>(
        &self,
        filename: &str,
        sha256: &str,
        response: &mut R,
        op: &OpTracker,
    ) -> Result<PathBuf, Either<FileCacheError, R::Error>>
    where
        R: fetchers::FetchResponse,
    {
        use std::os::unix::fs::PermissionsExt;

        let cache = self.clone();
        let want = sha256.to_owned();
        let (dir, tmp) = off_worker(move || {
            let dir = cache.sha_dir(&want)?;
            // Dropping `tmp` on any early return removes the temp file. The prefix is fixed rather
            // than derived from `filename`, so a filename near NAME_MAX still fits.
            let tmp = tempfile::Builder::new()
                .prefix(".dl.")
                .suffix(".part")
                .permissions(fs::Permissions::from_mode(0o666))
                .tempfile_in(&dir)?;
            Ok((dir, tmp))
        })
        .await
        .map_err(Either::Left)?;
        let cached_path = dir.join(filename);

        let mut pending = Pending {
            tmp,
            hasher: super::HashWriter(Sha256::new()),
            chunks: Vec::new(),
            len: 0,
        };
        if let Some(size) = response.content_length() {
            op.set_length(size);
        }
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    op.increment(chunk.len() as u64);
                    pending.len += chunk.len();
                    pending.chunks.push(chunk);
                    if pending.len >= WRITE_BATCH {
                        pending = off_worker(move || pending.flush())
                            .await
                            .map_err(Either::Left)?;
                    }
                }
                Ok(None) => {
                    break;
                }
                Err(e) => {
                    return Err(Either::Right(e));
                }
            }
        }

        let want = sha256.to_owned();
        off_worker(move || {
            let Pending { tmp, hasher, .. } = pending.flush()?;
            tmp.as_file().sync_all()?;

            let computed_hex = hex::encode(hasher.0.finalize());
            if computed_hex != want {
                return Err(FileCacheError::HashMismatch {
                    want,
                    got: computed_hex,
                });
            }

            // Renaming over an existing entry is fine: it holds the same verified bytes.
            tmp.persist(&cached_path).map_err(|e| e.error)?;
            // Fsync the directory so the rename itself survives a crash. This buys durability, not
            // integrity (`read_cached` re-hashes every read), so a failure only warns: some
            // filesystems refuse a directory fsync.
            if let Err(e) = fs::File::open(&dir).and_then(|d| d.sync_all()) {
                tracing::warn!("could not fsync cache directory {}: {e}", dir.display());
            }
            Ok(cached_path)
        })
        .await
        .map_err(Either::Left)
    }
}

/// How many received bytes [FileCache::write_through] holds before it writes them out on the
/// blocking pool. Larger batches mean fewer hand-offs and more memory per download.
const WRITE_BATCH: usize = 1 << 20;

/// A download's temp file, the hash of what it holds so far, and the chunks not yet written.
struct Pending {
    tmp: tempfile::NamedTempFile,
    hasher: super::HashWriter<Sha256>,
    chunks: Vec<bytes::Bytes>,
    len: usize,
}

impl Pending {
    /// Writes and hashes the held chunks. Blocks; runs on the blocking pool. On an error the temp
    /// file is dropped, which removes it.
    fn flush(mut self) -> Result<Self, FileCacheError> {
        {
            let mut w = Tee::new(self.tmp.as_file_mut(), &mut self.hasher);
            for chunk in self.chunks.drain(..) {
                w.write_all(&chunk)?;
            }
        }
        self.len = 0;
        Ok(self)
    }
}

/// Runs `f` on tokio's blocking pool in the caller's span, so blocking file work does not hold an
/// async worker thread. A panic in `f` resumes in the caller. Dropping the returned future does
/// not stop `f`; whatever `f` returns is then dropped, which removes any temp file it holds.
async fn off_worker<T, F>(f: F) -> Result<T, FileCacheError>
where
    F: FnOnce() -> Result<T, FileCacheError> + Send + 'static,
    T: Send + 'static,
{
    let span = tracing::Span::current();
    match tokio::task::spawn_blocking(move || span.in_scope(f)).await {
        Ok(r) => r,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => Err(FileCacheError::Internal(format!(
            "blocking cache work did not finish: {e}"
        ))),
    }
}

pub trait CachingDownloader<B: fetchers::FetchBackend> {
    fn download(
        &self,
        url: B::Url,
        sha256: &str,
        op: &OpTracker,
    ) -> impl Future<
        Output = Result<
            PathBuf,
            Either<FileCacheError, <B::Response as fetchers::FetchResponse>::Error>,
        >,
    >;
}

impl<B: fetchers::FetchBackend> CachingDownloader<B> for (&B, &FileCache) {
    async fn download(
        &self,
        url: <B as fetchers::FetchBackend>::Url,
        sha256: &str,
        op: &OpTracker,
    ) -> Result<
        PathBuf,
        Either<
            FileCacheError,
            <<B as fetchers::FetchBackend>::Response as fetchers::FetchResponse>::Error,
        >,
    > {
        let filename = url.filename();

        if let Some(p) = self
            .1
            .read_cached_async(&filename, sha256)
            .await
            .map_err(Either::Left)?
        {
            return Ok(p);
        }

        if self.1.offline {
            return Err(Either::Left(FileCacheError::OfflineCacheMiss {
                sha256: sha256.to_string(),
                filename: filename.to_string(),
            }));
        }

        let mut r = self
            .0
            .execute(self.0.get(url).map_err(Either::Right)?)
            .await
            .map_err(Either::Right)?
            .error_for_status()
            .map_err(Either::Right)?;

        self.1.write_through(&filename, sha256, &mut r, op).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[derive(Debug)]
    struct FakeResponse {
        data: Option<Bytes>,
    }

    impl FakeResponse {
        fn new(data: &[u8]) -> Self {
            Self {
                data: Some(Bytes::copy_from_slice(data)),
            }
        }
    }

    impl fetchers::FetchResponse for FakeResponse {
        type Error = std::convert::Infallible;

        fn error_for_status(self) -> Result<Self, Self::Error> {
            Ok(self)
        }
        fn is_success(&self) -> bool {
            true
        }
        fn status_code(&self) -> usize {
            200
        }
        fn content_length(&self) -> Option<u64> {
            self.data.as_ref().map(|d| d.len() as u64)
        }
        async fn bytes(self) -> Result<Bytes, Self::Error> {
            Ok(self.data.unwrap_or_default())
        }
        async fn chunk(&mut self) -> Result<Option<Bytes>, Self::Error> {
            Ok(self.data.take())
        }
    }

    #[tokio::test]
    async fn write_through_hash_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(tmp.path().to_path_buf()).unwrap();
        let op = OpTracker::new_with_root(&None);

        let content = b"hello world";
        let wrong_sha = "0000000000000000000000000000000000000000000000000000000000000000";

        let mut resp = FakeResponse::new(content);
        let result = cache
            .write_through("test.txt", wrong_sha, &mut resp, &op)
            .await;

        let err = result.unwrap_err().unwrap_left();
        match err {
            FileCacheError::HashMismatch { want, got } => {
                assert_eq!(want, wrong_sha);
                let expected = {
                    let mut h = sha2::Sha256::new();
                    sha2::Digest::update(&mut h, content);
                    hex::encode(h.finalize())
                };
                assert_eq!(got, expected);
            }
            other => panic!("expected HashMismatch, got: {other}"),
        }

        let cached = cache.sha_dir(wrong_sha).unwrap().join("test.txt");
        assert!(
            !cached.exists(),
            "file should be removed after hash mismatch"
        );
    }

    fn sha256_hex(data: &[u8]) -> String {
        let mut h = sha2::Sha256::new();
        sha2::Digest::update(&mut h, data);
        hex::encode(h.finalize())
    }

    #[test]
    fn adopt_takes_only_a_file_with_the_declared_hash() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(tmp.path().join("cache")).unwrap();
        let fetched = tmp.path().join("fetched");
        std::fs::write(&fetched, b"the source").unwrap();
        let want = sha256_hex(b"the source");

        let other = sha256_hex(b"another source");
        let err = cache.adopt("a.tar.gz", &other, &fetched).unwrap_err();
        assert!(
            matches!(&err, FileCacheError::HashMismatch { want: w, got } if *w == other && *got == want),
            "{err:?}"
        );
        assert!(cache.read_cached("a.tar.gz", &other).unwrap().is_none());

        let adopted = cache.adopt("a.tar.gz", &want, &fetched).unwrap();
        assert_eq!(std::fs::read(&adopted).unwrap(), b"the source");
        assert_eq!(cache.read_cached("a.tar.gz", &want).unwrap(), Some(adopted));
        assert!(
            cache.adopt("a.tar.gz", "../escape", &fetched).is_err(),
            "a hash with a path separator is refused"
        );
    }

    #[derive(Debug)]
    struct PausingResponse {
        head: Option<Bytes>,
        tail: Option<Result<Bytes, String>>,
        paused: std::sync::Arc<tokio::sync::Notify>,
        resume: std::sync::Arc<tokio::sync::Notify>,
    }

    impl fetchers::FetchResponse for PausingResponse {
        type Error = String;

        fn error_for_status(self) -> Result<Self, Self::Error> {
            Ok(self)
        }
        fn is_success(&self) -> bool {
            true
        }
        fn status_code(&self) -> usize {
            200
        }
        fn content_length(&self) -> Option<u64> {
            None
        }
        async fn bytes(self) -> Result<Bytes, Self::Error> {
            unimplemented!("write_through streams via chunk()")
        }
        async fn chunk(&mut self) -> Result<Option<Bytes>, Self::Error> {
            if let Some(head) = self.head.take() {
                return Ok(Some(head));
            }
            match self.tail.take() {
                Some(tail) => {
                    self.paused.notify_one();
                    self.resume.notified().await;
                    tail.map(Some)
                }
                None => Ok(None),
            }
        }
    }

    fn dir_entries(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[tokio::test]
    async fn write_through_stream_error_leaves_no_file() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(tmp.path().to_path_buf()).unwrap();
        let op = OpTracker::new_with_root(&None);
        let sha = sha256_hex(b"partial-and-the-rest");

        let resume = std::sync::Arc::new(tokio::sync::Notify::new());
        resume.notify_one(); // do not actually pause
        let mut resp = PausingResponse {
            head: Some(Bytes::from_static(b"partial-")),
            tail: Some(Err("connection reset".into())),
            paused: std::sync::Arc::new(tokio::sync::Notify::new()),
            resume,
        };

        let err = cache
            .write_through("src.tar.gz", &sha, &mut resp, &op)
            .await
            .unwrap_err();
        assert_eq!(err.unwrap_right(), "connection reset");

        let dir = cache.sha_dir(&sha).unwrap();
        assert!(
            !dir.join("src.tar.gz").exists(),
            "a failed stream must not leave a file under the pinned hash"
        );
        assert_eq!(dir_entries(&dir), Vec::<String>::new(), "temp file leaked");
    }

    #[tokio::test]
    async fn write_through_in_flight_is_invisible_to_readers() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(tmp.path().to_path_buf()).unwrap();
        let op = OpTracker::new_with_root(&None);
        let content = b"first-half|second-half";
        let sha = sha256_hex(content);

        let paused = std::sync::Arc::new(tokio::sync::Notify::new());
        let resume = std::sync::Arc::new(tokio::sync::Notify::new());
        let mut resp = PausingResponse {
            head: Some(Bytes::copy_from_slice(&content[..11])),
            tail: Some(Ok(Bytes::copy_from_slice(&content[11..]))),
            paused: paused.clone(),
            resume: resume.clone(),
        };

        let writer = {
            let cache = cache.clone();
            let sha = sha.clone();
            tokio::spawn(async move {
                cache
                    .write_through("src.tar.gz", &sha, &mut resp, &op)
                    .await
                    .map_err(|e| format!("{e:?}"))
            })
        };

        paused.notified().await;
        let final_path = cache.sha_dir(&sha).unwrap().join("src.tar.gz");
        assert!(
            !final_path.exists(),
            "a partial download must not be visible under the pinned hash"
        );
        assert_eq!(cache.read_cached("src.tar.gz", &sha).unwrap(), None);

        resume.notify_one();
        let path = writer.await.unwrap().expect("download should succeed");
        assert_eq!(path, final_path);
        assert_eq!(fs::read(&path).unwrap(), content);
        assert_eq!(
            dir_entries(path.parent().unwrap()),
            vec!["src.tar.gz".to_string()],
            "only the final file should remain"
        );
    }

    #[tokio::test]
    async fn write_through_accepts_filename_near_name_max() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(tmp.path().to_path_buf()).unwrap();
        let op = OpTracker::new_with_root(&None);
        let content = b"long-name";
        let sha = sha256_hex(content);
        let filename = format!("{}.tar.gz", "a".repeat(247));
        assert_eq!(filename.len(), 254);

        let resume = std::sync::Arc::new(tokio::sync::Notify::new());
        resume.notify_one();
        let mut resp = PausingResponse {
            head: Some(Bytes::from_static(content)),
            tail: None,
            paused: std::sync::Arc::new(tokio::sync::Notify::new()),
            resume,
        };

        let path = cache
            .write_through(&filename, &sha, &mut resp, &op)
            .await
            .map_err(|e| format!("{e:?}"))
            .expect("a 254-byte filename should cache");
        assert_eq!(fs::read(&path).unwrap(), content);
    }

    /// A download bigger than one write batch: the first part on disk, the rest still to come.
    fn batched_response(
        paused: std::sync::Arc<tokio::sync::Notify>,
        resume: std::sync::Arc<tokio::sync::Notify>,
    ) -> (PausingResponse, Vec<u8>) {
        let head = vec![b'a'; WRITE_BATCH + 1];
        let mut content = head.clone();
        content.extend_from_slice(b"the rest");
        let resp = PausingResponse {
            head: Some(Bytes::from(head)),
            tail: Some(Ok(Bytes::from_static(b"the rest"))),
            paused,
            resume,
        };
        (resp, content)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_through_across_batches_caches_the_exact_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(tmp.path().to_path_buf()).unwrap();
        let op = OpTracker::new_with_root(&None);
        let resume = std::sync::Arc::new(tokio::sync::Notify::new());
        resume.notify_one();
        let (mut resp, content) =
            batched_response(std::sync::Arc::new(tokio::sync::Notify::new()), resume);
        let sha = sha256_hex(&content);

        let path = cache
            .write_through("big.tar.gz", &sha, &mut resp, &op)
            .await
            .map_err(|e| format!("{e:?}"))
            .expect("a download across batches should cache");
        assert_eq!(fs::read(&path).unwrap(), content);
        assert_eq!(
            cache.read_cached_async("big.tar.gz", &sha).await.unwrap(),
            Some(path)
        );
    }

    #[tokio::test]
    async fn write_through_dropped_mid_stream_leaves_no_file() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(tmp.path().to_path_buf()).unwrap();
        let op = OpTracker::new_with_root(&None);
        let paused = std::sync::Arc::new(tokio::sync::Notify::new());
        let resume = std::sync::Arc::new(tokio::sync::Notify::new());
        let (mut resp, content) = batched_response(paused.clone(), resume);
        let sha = sha256_hex(&content);

        let writer = {
            let cache = cache.clone();
            let sha = sha.clone();
            tokio::spawn(async move {
                cache
                    .write_through("big.tar.gz", &sha, &mut resp, &op)
                    .await
                    .map_err(|e| format!("{e:?}"))
            })
        };

        paused.notified().await;
        let dir = cache.sha_dir(&sha).unwrap();
        let written: Vec<u64> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .collect();
        assert_eq!(
            written,
            [WRITE_BATCH as u64 + 1],
            "the first batch should be in the temp file before the drop"
        );

        writer.abort();
        assert!(writer.await.unwrap_err().is_cancelled());
        assert_eq!(dir_entries(&dir), Vec::<String>::new(), "temp file leaked");
        assert_eq!(
            cache.read_cached_async("big.tar.gz", &sha).await.unwrap(),
            None
        );
    }

    #[derive(Debug, Clone)]
    struct FakeUrl {
        filename: String,
    }
    impl fetchers::FetchUrl for FakeUrl {
        type JoinError = std::convert::Infallible;
        fn join(&self, _input: &str) -> Result<Self, Self::JoinError> {
            Ok(self.clone())
        }
        fn filename(&self) -> String {
            self.filename.clone()
        }
        fn origin(&self) -> String {
            "fake://cache".to_string()
        }
    }

    #[derive(Debug)]
    struct PanickingBackend;
    #[derive(Debug)]
    struct PanickingRequest;
    impl fetchers::FetchBackend for PanickingBackend {
        type Url = FakeUrl;
        type Request = PanickingRequest;
        type Response = FakeResponse;

        fn get(
            &self,
            _url: Self::Url,
        ) -> Result<Self::Request, <Self::Response as fetchers::FetchResponse>::Error> {
            panic!("PanickingBackend::get must not be called in offline mode");
        }
        async fn execute(
            &self,
            _req: Self::Request,
        ) -> Result<Self::Response, <Self::Response as fetchers::FetchResponse>::Error> {
            panic!("PanickingBackend::execute must not be called in offline mode");
        }
    }

    #[tokio::test]
    async fn offline_cache_miss_errors_without_fetching() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new_with_offline(tmp.path().to_path_buf(), true).unwrap();
        let op = OpTracker::new_with_root(&None);
        let backend = PanickingBackend;

        let url = FakeUrl {
            filename: "missing.txt".into(),
        };
        let unknown_sha = "abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab";

        let result = (&backend, &cache).download(url, unknown_sha, &op).await;
        let err = result.unwrap_err().unwrap_left();
        match err {
            FileCacheError::OfflineCacheMiss { sha256, filename } => {
                assert_eq!(sha256, unknown_sha);
                assert_eq!(filename, "missing.txt");
            }
            other => panic!("expected OfflineCacheMiss, got: {other}"),
        }
    }

    #[tokio::test]
    async fn offline_cache_hit_returns_path_without_fetching() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new_with_offline(tmp.path().to_path_buf(), true).unwrap();
        let op = OpTracker::new_with_root(&None);
        let backend = PanickingBackend;

        let content = b"cached content";
        let sha = {
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, content);
            hex::encode(h.finalize())
        };
        let cached_path = cache.sha_dir(&sha).unwrap().join("cached.txt");
        std::fs::write(&cached_path, content).unwrap();

        let url = FakeUrl {
            filename: "cached.txt".into(),
        };
        let path = (&backend, &cache)
            .download(url, &sha, &op)
            .await
            .expect("cache hit should succeed in offline mode");
        assert_eq!(path, cached_path);
    }

    /// The re-hash of a cache hit runs on the blocking pool and still refuses, and removes, an
    /// entry whose bytes changed, under the multi-thread runtime the daemon uses.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_corrupted_cache_hit_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new_with_offline(tmp.path().to_path_buf(), true).unwrap();
        let op = OpTracker::new_with_root(&None);
        let sha = sha256_hex(b"the real source");
        let entry = cache.sha_dir(&sha).unwrap().join("src.tar.gz");
        std::fs::write(&entry, b"the real source").unwrap();
        let url = FakeUrl {
            filename: "src.tar.gz".into(),
        };

        let hit = (&PanickingBackend, &cache)
            .download(url.clone(), &sha, &op)
            .await
            .expect("an intact entry is a hit");
        assert_eq!(hit, entry);

        std::fs::write(&entry, b"the real sourcE").unwrap();
        let err = (&PanickingBackend, &cache)
            .download(url, &sha, &op)
            .await
            .unwrap_err()
            .unwrap_left();
        assert!(
            matches!(err, FileCacheError::OfflineCacheMiss { .. }),
            "{err}"
        );
        assert!(!entry.exists(), "a corrupted entry is removed");
    }

    #[tokio::test]
    async fn online_cache_miss_invokes_backend() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(tmp.path().to_path_buf()).unwrap();
        assert!(!cache.is_offline());
        let op = OpTracker::new_with_root(&None);

        let content = b"online content";
        let sha = {
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, content);
            hex::encode(h.finalize())
        };

        #[derive(Debug)]
        struct StubBackend(Vec<u8>);
        #[derive(Debug)]
        struct StubReq;
        impl fetchers::FetchBackend for StubBackend {
            type Url = FakeUrl;
            type Request = StubReq;
            type Response = FakeResponse;
            fn get(
                &self,
                _url: Self::Url,
            ) -> Result<Self::Request, <Self::Response as fetchers::FetchResponse>::Error>
            {
                Ok(StubReq)
            }
            async fn execute(
                &self,
                _req: Self::Request,
            ) -> Result<Self::Response, <Self::Response as fetchers::FetchResponse>::Error>
            {
                Ok(FakeResponse::new(&self.0))
            }
        }
        let backend = StubBackend(content.to_vec());

        let url = FakeUrl {
            filename: "online.txt".into(),
        };
        let path = (&backend, &cache)
            .download(url, &sha, &op)
            .await
            .expect("online cache miss should fetch + verify");
        assert!(path.exists());
        assert_eq!(std::fs::read(&path).unwrap(), content);
    }
}
