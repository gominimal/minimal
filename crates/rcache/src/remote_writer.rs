//! The GCS writer for the shared cache. It merges index updates from concurrent writers with
//! compare-and-swap on the index's generation.

use crate::INDEX_FILENAME;
use crate::index_file::IndexFile;
use crate::remote::Error;
use common::SpecHash;
use common::fetchers::{FetchUrl, GcsUrl};
use google_cloud_storage::Error as GcsError;
use google_cloud_storage::client::Storage;
use google_cloud_storage::stub::{DefaultStorage, Storage as StubStorage};
use ot::OpTracker;
use std::time::Duration;
use tokio::time::sleep;

/// Maximum retries on `if_generation_match` contention before the GCS error is returned. With
/// the backoff schedule below, 8 retries cap the total wait at about 508 s
/// (4+8+16+32+64+128+128+128 s). Total writes attempted is `MAX_INDEX_WRITE_RETRIES + 1`.
const MAX_INDEX_WRITE_RETRIES: u32 = 8;

/// Initial backoff between retries, doubled each attempt up to a cap. The schedule outlasts the
/// index file's `Cache-Control: max-age=300` window, so retries can wait out an HTTP cache that
/// serves a stale generation on refetch.
const INITIAL_RETRY_BACKOFF_MS: u64 = 2000;

/// HTTP status GCS returns when an `if_generation_match` precondition fails.
const PRECONDITION_FAILED: u16 = 412;
/// GCS returns 429 when one object name is mutated more than about once a second.
const TOO_MANY_REQUESTS: u16 = 429;
/// Retries for a 429 on an artifact write; the collision is another uploader of the
/// same content, so a short wait is enough.
const MAX_OBJECT_WRITE_RETRIES: u32 = 5;
const OBJECT_WRITE_BACKOFF_MS: u64 = 600;

const NOT_FOUND: u16 = 404;

/// A writer for the shared cache that commits the index with compare-and-swap on its GCS
/// generation.
///
/// Not `Clone`: cloning the pending list and committing twice would upload divergent state.
///
/// [Self::upload] takes `&self`, so one writer serves concurrent uploads: the blob writes run in
/// parallel and each records its entry for the single index commit.
///
/// Generic over the GCS backend stub so tests can inject a mock. Production code uses the default
/// ([`DefaultStorage`]).
#[derive(Debug)]
pub struct RemoteCacheWriter<S: StubStorage + 'static = DefaultStorage> {
    backend: Storage<S>,
    base: GcsUrl,

    /// The index as it was when last fetched from GCS. It is the base `pending` merges into, and
    /// the dedup check in [Self::upload].
    fetched_index: IndexFile,

    /// The GCS object generation that `fetched_index` was loaded from. `0` means the index file
    /// did not exist, which is also the create-if-not-exists value for `set_if_generation_match`.
    fetched_generation: i64,

    /// `(spec_hash, sha256)` entries to merge into the index on finish.
    /// Locked only to push, never across an await.
    pending: std::sync::Mutex<Vec<(SpecHash, [u8; 32])>>,

    #[allow(dead_code)]
    ot: Option<OpTracker>,
}

impl RemoteCacheWriter<DefaultStorage> {
    /// Creates a writer for the bucket, fetching the current index from GCS.
    ///
    /// The fetch is never served from a local cache, because the recorded generation must match
    /// the cloud state for the commit's compare-and-swap.
    ///
    /// # Errors
    ///
    /// Returns an error when the index cannot be fetched or parsed.
    pub async fn new(
        storage: Storage,
        bucket_id: &str,
        ot: Option<OpTracker>,
    ) -> Result<Self, Error<GcsError>> {
        let base = GcsUrl {
            bucket: format!("projects/_/buckets/{bucket_id}"),
            object: "".to_string(),
        };

        let (fetched_index, fetched_generation) = fetch_gcs_index(&storage, &base).await?;

        Ok(Self::from_parts(
            storage,
            base,
            fetched_index,
            fetched_generation,
            ot,
        ))
    }
}

impl<S: StubStorage + 'static> RemoteCacheWriter<S> {
    pub(crate) fn from_parts(
        backend: Storage<S>,
        base: GcsUrl,
        fetched_index: IndexFile,
        fetched_generation: i64,
        ot: Option<OpTracker>,
    ) -> Self {
        Self {
            backend,
            base,
            fetched_index,
            fetched_generation,
            pending: std::sync::Mutex::new(Vec::new()),
            ot,
        }
    }

    /// Uploads the artifact to the bucket and stages its index entry for [Self::finish_uploads].
    /// Returns `false` when the upload was skipped, because the fetched index already holds the
    /// `(spec_hash, sha256)` pair or the object is already present.
    ///
    /// The blob upload is content-addressed, so concurrent uploads of the same bytes are safe.
    ///
    /// # Errors
    ///
    /// Returns an error when the artifact cannot be read or the GCS write fails.
    #[tracing::instrument(skip_all, err)]
    pub async fn upload(
        &self,
        spec_hash: &SpecHash,
        artifact: (std::fs::File, [u8; 32]),
    ) -> Result<bool, Error<GcsError>> {
        let (tar_file, sha256) = artifact;
        let indexed_sha = self.fetched_index.sha256(spec_hash);
        if indexed_sha == Some(sha256) {
            return Ok(false); // Cached one is up to date.
        }
        let object = self
            .base
            .join(&format!("{}.zst", hex::encode(sha256)))
            .unwrap()
            .object;
        // An unreadable length is an error, not 0: a 0 would match an empty
        // object left by a partial upload under this name.
        let local_len = tar_file.metadata().map(|m| m.len()).map_err(Error::IO)?;
        let local_crc32c = {
            let f = tar_file.try_clone().map_err(Error::IO)?;
            tokio::task::spawn_blocking(move || file_crc32c(&f))
                .await
                .map_err(|e| Error::IO(std::io::Error::other(e)))?
                .map_err(Error::IO)?
        };
        if self.object_present(&object, local_len, local_crc32c).await {
            // GCS keeps a CRC32C of every object, so the same name at the same length with the same
            // checksum is the same bytes and nothing needs writing. A partial earlier upload
            // differs in length, and an object someone else put under this name differs in
            // checksum. Several packages produce the same small tarball, and rewriting it from
            // parallel uploaders trips GCS's per-object mutation rate limit.
            // Still pending: the index may not map this spec hash to it yet.
            self.push_pending(spec_hash, sha256);
            return Ok(false);
        }

        let mut attempt = 0;
        loop {
            let mut f = tar_file.try_clone().map_err(Error::IO)?;
            // The clones share one file offset, and a failed attempt has usually read to the end,
            // so every attempt must start from the first byte or a retry writes an empty object.
            std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(0)).map_err(Error::IO)?;
            match self
                .backend
                .write_object(
                    self.base.bucket.clone(),
                    object.clone(),
                    tokio::fs::File::from_std(f),
                )
                .set_cache_control("public, max-age=7200")
                .send_buffered()
                .await
            {
                Ok(_) => break,
                Err(e)
                    if e.http_status_code() == Some(TOO_MANY_REQUESTS)
                        && attempt < MAX_OBJECT_WRITE_RETRIES =>
                {
                    // Another uploader wrote this same object within the last second.
                    attempt += 1;
                    let backoff_ms = OBJECT_WRITE_BACKOFF_MS.saturating_mul(1u64 << attempt.min(4));
                    tokio::time::sleep(std::time::Duration::from_millis(
                        backoff_ms + jitter_ms(backoff_ms),
                    ))
                    .await;
                    // That write was this same content, so once it has landed there is nothing to
                    // write, and skipping spares the hot name another mutation.
                    if self.object_present(&object, local_len, local_crc32c).await {
                        self.push_pending(spec_hash, sha256);
                        return Ok(false);
                    }
                }
                // Out of retries on a 429: the name was mutated within the last second, so the
                // other uploader's object has very likely landed. Look once more before giving up.
                Err(e) if e.http_status_code() == Some(TOO_MANY_REQUESTS) => {
                    if self.object_present(&object, local_len, local_crc32c).await {
                        self.push_pending(spec_hash, sha256);
                        return Ok(false);
                    }
                    return Err(Error::Backend(e));
                }
                Err(e) => return Err(Error::Backend(e)),
            }
        }

        self.push_pending(spec_hash, sha256);
        Ok(true)
    }

    /// Whether the content-addressed object `object` exists at `len` bytes with the CRC32C
    /// `crc32c`, which GCS computes over every object it stores. The name alone is only a claim
    /// about the bytes, because anyone who can write the bucket can put other bytes under it. A
    /// failed read, or an object with no checksum, reads as absent, so the caller writes.
    ///
    /// The look is a read of the whole object over the JSON API, dropped once its headers are in:
    /// only a full (200) response carries the stored CRC32C in `x-goog-hash`. A ranged read is
    /// answered 206 without that header, so it never matches and every upload would write again.
    /// Dropping the response stops the body after what is already in flight. It is not
    /// `open_object`, because the bidi read API under it is enabled only for some projects and
    /// buckets.
    async fn object_present(&self, object: &str, len: u64, crc32c: u32) -> bool {
        match self
            .backend
            .read_object(self.base.bucket.clone(), object.to_string())
            .send()
            .await
        {
            Ok(response) => {
                let found = response.object();
                drop(response);
                found.size as u64 == len
                    && found.checksums.as_ref().and_then(|c| c.crc32c) == Some(crc32c)
            }
            Err(e) if e.http_status_code() == Some(NOT_FOUND) => false,
            Err(e) => {
                tracing::warn!(
                    object,
                    error = %e,
                    "could not read the object's length and checksum; writing it"
                );
                false
            }
        }
    }

    fn push_pending(&self, spec_hash: &SpecHash, sha256: [u8; 32]) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((spec_hash.clone(), sha256));
    }

    /// Commits the merged index with `if_generation_match` set to the fetched generation.
    ///
    /// On 412 it refetches the index, re-merges the pending entries and retries, up to
    /// [MAX_INDEX_WRITE_RETRIES] times with exponential backoff and jitter. The merge is
    /// idempotent, so concurrent writers committing the same entries both succeed.
    ///
    /// # Errors
    ///
    /// Returns the GCS error when the write fails with any other status or the retries run out.
    #[tracing::instrument(skip_all, err)]
    pub async fn finish_uploads(self) -> Result<(), Error<GcsError>> {
        let Self {
            backend,
            base,
            mut fetched_index,
            mut fetched_generation,
            pending,
            ot: _,
        } = self;
        let pending = pending.into_inner().unwrap_or_else(|e| e.into_inner());

        let mut attempt: u32 = 0;
        loop {
            // Rebuilt from the freshly fetched base each attempt, so retries pick up entries
            // other writers committed in the meantime.
            let merged = merge_for_commit(&fetched_index, &pending);

            let mut data = Vec::with_capacity(2048);
            merged.write_to(&mut data).map_err(Error::IO)?;

            let result = backend
                .write_object(
                    base.bucket.clone(),
                    base.join(INDEX_FILENAME).unwrap().object,
                    bytes::Bytes::from(data),
                )
                .set_cache_control("public, max-age=300")
                .set_if_generation_match(fetched_generation)
                .send_buffered()
                .await;

            let err = match result {
                Ok(_) => return Ok(()),
                Err(e) => e,
            };
            let status = err.http_status_code();

            match decide_retry_after_failure(status, attempt) {
                RetryAfterFailure::GiveUp => {
                    if status == Some(PRECONDITION_FAILED) {
                        tracing::warn!(
                            attempt,
                            "index write contention exceeded retries; giving up"
                        );
                    }
                    return Err(Error::Backend(err));
                }
                RetryAfterFailure::Retry { backoff_ms } => {
                    attempt += 1;
                    let jitter = jitter_ms(backoff_ms);
                    tracing::info!(
                        attempt,
                        backoff_ms,
                        "index write contention (412); refetching and retrying"
                    );
                    sleep(Duration::from_millis(backoff_ms + jitter)).await;

                    let (new_index, new_gen) = fetch_gcs_index(&backend, &base).await?;
                    fetched_index = new_index;
                    fetched_generation = new_gen;
                }
            }
        }
    }
}

/// The decision [decide_retry_after_failure] returns for a failed write attempt.
#[derive(Debug, PartialEq, Eq)]
enum RetryAfterFailure {
    Retry { backoff_ms: u64 },
    GiveUp,
}

/// Retries only on 412 Precondition Failed, the contention signal. Every other error, including a
/// transport error with no status code, is surfaced immediately.
fn decide_retry_after_failure(status_code: Option<u16>, attempts_so_far: u32) -> RetryAfterFailure {
    if status_code == Some(PRECONDITION_FAILED) && attempts_so_far < MAX_INDEX_WRITE_RETRIES {
        // Exponential backoff capped at 2^6 * INITIAL. Indexing by `attempts_so_far + 1` makes the
        // first retry wait 2x INITIAL.
        let exp = (attempts_so_far + 1).min(6);
        let backoff_ms = INITIAL_RETRY_BACKOFF_MS.saturating_mul(1u64 << exp);
        RetryAfterFailure::Retry { backoff_ms }
    } else {
        RetryAfterFailure::GiveUp
    }
}

fn merge_for_commit(fetched: &IndexFile, pending: &[(SpecHash, [u8; 32])]) -> IndexFile {
    let mut merged = fetched.clone();
    merged.extend(pending.iter().cloned());
    merged
}

/// Fetches the index file from GCS with the generation it was loaded from. Returns `(default, 0)`
/// when the index does not exist, and `0` is the create-if-not-exists value for
/// `if_generation_match`.
pub(crate) async fn fetch_gcs_index<S: StubStorage + 'static>(
    backend: &Storage<S>,
    base: &GcsUrl,
) -> Result<(IndexFile, i64), Error<GcsError>> {
    let url = base.join(INDEX_FILENAME).unwrap();
    let mut response = match backend.read_object(url.bucket, url.object).send().await {
        Ok(r) => r,
        Err(e) => {
            if e.http_status_code() == Some(NOT_FOUND) {
                return Ok((IndexFile::default(), 0));
            }
            return Err(Error::Backend(e));
        }
    };

    let generation = response.object().generation;
    let size = response.object().size as usize;

    let mut buffer = Vec::with_capacity(size);
    while let Some(chunk) = response.next().await {
        let chunk = chunk.map_err(Error::Backend)?;
        buffer.extend_from_slice(&chunk);
    }

    let index = IndexFile::from_reader(&mut std::io::Cursor::new(buffer)).map_err(Error::IO)?;

    Ok((index, generation))
}

/// The CRC32C of `file`'s bytes, read from the start through a clone of its
/// own: the clones share one offset, and the write that may follow rewinds
/// the one it reads through.
fn file_crc32c(file: &std::fs::File) -> std::io::Result<u32> {
    use std::io::{Read as _, Seek as _};
    let mut f = file.try_clone()?;
    f.seek(std::io::SeekFrom::Start(0))?;
    let mut crc = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(crc);
        }
        crc = crc32c::crc32c_append(crc, &buf[..n]);
    }
}

/// Pseudo-random jitter in `0..backoff_ms` from the system clock, to break synchronized retries
/// across concurrent writers without an RNG dependency.
fn jitter_ms(backoff_ms: u64) -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    nanos % backoff_ms.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use google_cloud_storage as gcs;
    use google_cloud_storage::Result as GcsResult;
    use google_cloud_storage::http::HeaderMap;
    use google_cloud_storage::model::{Object, ReadObjectRequest};
    use google_cloud_storage::model_ext::{
        ObjectHighlights, OpenObjectRequest, WriteObjectRequest,
    };
    use google_cloud_storage::object_descriptor::ObjectDescriptor;
    use google_cloud_storage::read_object::ReadObjectResponse;
    use google_cloud_storage::request_options::RequestOptions;
    use google_cloud_storage::streaming_source::{BytesSource, Payload, Seek, StreamingSource};
    use mockall::Sequence;

    mockall::mock! {
        #[derive(Debug)]
        Storage {}
        impl gcs::stub::Storage for Storage {
            async fn read_object(
                &self,
                _req: ReadObjectRequest,
                _options: RequestOptions,
            ) -> GcsResult<ReadObjectResponse>;
            async fn write_object_buffered<P: StreamingSource + Send + Sync + 'static>(
                &self,
                _payload: P,
                _req: WriteObjectRequest,
                _options: RequestOptions,
            ) -> GcsResult<Object>;
            async fn write_object_unbuffered<P: StreamingSource + Seek + Send + Sync + 'static>(
                &self,
                _payload: P,
                _req: WriteObjectRequest,
                _options: RequestOptions,
            ) -> GcsResult<Object>;
            async fn open_object(
                &self,
                _request: OpenObjectRequest,
                _options: RequestOptions,
            ) -> GcsResult<(ObjectDescriptor, Vec<ReadObjectResponse>)>;
        }
    }

    fn test_base() -> GcsUrl {
        GcsUrl {
            bucket: "projects/_/buckets/test".to_string(),
            object: "".to_string(),
        }
    }

    fn writer_from_mock(
        mock: MockStorage,
        fetched_index: IndexFile,
        fetched_generation: i64,
    ) -> RemoteCacheWriter<MockStorage> {
        let storage = gcs::client::Storage::from_stub(mock);
        RemoteCacheWriter::from_parts(
            storage,
            test_base(),
            fetched_index,
            fetched_generation,
            None,
        )
    }

    /// A ReadObjectResponse holding the serialized index at `generation`, as GCS returns it on a
    /// fetch.
    fn read_response_for(index: &IndexFile, generation: i64) -> ReadObjectResponse {
        let mut bytes = Vec::with_capacity(2048);
        index.write_to(&mut bytes).unwrap();
        let mut highlights = ObjectHighlights::default();
        highlights.generation = generation;
        highlights.size = bytes.len() as i64;
        ReadObjectResponse::from_source(highlights, bytes::Bytes::from(bytes))
    }

    fn http_412_error() -> gcs::Error {
        gcs::Error::http(412, HeaderMap::new(), bytes::Bytes::new())
    }

    fn http_500_error() -> gcs::Error {
        gcs::Error::http(500, HeaderMap::new(), bytes::Bytes::new())
    }

    fn http_429_error() -> gcs::Error {
        gcs::Error::http(429, HeaderMap::new(), bytes::Bytes::new())
    }

    fn http_404_error() -> gcs::Error {
        gcs::Error::http(404, HeaderMap::new(), bytes::Bytes::new())
    }

    /// An object holding exactly `bytes`, as GCS answers a full read of it: its stored length and
    /// CRC32C, and its bytes.
    fn existing(bytes: &[u8]) -> GcsResult<ReadObjectResponse> {
        let mut highlights = ObjectHighlights::default();
        highlights.size = bytes.len() as i64;
        highlights.checksums =
            Some(gcs::model::ObjectChecksums::new().set_crc32c(crc32c::crc32c(bytes)));
        Ok(ReadObjectResponse::from_source(
            highlights,
            bytes::Bytes::copy_from_slice(bytes),
        ))
    }

    /// An artifact file with these bytes, and a second handle on it that
    /// shares its file offset (as the writer's clones do).
    fn artifact(bytes: &[u8]) -> (std::fs::File, std::fs::File) {
        use std::io::Write as _;
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(bytes).unwrap();
        let shared = file.try_clone().unwrap();
        (file, shared)
    }

    fn spec() -> SpecHash {
        SpecHash::from_hex("1234000000000000000000000000000000000000000000000000000000000000")
            .unwrap()
    }

    /// The object already exists with the artifact's bytes (same length, same
    /// CRC32C): nothing is written, and the spec hash still goes to the index.
    #[tokio::test(start_paused = true)]
    async fn upload_skips_an_object_present_with_the_same_bytes() {
        let mut mock = MockStorage::new();
        mock.expect_read_object()
            .times(1)
            .withf(|req, _| req.read_offset == 0 && req.read_limit == 0)
            .returning(|_, _| existing(&[7u8; 18]));
        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let (file, _shared) = artifact(&[7u8; 18]);
        let wrote = writer.upload(&spec(), (file, [1u8; 32])).await.unwrap();
        assert!(!wrote, "a present object is not written again");
        assert_eq!(writer.pending.lock().unwrap().len(), 1);
    }

    /// A stand-in for the GCS JSON API that answers object reads as GCS does: a ranged read gets
    /// a 206 with the stored length but no `x-goog-hash`, a full read a 200 with both. Anything
    /// else, a write included, gets a 400. Returns its address and the request lines it saw.
    async fn gcs_like_server(
        body: &'static [u8],
    ) -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        use base64::Engine as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&seen);
        let crc = base64::prelude::BASE64_STANDARD.encode(crc32c::crc32c(body).to_be_bytes());
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let request_line = head.lines().next().unwrap_or_default().to_string();
                log.lock().unwrap().push(request_line.clone());
                let len = body.len();
                let (head_out, body_out): (String, &[u8]) = if !request_line.starts_with("get ") {
                    (
                        "HTTP/1.1 400 Bad Request\r\ncontent-length: 0".to_string(),
                        &[],
                    )
                } else if head.contains("\r\nrange:") {
                    let head_out = format!(
                        "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes 0-0/{len}\r\n\
                         content-length: 1\r\nx-goog-stored-content-length: {len}\r\n\
                         x-goog-generation: 1"
                    );
                    (head_out, &body[..1])
                } else {
                    let head_out = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {len}\r\n\
                         x-goog-stored-content-length: {len}\r\nx-goog-hash: crc32c={crc}\r\n\
                         x-goog-generation: 1"
                    );
                    (head_out, body)
                };
                let mut response = format!("{head_out}\r\nconnection: close\r\n\r\n").into_bytes();
                response.extend_from_slice(body_out);
                let _ = conn.write_all(&response).await;
                let _ = conn.shutdown().await;
            }
        });
        (addr, seen)
    }

    /// Through the real client against GCS's header behaviour, an object already holding the
    /// artifact's bytes is found and not written again. A presence check that reads a range gets
    /// no checksum back, finds nothing, and writes, which the stand-in refuses.
    #[tokio::test]
    async fn upload_skips_a_present_object_as_gcs_answers_the_read() {
        static BYTES: [u8; 18] = [7u8; 18];
        let (addr, seen) = gcs_like_server(&BYTES).await;
        let storage = Storage::builder()
            .with_endpoint(format!("http://{addr}"))
            .with_credentials(google_cloud_auth::credentials::anonymous::Builder::new().build())
            .build()
            .await
            .unwrap();
        let writer =
            RemoteCacheWriter::from_parts(storage, test_base(), IndexFile::default(), 1, None);
        let (file, _shared) = artifact(&BYTES);
        let wrote = writer
            .upload(&spec(), (file, [1u8; 32]))
            .await
            .expect("the present object is found, so nothing is written");
        assert!(!wrote, "a present object is not written again");
        assert_eq!(writer.pending.lock().unwrap().len(), 1);
        let seen = seen.lock().unwrap();
        assert!(
            seen.iter().all(|line| line.starts_with("get ")),
            "only reads reach GCS: {seen:?}"
        );
    }

    /// A read that fails for any reason but the object's absence (a denied
    /// read, a server error) tells nothing about the object: it reads as
    /// absent, and the artifact is written.
    #[tokio::test(start_paused = true)]
    async fn upload_writes_when_the_presence_read_fails() {
        let mut mock = MockStorage::new();
        let mut seq = Sequence::new();
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| Err(http_500_error()));
        mock.expect_write_object_buffered()
            .times(1)
            .in_sequence(&mut seq)
            .return_once(|_p: Payload<gcs::streaming_source::FileSource>, _, _| {
                Ok(Object::default())
            });
        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let (file, _shared) = artifact(&[7u8; 18]);
        let wrote = writer.upload(&spec(), (file, [1u8; 32])).await.unwrap();
        assert!(wrote, "an object that could not be read is written");
        assert_eq!(writer.pending.lock().unwrap().len(), 1);
    }

    /// An empty object is the empty artifact: same length, and no bytes have one CRC32C.
    #[tokio::test(start_paused = true)]
    async fn upload_skips_an_empty_object_for_an_empty_artifact() {
        let mut mock = MockStorage::new();
        mock.expect_read_object()
            .times(1)
            .returning(|_, _| existing(&[]));
        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let (file, _shared) = artifact(&[]);
        let wrote = writer.upload(&spec(), (file, [1u8; 32])).await.unwrap();
        assert!(!wrote, "the empty object is the empty artifact");
        assert_eq!(writer.pending.lock().unwrap().len(), 1);
    }

    /// An empty object under the name of an artifact with bytes is a partial
    /// earlier upload, and is written over.
    #[tokio::test(start_paused = true)]
    async fn upload_writes_over_an_empty_object() {
        let mut mock = MockStorage::new();
        let mut seq = Sequence::new();
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| existing(&[]));
        mock.expect_write_object_buffered()
            .times(1)
            .in_sequence(&mut seq)
            .return_once(|_p: Payload<gcs::streaming_source::FileSource>, _, _| {
                Ok(Object::default())
            });
        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let (file, _shared) = artifact(&[7u8; 18]);
        let wrote = writer.upload(&spec(), (file, [1u8; 32])).await.unwrap();
        assert!(wrote, "a partial upload is written over");
        assert_eq!(writer.pending.lock().unwrap().len(), 1);
    }

    /// An object under this name at the artifact's length but with other bytes is not the
    /// artifact, whoever put it there, so it is written over. The length alone would let a small
    /// planted object stand.
    #[tokio::test(start_paused = true)]
    async fn upload_writes_over_an_object_of_the_same_length_but_other_bytes() {
        let mut mock = MockStorage::new();
        let mut seq = Sequence::new();
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| existing(&[8u8; 18]));
        mock.expect_write_object_buffered()
            .times(1)
            .in_sequence(&mut seq)
            .return_once(|_p: Payload<gcs::streaming_source::FileSource>, _, _| {
                Ok(Object::default())
            });
        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let (file, _shared) = artifact(&[7u8; 18]);
        let wrote = writer.upload(&spec(), (file, [1u8; 32])).await.unwrap();
        assert!(wrote, "an object with other bytes is written over");
        assert_eq!(writer.pending.lock().unwrap().len(), 1);
    }

    /// A 429 retried writes the whole file again, even when the failed attempt read it to the end
    /// first, because the clones share one offset. Without the rewind the retry would send zero
    /// bytes and write an empty object.
    #[tokio::test(start_paused = true)]
    async fn upload_retry_after_429_sends_the_whole_file() {
        let bytes = b"eighteen byte blob".to_vec();
        let (file, mut shared) = artifact(&bytes);
        let sent = std::sync::Arc::new(std::sync::Mutex::new(None::<Payload<_>>));
        let mut mock = MockStorage::new();
        let mut seq = Sequence::new();
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| Err(http_404_error()));
        mock.expect_write_object_buffered()
            .times(1)
            .in_sequence(&mut seq)
            .return_once(
                move |_p: Payload<gcs::streaming_source::FileSource>, _, _| {
                    // The failed attempt read the whole file before GCS answered.
                    std::io::Seek::seek(&mut shared, std::io::SeekFrom::End(0)).unwrap();
                    Err(http_429_error())
                },
            );
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| Err(http_404_error()));
        let captured = std::sync::Arc::clone(&sent);
        mock.expect_write_object_buffered()
            .times(1)
            .in_sequence(&mut seq)
            .return_once(move |p: Payload<gcs::streaming_source::FileSource>, _, _| {
                *captured.lock().unwrap() = Some(p);
                Ok(Object::default())
            });
        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let wrote = writer.upload(&spec(), (file, [1u8; 32])).await.unwrap();
        assert!(wrote);
        let mut payload = sent.lock().unwrap().take().expect("the retry wrote");
        let mut got = Vec::new();
        while let Some(chunk) = StreamingSource::next(&mut payload).await {
            got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(got, bytes, "the retry sends every byte of the artifact");
    }

    /// Out of retries on a 429, the object is looked for one last time: when
    /// the other uploader's write has landed, the upload is a skip, not an
    /// error that would abort the whole upload session.
    #[tokio::test(start_paused = true)]
    async fn upload_out_of_retries_on_429_still_skips_a_present_object() {
        let mut mock = MockStorage::new();
        let mut seq = Sequence::new();
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| Err(http_404_error()));
        for _ in 0..MAX_OBJECT_WRITE_RETRIES {
            mock.expect_write_object_buffered()
                .times(1)
                .in_sequence(&mut seq)
                .return_once(|_p: Payload<gcs::streaming_source::FileSource>, _, _| {
                    Err(http_429_error())
                });
            mock.expect_read_object()
                .times(1)
                .in_sequence(&mut seq)
                .returning(|_, _| Err(http_404_error()));
        }
        mock.expect_write_object_buffered()
            .times(1)
            .in_sequence(&mut seq)
            .return_once(|_p: Payload<gcs::streaming_source::FileSource>, _, _| {
                Err(http_429_error())
            });
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| existing(&[7u8; 18]));
        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let (file, _shared) = artifact(&[7u8; 18]);
        let wrote = writer.upload(&spec(), (file, [1u8; 32])).await.unwrap();
        assert!(!wrote, "the other uploader's write stands");
        assert_eq!(writer.pending.lock().unwrap().len(), 1);
    }

    /// Out of retries on a 429 with no object under the name by the last
    /// look, the upload gives up with the 429: the bound on the wait for the
    /// other uploader's write is the one 429 path that is an error, and the
    /// caller aborts the upload session on it.
    #[tokio::test(start_paused = true)]
    async fn upload_out_of_retries_on_429_with_no_object_present_errors() {
        let mut mock = MockStorage::new();
        let mut seq = Sequence::new();
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| Err(http_404_error()));
        for _ in 0..=MAX_OBJECT_WRITE_RETRIES {
            mock.expect_write_object_buffered()
                .times(1)
                .in_sequence(&mut seq)
                .return_once(|_p: Payload<gcs::streaming_source::FileSource>, _, _| {
                    Err(http_429_error())
                });
            mock.expect_read_object()
                .times(1)
                .in_sequence(&mut seq)
                .returning(|_, _| Err(http_404_error()));
        }
        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let (file, _shared) = artifact(&[7u8; 18]);
        let err = writer
            .upload(&spec(), (file, [1u8; 32]))
            .await
            .expect_err("out of retries with no object present is an error");
        assert!(
            matches!(&err, Error::Backend(e) if e.http_status_code() == Some(TOO_MANY_REQUESTS)),
            "the 429 is surfaced: {err:?}"
        );
        assert!(
            writer.pending.lock().unwrap().is_empty(),
            "nothing is staged for the index"
        );
    }

    /// A 429 is another uploader writing this same content: when the object
    /// is present by the retry, the retry writes nothing.
    #[tokio::test(start_paused = true)]
    async fn upload_429_then_present_does_not_write_again() {
        let mut mock = MockStorage::new();
        let mut seq = Sequence::new();
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| Err(http_404_error()));
        mock.expect_write_object_buffered()
            .times(1)
            .in_sequence(&mut seq)
            .return_once(|_p: Payload<gcs::streaming_source::FileSource>, _, _| {
                Err(http_429_error())
            });
        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .returning(|_, _| existing(&[7u8; 18]));
        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let (file, _shared) = artifact(&[7u8; 18]);
        let wrote = writer.upload(&spec(), (file, [1u8; 32])).await.unwrap();
        assert!(!wrote, "the other uploader's write stands");
        assert_eq!(writer.pending.lock().unwrap().len(), 1);
    }

    /// With no contention the writer issues one write with the fetched generation as the
    /// precondition.
    #[tokio::test(start_paused = true)]
    async fn finish_uploads_no_contention_writes_once() {
        let mut mock = MockStorage::new();
        mock.expect_write_object_buffered()
            .times(1)
            .withf(|_p: &Payload<BytesSource>, req, _| req.spec.if_generation_match == Some(42))
            .return_once(|_p: Payload<BytesSource>, _, _| Ok(Object::default()));

        let writer = writer_from_mock(mock, IndexFile::default(), 42);
        writer.finish_uploads().await.expect("expected Ok");
    }

    /// A 412 on the first attempt refetches the index and retries the write with the refetched
    /// generation.
    #[tokio::test(start_paused = true)]
    async fn finish_uploads_retries_on_412_then_succeeds() {
        let mut mock = MockStorage::new();
        let mut seq = Sequence::new();

        mock.expect_write_object_buffered()
            .times(1)
            .in_sequence(&mut seq)
            .withf(|_p: &Payload<BytesSource>, req, _| req.spec.if_generation_match == Some(50))
            .return_once(|_p: Payload<BytesSource>, _, _| Err(http_412_error()));

        mock.expect_read_object()
            .times(1)
            .in_sequence(&mut seq)
            .return_once(|_, _| Ok(read_response_for(&IndexFile::default(), 100)));

        mock.expect_write_object_buffered()
            .times(1)
            .in_sequence(&mut seq)
            .withf(|_p: &Payload<BytesSource>, req, _| req.spec.if_generation_match == Some(100))
            .return_once(|_p: Payload<BytesSource>, _, _| Ok(Object::default()));

        let writer = writer_from_mock(mock, IndexFile::default(), 50);
        writer
            .finish_uploads()
            .await
            .expect("expected Ok after retry");
    }

    /// A 412 on every write exhausts the retry budget and surfaces the error. The writer makes
    /// `MAX_INDEX_WRITE_RETRIES + 1` write attempts, each preceded by a refetch except the first.
    #[tokio::test(start_paused = true)]
    async fn finish_uploads_exhausts_retries_and_surfaces_error() {
        let mut mock = MockStorage::new();

        mock.expect_write_object_buffered()
            .times((MAX_INDEX_WRITE_RETRIES + 1) as usize)
            .returning(|_p: Payload<BytesSource>, _, _| Err(http_412_error()));

        mock.expect_read_object()
            .times(MAX_INDEX_WRITE_RETRIES as usize)
            .returning(|_, _| Ok(read_response_for(&IndexFile::default(), 0)));

        let writer = writer_from_mock(mock, IndexFile::default(), 0);
        let err = writer
            .finish_uploads()
            .await
            .expect_err("expected error after retry exhaustion");
        match err {
            Error::Backend(e) => assert_eq!(e.http_status_code(), Some(412)),
            other => panic!("expected Backend(412), got {other:?}"),
        }
    }

    /// Non-412 errors are not retried.
    #[tokio::test(start_paused = true)]
    async fn finish_uploads_does_not_retry_on_non_412() {
        let mut mock = MockStorage::new();
        mock.expect_write_object_buffered()
            .times(1)
            .return_once(|_p: Payload<BytesSource>, _, _| Err(http_500_error()));

        let writer = writer_from_mock(mock, IndexFile::default(), 1);
        let err = writer
            .finish_uploads()
            .await
            .expect_err("expected immediate error");
        match err {
            Error::Backend(e) => assert_eq!(e.http_status_code(), Some(500)),
            other => panic!("expected Backend(500), got {other:?}"),
        }
    }
}
