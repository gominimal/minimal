use crate::fetchers::{FetchBackend, GcsUrl, ReqwestUrl};
use crate::file_cache;
use crate::file_cache::CachingDownloader;
use anyhow::Result;
use google_cloud_storage::client::Storage;
use ot::OpTracker;

use std::fs::File;
use std::path::{Path, PathBuf};

const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The waits before the second, third and fourth attempt at a source download that failed in a way
/// another attempt may not meet. Each wait grows by up to half again at random, so the builds that
/// failed together do not try again together. With [`CONNECT_TIMEOUT`] on each attempt, a source
/// that never accepts the connection fails in about 80 s. A web source that accepts and then
/// sends nothing ends each attempt after [`FETCH_READ_TIMEOUT`] of silence, so it fails in a little
/// over four minutes.
const SOURCE_RETRY_WAITS: &[std::time::Duration] = &[
    std::time::Duration::from_secs(1),
    std::time::Duration::from_secs(4),
    std::time::Duration::from_secs(10),
];

/// [`Storage`] with a bound on the wait for the first answer to a read. The client has no connect
/// bound, and rules that drop packets leave each attempt waiting minutes for the kernel's retry
/// limit. The bound ends with the first answer, so it does not limit a long download.
#[derive(Debug)]
struct BoundedStorage<'a> {
    storage: &'a Storage,
    bound: std::time::Duration,
}

impl FetchBackend for BoundedStorage<'_> {
    type Url = GcsUrl;
    type Request = <Storage as FetchBackend>::Request;
    type Response = <Storage as FetchBackend>::Response;

    /// The read never retries inside the client: [`RemoteStorage::retrying`] owns the retries.
    /// The client's own loop would retry a refused connect until the bound ended it, and hide
    /// that cause behind a timeout.
    fn get(&self, url: GcsUrl) -> Result<Self::Request, google_cloud_storage::Error> {
        Ok(self
            .storage
            .get(url)?
            .with_retry_policy(google_cloud_gax::retry_policy::NeverRetry))
    }

    async fn execute(
        &self,
        req: Self::Request,
    ) -> Result<Self::Response, google_cloud_storage::Error> {
        tokio::time::timeout(self.bound, self.storage.execute(req))
            .await
            .unwrap_or_else(|elapsed| Err(google_cloud_storage::Error::timeout(elapsed)))
    }
}

/// `url` without its credentials, its query and its fragment, or `None`
/// when it is not a URL.
pub fn stripped_url(url: &str) -> Option<String> {
    let mut parsed = url::Url::parse(url).ok()?;
    let _ = parsed.set_username("");
    let _ = parsed.set_password(None);
    parsed.set_query(None);
    parsed.set_fragment(None);
    Some(parsed.to_string())
}

/// `text` with each URL in it stripped as [`stripped_url`] strips one. A URL runs from its
/// scheme to the next whitespace, `"`, `<` or `>`, which a URL never holds unencoded.
/// Parentheses and quotes are valid inside a URL, so one that follows an opening parenthesis, an
/// apostrophe or a backtick ends instead at the last closing parenthesis, apostrophe or backtick
/// before that point. One that does not parse is replaced whole, so no credential in it stays.
/// reqwest's errors end with the request's URL, query included, so an error's text passes
/// through this before it is logged or shown.
pub fn strip_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (start, opener) = match rest[..at]
            .char_indices()
            .rev()
            .find(|&(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
        {
            Some((i, c)) => (i + c.len_utf8(), Some(c)),
            None => (0, None),
        };
        if start == at {
            // No scheme, so no URL.
            out.push_str(&rest[..at + 3]);
            rest = &rest[at + 3..];
            continue;
        }
        let token = rest[at..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>'))
            .map_or(rest.len(), |i| at + i);
        let closer = match opener {
            Some('(') => Some(')'),
            Some(quote @ ('\'' | '`')) => Some(quote),
            _ => None,
        };
        let end = closer
            .and_then(|closer| rest[at..token].rfind(closer))
            .map_or(token, |i| at + i);
        out.push_str(&rest[..start]);
        match stripped_url(&rest[start..end]) {
            Some(url) => out.push_str(&url),
            None => out.push_str("<url>"),
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone)]
pub struct RemoteStorage {
    client: Storage,
    cache: file_cache::FileCache,
    /// The waits between attempts at a source download: [`SOURCE_RETRY_WAITS`].
    retry_waits: &'static [std::time::Duration],
    /// The longest a web source download waits for its next bytes: [`FETCH_READ_TIMEOUT`].
    read_timeout: std::time::Duration,
}

impl RemoteStorage {
    #[tracing::instrument]
    pub async fn new(cache_dir: PathBuf, with_gcloud_auth: bool) -> Result<Self> {
        Self::new_with_offline(cache_dir, with_gcloud_auth, false).await
    }

    /// Same as [Self::new], but when `offline` is true a cache miss is an error instead of a
    /// network fetch.
    #[tracing::instrument]
    pub async fn new_with_offline(
        cache_dir: PathBuf,
        with_gcloud_auth: bool,
        offline: bool,
    ) -> Result<Self> {
        let cache = file_cache::FileCache::new_with_offline(cache_dir, offline)?;

        let client = if with_gcloud_auth {
            Storage::builder().build().await?
        } else {
            Storage::builder()
                .with_credentials(google_cloud_auth::credentials::anonymous::Builder::new().build())
                .build()
                .await?
        };
        Ok(Self {
            client,
            cache,
            retry_waits: SOURCE_RETRY_WAITS,
            read_timeout: FETCH_READ_TIMEOUT,
        })
    }

    /// Returns the cached copy of `url`, or downloads it, after the sha256
    /// check. A download that fails in a way another attempt may not meet, such as no answer or a
    /// 503, is tried again after a short wait, up to four attempts in all.
    // Signed and authenticated URLs keep their secrets out of the trace.
    #[tracing::instrument(skip(url), fields(url = stripped_url(url)))]
    pub async fn download_web_with_verification_and_caching(
        &self,
        url: &str,
        sha256: &str,
        op: &OpTracker,
    ) -> Result<PathBuf> {
        self.download_web_retrying(CONNECT_TIMEOUT, url, sha256, op)
            .await
    }

    /// [`Self::download_web_within`], tried again as [`Self::retrying`] says. Each attempt has
    /// its own `bound`.
    async fn download_web_retrying(
        &self,
        bound: std::time::Duration,
        url: &str,
        sha256: &str,
        op: &OpTracker,
    ) -> Result<PathBuf> {
        self.retrying(|| {
            // Each attempt starts the download over, so its progress starts over too.
            op.reset_progress();
            self.download_web_within(bound, url, sha256, op)
        })
        .await
    }

    /// Calls `once` until it succeeds, fails in a way [`source_transient`] rejects, or has failed
    /// after the last of `retry_waits`. Each attempt starts from nothing: a failed one left
    /// no file in the cache. When the last of several attempts failed in a way another may not
    /// meet, the error is that attempt's, with the count of attempts.
    async fn retrying<Fut>(&self, mut once: impl FnMut() -> Fut) -> Result<PathBuf>
    where
        Fut: std::future::Future<Output = Result<PathBuf>>,
    {
        // A function, not a closure over `&Duration`: such a closure held across an await makes
        // the callers' `Send` futures fail to prove "general enough".
        let waits = self.retry_waits.iter().copied().map(jittered);
        // Boxed so that the futures of the downloads that await this one keep a small layout. A
        // retry loop inlined deep in a build's future can push rustc past its query depth limit.
        let (got, attempts) = Box::pin(attempting(waits, || {
            let attempt = once();
            async move {
                attempt.await.map_err(|e| {
                    if source_transient(&e) {
                        FetchAttempt::Transient(e)
                    } else {
                        FetchAttempt::Final(e)
                    }
                })
            }
        }))
        .await;
        got.map_err(|last| {
            // A failure no attempt gets past, such as a hash mismatch after a 503, is returned as
            // it is, so a caller can still downcast it.
            if attempts > 1 && source_transient(&last) {
                anyhow::Error::new(GaveUp { attempts, last })
            } else {
                last
            }
        })
    }

    async fn download_web_within(
        &self,
        bound: std::time::Duration,
        url: &str,
        sha256: &str,
        op: &OpTracker,
    ) -> Result<PathBuf> {
        // Rules that drop packets leave a connect waiting for the kernel's retry limit, once per
        // address. reqwest wraps the whole connect in `bound`, and also passes it to hyper-util's
        // connector, which divides it evenly across the addresses and carries no unused time
        // forward.
        // A server that accepts and then sends nothing ends the attempt after `read_timeout` of
        // silence, a failure another attempt may not meet.
        // The client sends a `User-Agent` because ftp.gnu.org answers 403 without one.
        let client = crate::fetchers::web_client_builder()
            .connect_timeout(bound)
            .read_timeout(self.read_timeout)
            .build()?;
        let backend = (&client, &self.cache);
        backend
            .download(ReqwestUrl::try_from(url)?, sha256, op)
            .await
            .map_err(|e| match e {
                either::Either::Left(e) => anyhow::Error::from(e),
                either::Either::Right(e) => connect_failure(e, bound),
            })
    }

    /// The cached copy of `filename` with this hash, or `None`. In offline mode a miss is an
    /// error. The hash check runs on tokio's blocking pool.
    pub async fn cached(&self, filename: &str, sha256: &str) -> Result<Option<PathBuf>> {
        let cached = self.cache.read_cached_async(filename, sha256).await?;
        if cached.is_none() && self.cache.is_offline() {
            return Err(file_cache::FileCacheError::OfflineCacheMiss {
                sha256: sha256.to_string(),
                filename: filename.to_string(),
            }
            .into());
        }
        Ok(cached)
    }

    /// Moves the file at `from` into the cache under `filename`, after the sha256 check. A build
    /// box fetched the file, so this check is the one the daemon relies on. The copy and the check
    /// run on tokio's blocking pool.
    pub async fn adopt(&self, filename: &str, sha256: &str, from: &Path) -> Result<PathBuf> {
        Ok(self.cache.adopt_async(filename, sha256, from).await?)
    }

    #[tracing::instrument]
    pub async fn download_with_verification_and_caching(
        &self,
        bucket_id: String,
        file: &str,
        sha256: &str,
        op: &OpTracker,
    ) -> Result<PathBuf> {
        self.download_gcs_retrying(CONNECT_TIMEOUT, bucket_id, file, sha256, op)
            .await
    }

    /// [`Self::download_gcs_within`], tried again as [`Self::retrying`] says. Each attempt has
    /// its own `bound`.
    async fn download_gcs_retrying(
        &self,
        bound: std::time::Duration,
        bucket_id: String,
        file: &str,
        sha256: &str,
        op: &OpTracker,
    ) -> Result<PathBuf> {
        self.retrying(|| {
            op.reset_progress();
            self.download_gcs_within(bound, bucket_id.clone(), file, sha256, op)
        })
        .await
    }

    async fn download_gcs_within(
        &self,
        bound: std::time::Duration,
        bucket_id: String,
        file: &str,
        sha256: &str,
        op: &OpTracker,
    ) -> Result<PathBuf> {
        let storage = BoundedStorage {
            storage: &self.client,
            bound,
        };
        let backend = (&storage, &self.cache);
        backend
            .download(
                GcsUrl {
                    bucket: format!("projects/_/buckets/{bucket_id}"),
                    object: file.to_string(),
                },
                sha256,
                op,
            )
            .await
            .map_err(|e| match e {
                either::Either::Left(e) => anyhow::Error::from(e),
                either::Either::Right(e) => gcs_failure(e, bound),
            })
    }

    #[tracing::instrument(skip(file))]
    pub async fn upload(&self, bucket_id: &str, file_path: &str, file: File) -> Result<()> {
        let _response = self
            .client
            .write_object(
                format!("projects/_/buckets/{bucket_id}"),
                file_path,
                tokio::fs::File::from_std(file),
            )
            .send_buffered()
            .await?;

        Ok(())
    }
}

/// Names the host and the bound when [`BoundedStorage`] ended the wait. The storage client's own
/// timeouts carry a different source and keep their own text. A connect that failed for another
/// reason, such as a refusal, names the host it tried and why.
fn gcs_failure(e: google_cloud_storage::Error, bound: std::time::Duration) -> anyhow::Error {
    let unanswered = std::error::Error::source(&e)
        .is_some_and(|source| source.is::<tokio::time::error::Elapsed>());
    if unanswered {
        anyhow::Error::from(e).context(format!(
            "could not connect to {GCS_HOST}:443: no answer after {bound:?}"
        ))
    } else if let Some(context) = web_cause(&e)
        .filter(|web| !web.is_timeout())
        .and_then(|web| connect_context(web, bound))
    {
        anyhow::Error::from(e).context(context)
    } else {
        anyhow::Error::from(e)
    }
}

/// Names the host a web download could not connect to. The URL on the error is the request's
/// last, so after a redirect it names the redirect target. The error keeps no URL: its text
/// would quote the whole URL, a signed query or a password included, and a URL can hold
/// characters that end [`strip_urls`]'s reading of it early.
fn connect_failure(e: reqwest::Error, bound: std::time::Duration) -> anyhow::Error {
    let context = connect_context(&e, bound);
    let e = anyhow::Error::from(e.without_url());
    match context {
        Some(context) => e.context(context),
        None => e,
    }
}

/// "could not connect to" the host and port of `e`, and why, when `e` is a failed connect.
fn connect_context(e: &reqwest::Error, bound: std::time::Duration) -> Option<String> {
    if !e.is_connect() {
        return None;
    }
    let url = e.url()?;
    let (host, port) = (url.host_str()?, url.port_or_known_default()?);
    let why = if e.is_timeout() {
        format!("no answer after {bound:?}")
    } else {
        let mut cause: &dyn std::error::Error = e;
        while let Some(next) = cause.source() {
            cause = next;
        }
        cause.to_string()
    };
    Some(format!("could not connect to {host}:{port}: {why}"))
}

/// The first `reqwest::Error` in the causes of `e`. The storage client's transport errors carry
/// one.
fn web_cause<'e>(e: &'e (dyn std::error::Error + 'static)) -> Option<&'e reqwest::Error> {
    std::iter::successors(Some(e), |c| c.source()).find_map(|c| c.downcast_ref::<reqwest::Error>())
}

/// Whether a source download that failed with `e` may succeed on another attempt: no answer within
/// the bound, a connect or name lookup that failed for the moment, a connection that broke before
/// or during the body, or a 408, 429 or 5xx status. The first error in the chain that says which
/// decides. A cache error never is: a hash mismatch, a miss in offline mode, or a local I/O
/// failure. Nor is a connection the host refused, a name the resolver says does not exist, a TLS
/// certificate failure, a refused redirect, a bad URL, or any other status.
fn source_transient(e: &anyhow::Error) -> bool {
    e.chain()
        .find_map(|cause| {
            if cause.is::<file_cache::FileCacheError>() {
                Some(false)
            } else if let Some(e) = cause.downcast_ref::<reqwest::Error>() {
                Some(web_transient(e))
            } else {
                cause
                    .downcast_ref::<google_cloud_storage::Error>()
                    .map(gcs_transient)
            }
        })
        .unwrap_or(false)
}

fn transient_status(code: u16) -> bool {
    matches!(code, 408 | 429 | 500..=599)
}

fn web_transient(e: &reqwest::Error) -> bool {
    if let Some(status) = e.status() {
        return transient_status(status.as_u16());
    }
    if <reqwest::Response as crate::fetchers::FetchResponse>::tls_cert_error(e).is_some() {
        return false;
    }
    if e.is_connect() && !e.is_timeout() && connect_settled(e) {
        return false;
    }
    e.is_connect() || e.is_timeout() || e.is_request() || e.is_body() || e.is_decode()
}

/// Whether a connect that failed with `e` would fail the same way on every attempt: the host
/// refused the connection, or the resolver answered that the name does not exist. The build box's
/// fetch gives up on these too. A lookup that timed out or failed for the moment, and a connect
/// that got no answer, may do better on another attempt.
fn connect_settled(e: &reqwest::Error) -> bool {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(c) = cause {
        if let Some(io) = c.downcast_ref::<std::io::Error>()
            && (io.kind() == std::io::ErrorKind::ConnectionRefused
                || (e.is_dns() && no_such_name(io)))
        {
            return true;
        }
        cause = c.source();
    }
    false
}

/// The texts `getaddrinfo` gives a name that does not exist (`EAI_NONAME`), from glibc, musl and
/// macOS. The standard library passes on only the text, and a program that never sets a locale
/// gets it in English. A lookup that failed for the moment (`EAI_AGAIN`) reads otherwise.
const NO_SUCH_NAME: &[&str] = &[
    "Name or service not known",
    "Name does not resolve",
    "nodename nor servname provided, or not known",
];

fn no_such_name(e: &std::io::Error) -> bool {
    let text = e.to_string();
    NO_SUCH_NAME.iter().any(|known| text.ends_with(known))
}

/// The errors the storage client's own retry policy retries on a read, `RetryableErrors`, and
/// the end of [`BoundedStorage`]'s wait, less a TLS certificate failure and a connect that
/// [`connect_settled`] says would fail the same way again.
fn gcs_transient(e: &google_cloud_storage::Error) -> bool {
    // As for a web source: a certificate failure recurs until the trust path is fixed.
    if crate::fetchers::tls_cert_cause(e, None).is_some() {
        return false;
    }
    if web_cause(e).is_some_and(|web| web.is_connect() && !web.is_timeout() && connect_settled(web))
    {
        return false;
    }
    match e.http_status_code() {
        Some(code) => transient_status(code),
        None => e.is_timeout() || e.is_transient_and_before_rpc() || e.is_io() || e.is_transport(),
    }
}

/// `wait`, grown by up to half again at random.
fn jittered(wait: std::time::Duration) -> std::time::Duration {
    use rand::RngExt as _;
    wait.mul_f64(1.0 + rand::rng().random_range(0.0..0.5))
}

/// The last error of a download whose attempts all failed in a way another attempt might not. It
/// reads as that error with the count of attempts after it, and its causes are that error's.
#[derive(Debug)]
struct GaveUp {
    attempts: u32,
    last: anyhow::Error,
}

impl std::fmt::Display for GaveUp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({} attempts)", self.last, self.attempts)
    }
}

impl std::error::Error for GaveUp {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.last.source()
    }
}

/// The host every `gs://` source is read from.
pub const GCS_HOST: &str = "storage.googleapis.com";

/// What a build box's fetch says when the egress rules do not allow a host. Nothing leaves for
/// that host, not even a name query.
pub const RULES_REFUSE: &str = "the egress rules do not allow this host";

/// What a build box's fetch says when the box it runs for has no network.
pub const NO_NETWORK: &str = "the box has no network";

/// The `https` URL of an object in a Cloud Storage bucket. The object's file name stays the last
/// path segment, so the download cache keeps one entry for either kind of read.
pub fn gcs_object_url(bucket: &str, object: &str) -> Result<String> {
    let mut url = url::Url::parse(&format!("https://{GCS_HOST}/"))?;
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("{GCS_HOST} takes no path"))?
        .pop_if_empty()
        .push(bucket)
        .extend(object.trim_start_matches('/').split('/'));
    Ok(url.into())
}

const MAX_REDIRECTS: usize = 10;

const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A build gives up on the answer at 60 seconds, so this stays below that.
const PROBE_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// The hosts a build box's fetch of `sources` reaches: each declared host, and each host those
/// sources redirect to. It reads response heads only.
///
/// A source or redirect is followed only to an `http` or `https` URL at a public address, by
/// literal or by every address its name resolves to, and each probe connects to those addresses
/// only. A declared source that fails the check adds no host and is never probed. A redirect that
/// fails it, or cannot be reached, ends that source's walk and adds nothing. Each declared source
/// is checked within [`PROBE_TIMEOUT`], and the redirect walks share [`PROBE_BUDGET`].
pub async fn source_hosts(sources: &[String]) -> std::collections::BTreeSet<String> {
    source_hosts_admitting(sources, is_public_address, PROBE_BUDGET).await
}

/// [`source_hosts`] with the address check as a parameter. Declared sources are checked first,
/// all at once, so a slow one never costs another its declared host. The redirect walks then share
/// what is left of `budget`.
async fn source_hosts_admitting(
    sources: &[String],
    admits: fn(std::net::IpAddr) -> bool,
    budget: std::time::Duration,
) -> std::collections::BTreeSet<String> {
    let deadline = tokio::time::Instant::now() + budget;
    let checked = futures::future::join_all(sources.iter().map(|source| async move {
        let at = reqwest::Url::parse(source).ok()?;
        let pinned = tokio::time::timeout(PROBE_TIMEOUT, redirect_addresses(&at, admits))
            .await
            .ok()??;
        let probe = probe_client(pinned.as_ref()).ok()?;
        Some((at, probe))
    }))
    .await;
    let mut hosts: std::collections::BTreeSet<String> = checked
        .iter()
        .flatten()
        .filter_map(|(at, _)| at.host_str().map(str::to_ascii_lowercase))
        .collect();
    for (mut at, mut probe) in checked.into_iter().flatten() {
        for _ in 0..MAX_REDIRECTS {
            let Ok(Ok(response)) =
                tokio::time::timeout_at(deadline, probe.get(at.clone()).send()).await
            else {
                break;
            };
            let next = response
                .status()
                .is_redirection()
                .then(|| response.headers().get(reqwest::header::LOCATION).cloned())
                .flatten()
                .and_then(|location| at.join(location.to_str().ok()?).ok());
            // Dropping the response closes the connection, so no body is read.
            drop(response);
            let Some(next) = next else { break };
            let Ok(Some(pinned)) =
                tokio::time::timeout_at(deadline, redirect_addresses(&next, admits)).await
            else {
                break;
            };
            let Ok(next_probe) = probe_client(pinned.as_ref()) else {
                break;
            };
            hosts.extend(next.host_str().map(str::to_ascii_lowercase));
            probe = next_probe;
            at = next;
        }
    }
    hosts
}

type PinnedName = (String, Vec<std::net::SocketAddr>);

/// The client that probes one hop. It sends the fetch's `User-Agent`, because a source that
/// refuses a request without one would not redirect the probe. With `pinned`, it connects to those
/// addresses for the hop's name and to no others.
fn probe_client(pinned: Option<&PinnedName>) -> reqwest::Result<reqwest::Client> {
    let builder = crate::fetchers::web_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        // A proxy would resolve each hop again and undo the pin.
        .no_proxy()
        .timeout(PROBE_TIMEOUT);
    match pinned {
        Some((name, addresses)) => builder.resolve_to_addrs(name, addresses),
        None => builder,
    }
    .build()
}

/// Whether a redirect to `url` is followed, and where its probe connects.
/// `None` ends the walk. `Some(None)` is a literal address `admits` admits, which needs no name.
/// `Some(Some(_))` is a name that resolves, every address of which `admits` admits, pinned to those
/// addresses.
async fn redirect_addresses(
    url: &reqwest::Url,
    admits: fn(std::net::IpAddr) -> bool,
) -> Option<Option<PinnedName>> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let port = url.port_or_known_default()?;
    match url.host()? {
        url::Host::Ipv4(ip) => admits(ip.into()).then_some(None),
        url::Host::Ipv6(ip) => admits(ip.into()).then_some(None),
        url::Host::Domain(name) => {
            let resolved: Vec<std::net::SocketAddr> =
                tokio::time::timeout(PROBE_TIMEOUT, tokio::net::lookup_host((name, port)))
                    .await
                    .ok()?
                    .ok()?
                    .collect();
            (!resolved.is_empty() && resolved.iter().all(|addr| admits(addr.ip())))
                .then(|| Some((name.to_string(), resolved)))
        }
    }
}

/// Whether `ip` is an address on the public internet.
fn is_public_address(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_public_v4(v4),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let segments = v6.segments();
            // 6to4, 2002::/16, carries an IPv4 address in its next 32 bits.
            if segments[0] == 0x2002 {
                let [hi, lo] = [segments[1], segments[2]];
                return is_public_v4(std::net::Ipv4Addr::from(
                    (u32::from(hi) << 16) | u32::from(lo),
                ));
            }
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                // Unique local, fc00::/7.
                || (segments[0] & 0xfe00) == 0xfc00
                // Link-local, fe80::/10.
                || (segments[0] & 0xffc0) == 0xfe80
                // Documentation, 2001:db8::/32 and 3fff::/20.
                || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
                // IPv4 translation, 64:ff9b::/96 and 64:ff9b:1::/48.
                || segments[0] == 0x0064
                // Discard only, 100::/64.
                || segments[..4] == [0x0100, 0, 0, 0]
                // Segment routing SIDs, 5f00::/16.
                || segments[0] == 0x5f00
                // IETF protocol assignments, 2001::/23, but for the ranges in
                // it the registry marks globally reachable.
                || (segments[0] == 0x2001 && segments[1] < 0x0200 && !is_global_in_2001_23(v6))
                // The IPv4-compatible form, ::/96.
                || segments[..6].iter().all(|segment| *segment == 0))
        }
    }
}

/// Whether `ip`, in 2001::/23, is in a range the IANA IPv6 special-purpose
/// registry marks globally reachable: the PCP, TURN and DNS-SD anycast
/// addresses 2001:1::1, 2001:1::2 and 2001:1::3, AMT 2001:3::/32, AS112
/// 2001:4:112::/48, ORCHIDv2 2001:20::/28 and DET 2001:30::/28.
fn is_global_in_2001_23(ip: std::net::Ipv6Addr) -> bool {
    let segments = ip.segments();
    matches!(
        u128::from(ip),
        0x2001_0001_0000_0000_0000_0000_0000_0001..=0x2001_0001_0000_0000_0000_0000_0000_0003
    ) || segments[1] == 0x0003
        || segments[..3] == [0x2001, 0x0004, 0x0112]
        || (segments[1] & 0xfff0) == 0x0020
        || (segments[1] & 0xfff0) == 0x0030
}

/// [`is_public_address`] for an IPv4 address.
fn is_public_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        // This network, 0.0.0.0/8.
        || a == 0
        // Shared address space, 100.64.0.0/10.
        || (a == 100 && (b & 0xc0) == 64)
        // IETF protocol assignments, 192.0.0.0/24.
        || (a == 192 && b == 0 && c == 0)
        // Benchmarking, 198.18.0.0/15.
        || (a == 198 && (b & 0xfe) == 18)
        // Reserved, 240.0.0.0/4.
        || a >= 240)
}

const FETCH_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

const FETCH_RETRIES: u32 = 3;

const FETCH_BACKOFF_BASE: std::time::Duration = std::time::Duration::from_millis(500);

/// Downloads `url` to `out` and checks its sha256. It runs inside a build box, so it resolves names
/// in the box's namespace, and it holds no cache.
///
/// A server error, a 429 status, a failure while reading the body, and any other failure after the
/// connection opened are retried up to [`FETCH_RETRIES`] times, with a doubling wait. A connection
/// that fails to open, a name that does not resolve, any other status, and a hash mismatch fail at
/// once, because retrying gives the same answer.
///
/// # Errors
///
/// A connection or read failure, a non-success status, a hash mismatch, or a
/// failed write of `out`. After retries, the last attempt's error.
pub async fn fetch_to_file(url: &str, sha256: &str, out: &Path) -> Result<()> {
    let client = fetch_client(CONNECT_TIMEOUT)?;
    retrying_transient(FETCH_RETRIES, FETCH_BACKOFF_BASE, || {
        fetch_once(&client, CONNECT_TIMEOUT, url, sha256, out)
    })
    .await
}

fn fetch_client(bound: std::time::Duration) -> Result<reqwest::Client> {
    Ok(crate::fetchers::web_client_builder()
        .connect_timeout(bound)
        .read_timeout(FETCH_READ_TIMEOUT)
        .build()?)
}

#[derive(Debug)]
enum FetchAttempt {
    /// A failure another attempt may not meet.
    Transient(anyhow::Error),
    /// A failure every attempt would meet.
    Final(anyhow::Error),
}

async fn retrying_transient<Fut>(
    retries: u32,
    backoff: std::time::Duration,
    once: impl FnMut() -> Fut,
) -> Result<()>
where
    Fut: std::future::Future<Output = Result<(), FetchAttempt>>,
{
    attempting((0..retries).map(|n| backoff * 2u32.pow(n)), once)
        .await
        .0
}

/// Calls `once` until it succeeds, fails with [`FetchAttempt::Final`], or fails with
/// [`FetchAttempt::Transient`] after the last of `waits`, sleeping the next of `waits` after
/// each transient failure. Returns the outcome, the last attempt's error on failure, with the
/// count of attempts.
async fn attempting<T, Fut>(
    waits: impl IntoIterator<Item = std::time::Duration>,
    mut once: impl FnMut() -> Fut,
) -> (Result<T>, u32)
where
    Fut: std::future::Future<Output = Result<T, FetchAttempt>>,
{
    let mut waits = waits.into_iter();
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        match once().await {
            Ok(got) => return (Ok(got), attempt),
            Err(FetchAttempt::Transient(e)) => match waits.next() {
                Some(wait) => {
                    // The error can quote the request's URL, a signed query included.
                    let why = strip_urls(&format!("{e:#}"));
                    let secs = wait.as_secs_f64();
                    tracing::warn!(attempt, "a fetch failed, trying again in {secs:.1}s: {why}");
                    tokio::time::sleep(wait).await;
                }
                None => return (Err(e), attempt),
            },
            Err(FetchAttempt::Final(e)) => return (Err(e), attempt),
        }
    }
}

async fn fetch_once(
    client: &reqwest::Client,
    bound: std::time::Duration,
    url: &str,
    sha256: &str,
    out: &Path,
) -> Result<(), FetchAttempt> {
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let fail = |e: anyhow::Error| FetchAttempt::Final(e);
    let response = client.get(url).send().await.map_err(|e| {
        // A connect failure covers a refusal, no answer within `bound`, and a name the
        // namespace's resolver does not answer, the rules' refusal included. A bad URL or a
        // redirect loop stays bad.
        if e.is_connect() || e.is_builder() || e.is_redirect() {
            FetchAttempt::Final(connect_failure(e, bound))
        } else {
            FetchAttempt::Transient(e.into())
        }
    })?;
    let status = response.status();
    let mut response = response.error_for_status().map_err(|e| {
        if status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            FetchAttempt::Transient(e.into())
        } else {
            FetchAttempt::Final(e.into())
        }
    })?;
    let mut file = File::create(out).map_err(|e| fail(e.into()))?;
    let mut hasher = Sha256::new();
    // A read that fails is a connection reset or a body cut off.
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| FetchAttempt::Transient(e.into()))?
    {
        hasher.update(&chunk);
        file.write_all(&chunk).map_err(|e| fail(e.into()))?;
    }
    file.sync_all().map_err(|e| fail(e.into()))?;
    let got = hex::encode(hasher.finalize());
    if got != sha256 {
        return Err(fail(anyhow::anyhow!(
            "the hash is {got}, and {sha256} was declared"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serves `body` to one HTTP request, and hands back the head of that request.
    async fn serve_once(
        body: &'static [u8],
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = conn.read(&mut buf).await.unwrap();
                assert_ne!(n, 0, "the request head ends");
                head.extend_from_slice(&buf[..n]);
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            conn.write_all(reply.as_bytes()).await.unwrap();
            conn.write_all(body).await.unwrap();
            String::from_utf8_lossy(&head).to_string()
        });
        (addr, served)
    }

    #[tokio::test]
    async fn a_web_source_fetch_sends_the_user_agent() {
        use sha2::Digest;
        let body: &'static [u8] = b"the source archive";
        let sha = hex::encode(sha2::Sha256::digest(body));
        let (addr, served) = serve_once(body).await;
        let tmp = tempfile::tempdir().unwrap();
        let storage = RemoteStorage::new(tmp.path().to_path_buf(), false)
            .await
            .unwrap();
        let url = format!("http://{addr}/pkg-1.0.tar.gz");

        let fetched = storage
            .download_web_with_verification_and_caching(&url, &sha, &OpTracker::new_root())
            .await
            .expect("the download succeeds");
        assert_eq!(std::fs::read(&fetched).unwrap(), body);

        let head = served.await.unwrap().to_ascii_lowercase();
        let agent = format!(
            "\r\nuser-agent: {}\r\n",
            crate::fetchers::user_agent().to_ascii_lowercase()
        );
        assert!(head.contains(&agent), "{agent:?} in {head}");
    }

    #[tokio::test]
    async fn a_redirect_probe_sends_the_user_agent() {
        let (addr, served) = serve_once(b"").await;
        source_hosts_admitting(&[format!("http://{addr}/one")], |_| true, PROBE_BUDGET).await;
        let head = served.await.unwrap().to_ascii_lowercase();
        let agent = format!(
            "\r\nuser-agent: {}\r\n",
            crate::fetchers::user_agent().to_ascii_lowercase()
        );
        assert!(head.contains(&agent), "{agent:?} in {head}");
    }

    #[test]
    fn a_gs_object_becomes_a_url_on_the_cloud_storage_host() {
        use crate::fetchers::FetchUrl as _;
        let url = gcs_object_url("minimal-staging-archives", "a/b/zsh-5.9.2.tar.xz").unwrap();
        assert_eq!(
            url,
            "https://storage.googleapis.com/minimal-staging-archives/a/b/zsh-5.9.2.tar.xz"
        );
        assert_eq!(
            ReqwestUrl::try_from(url.as_str()).unwrap().filename(),
            GcsUrl {
                bucket: String::new(),
                object: "a/b/zsh-5.9.2.tar.xz".to_string(),
            }
            .filename()
        );
        assert_eq!(
            gcs_object_url("b", "/with space/100%.tar").unwrap(),
            "https://storage.googleapis.com/b/with%20space/100%25.tar"
        );
    }

    #[test]
    fn strip_urls_strips_each_url_in_a_text() {
        assert_eq!(
            strip_urls(
                "error sending request for url \
                 (https://user:secret@downloads.example.org/a.tar.gz?token=t0k#f): \
                 could not connect to downloads.example.org:443: refused"
            ),
            "error sending request for url \
             (https://downloads.example.org/a.tar.gz): \
             could not connect to downloads.example.org:443: refused"
        );
        assert_eq!(strip_urls("no scheme ://here"), "no scheme ://here");
        assert_eq!(strip_urls("bad http://user:pw@[::1 end"), "bad <url> end");
        // Parentheses and quotes inside a URL, as the url crate leaves them unencoded.
        assert_eq!(
            strip_urls(
                "error sending request for url \
                 (https://host.example/a(b).tar.gz?X-Goog-Signature=s1g): refused"
            ),
            "error sending request for url (https://host.example/a(b).tar.gz): refused"
        );
        assert_eq!(
            strip_urls("for url (https://u:p)w@host.example/x?t=1)"),
            "for url (https://host.example/x)"
        );
        assert_eq!(
            strip_urls("fetching 'https://host.example/it's?token=t0k' failed"),
            "fetching 'https://host.example/it's' failed"
        );
        assert_eq!(
            strip_urls("see https://host.example/a)b?token=t0k, then"),
            "see https://host.example/a)b then"
        );
        // A character of more than one byte just before the scheme.
        assert_eq!(
            strip_urls("\u{a0}https://u:p@example.org/a?t=1 \u{2192}https://example.org/b#f"),
            "\u{a0}https://example.org/a \u{2192}https://example.org/b"
        );
        assert_eq!(
            stripped_url("http://u:p@example.org/x?y=1").as_deref(),
            Some("http://example.org/x")
        );
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;

    /// A loopback address that refuses every connection while the returned socket lives. The
    /// socket holds the port bound and never listens. A port probed free and then released could
    /// be taken by a process that accepts the connection.
    fn refusing_addr() -> (tokio::net::TcpSocket, std::net::SocketAddr) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket
            .bind((std::net::Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();
        let addr = socket.local_addr().unwrap();
        (socket, addr)
    }

    const SHA: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    #[tokio::test]
    async fn a_failed_connect_names_the_host() {
        let (_closed, addr) = refusing_addr();
        let tmp = tempfile::tempdir().unwrap();
        let storage = storage_waiting(tmp.path(), NO_WAITS).await;

        let e = storage
            .download_web_with_verification_and_caching(
                &format!("http://{addr}/pkg.tar.gz"),
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("the port is closed");
        let text = e.to_string();
        assert!(
            text.starts_with(&format!("could not connect to {addr}: ")),
            "{text}"
        );
    }

    /// Answers each of `locations` in turn with a redirect to it, or a 200 for an empty one.
    /// Returns its port and the count of connections it took.
    async fn redirecting_server(
        locations: Vec<String>,
    ) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let taken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = taken.clone();
        tokio::spawn(async move {
            for location in locations {
                let (mut stream, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await.unwrap();
                let response = if location.is_empty() {
                    "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_string()
                } else {
                    format!(
                        "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\n\
                         connection: close\r\n\r\n"
                    )
                };
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        (port, taken)
    }

    #[tokio::test]
    async fn source_redirect_hosts_join_the_build_box_egress() {
        let (port, taken) = redirecting_server(vec![String::new()]).await;
        let (first, _) = redirecting_server(vec![format!("http://localhost:{port}/two")]).await;
        let hosts = source_hosts_admitting(
            &[format!("http://127.0.0.1:{first}/one")],
            |_| true,
            PROBE_BUDGET,
        )
        .await;
        assert_eq!(
            hosts.into_iter().collect::<Vec<_>>(),
            ["127.0.0.1", "localhost"]
        );
        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_slow_source_never_costs_another_its_declared_host() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                held.push(stream);
            }
        });
        let (port, _) = redirecting_server(vec![String::new()]).await;
        let mut sources: Vec<String> = (0..4)
            .map(|at| format!("http://127.0.0.1:{silent_port}/{at}"))
            .collect();
        sources.push(format!("http://localhost:{port}/last"));
        let started = std::time::Instant::now();
        let hosts =
            source_hosts_admitting(&sources, |_| true, std::time::Duration::from_millis(300)).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(
            hosts.into_iter().collect::<Vec<_>>(),
            ["127.0.0.1", "localhost"]
        );
    }

    #[tokio::test]
    async fn a_declared_source_off_the_public_internet_adds_no_host() {
        let (port, taken) = redirecting_server(vec![String::new()]).await;
        let hosts = source_hosts(&[format!("http://127.0.0.1:{port}/one")]).await;
        assert!(hosts.is_empty(), "{hosts:?}");
        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 0);
        let hosts = source_hosts(&[format!("http://localhost:{port}/one")]).await;
        assert!(hosts.is_empty(), "{hosts:?}");
        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_redirect_off_the_public_internet_adds_no_host() {
        fn only_127_0_0_1(ip: std::net::IpAddr) -> bool {
            ip == std::net::IpAddr::from([127, 0, 0, 1])
        }
        let (port, taken) = redirecting_server(vec![String::new()]).await;
        let location = format!("http://127.0.0.2:{port}/two");
        let (first, _) = redirecting_server(vec![location.clone()]).await;
        let hosts = source_hosts_admitting(
            &[format!("http://127.0.0.1:{first}/one")],
            only_127_0_0_1,
            PROBE_BUDGET,
        )
        .await;
        assert_eq!(hosts.into_iter().collect::<Vec<_>>(), ["127.0.0.1"]);
        assert_eq!(
            taken.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{location} was probed"
        );
        let localhost = reqwest::Url::parse(&format!("http://localhost:{port}/two")).unwrap();
        assert!(
            redirect_addresses(&localhost, is_public_address)
                .await
                .is_none()
        );

        let (first, _) = redirecting_server(vec!["file:///etc/passwd".to_string()]).await;
        let hosts = source_hosts_admitting(
            &[format!("http://127.0.0.1:{first}/one")],
            |_| true,
            PROBE_BUDGET,
        )
        .await;
        assert_eq!(hosts.into_iter().collect::<Vec<_>>(), ["127.0.0.1"]);
    }

    #[test]
    fn only_a_public_address_is_public() {
        for public in [
            "93.184.215.14",
            "8.8.8.8",
            "2606:2800:21f:cb07::1",
            "2001:4860:4860::8888",
            "2a00:1450:4001:80b::200e",
            // 6to4 of a public IPv4 address.
            "2002:808:808::1",
            // The ranges in 2001::/23 the registry marks globally reachable.
            "2001:1::1",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:3f::1",
            // Just outside 3fff::/20.
            "3fff:1000::1",
        ] {
            assert!(is_public_address(public.parse().unwrap()), "{public}");
        }
        for internal in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "240.0.0.1",
            "192.0.0.8",
            "198.18.0.1",
            "198.19.255.255",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            // Discard only, 100::/64.
            "100::1",
            // 2001::/23 outside its globally reachable ranges: Teredo,
            // benchmarking, the rest of 2001:1::/32 and the unassigned rest.
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:1::4",
            "2001:2::1",
            "2001:2:0:ffff::1",
            "2001:4::1",
            "2001:10::1",
            "2001:1ff::1",
            "2001:db8::1",
            // 6to4 of a non-public IPv4 address.
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::1",
            "2002:c0a8:101::1",
            "3fff::1",
            "3fff:fff::1",
            "5f00::1",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "ff0e::1",
        ] {
            assert!(!is_public_address(internal.parse().unwrap()), "{internal}");
        }
    }

    #[tokio::test]
    async fn a_failed_build_box_fetch_names_the_host() {
        let (_closed, addr) = refusing_addr();
        let tmp = tempfile::tempdir().unwrap();

        let e = fetch_to_file(
            &format!("http://{addr}/pkg.tar.gz"),
            SHA,
            &tmp.path().join("fetched"),
        )
        .await
        .expect_err("the port is closed");
        let text = e.to_string();
        assert!(
            text.starts_with(&format!("could not connect to {addr}: ")),
            "{text}"
        );
    }

    /// Answers its `n`th connection with `replies[n]`, or the last reply once they run out.
    /// Returns its address and the count of connections it took.
    pub(super) async fn scripted_server(
        replies: Vec<Vec<u8>>,
    ) -> (
        std::net::SocketAddr,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let taken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = taken.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let n = counter.fetch_add(1, Ordering::SeqCst);
                let reply = replies[n.min(replies.len() - 1)].clone();
                let mut request = [0u8; 2048];
                let served = async {
                    if stream.read(&mut request).await? == 0 {
                        return Ok(());
                    }
                    stream.write_all(&reply).await?;
                    stream.shutdown().await
                };
                // A client that hangs up first ends its connection early. The
                // tests check the count of connections taken, not this.
                if let Err(e) = served.await {
                    eprintln!("a scripted connection ended early: {e}");
                }
            }
        });
        (addr, taken)
    }

    /// The head declares `length` bytes of body, which may differ from `body`.
    pub(super) fn reply(status: &str, length: usize, body: &[u8]) -> Vec<u8> {
        let mut reply =
            format!("HTTP/1.1 {status}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n")
                .into_bytes();
        reply.extend_from_slice(body);
        reply
    }

    fn sha256_hex(body: &[u8]) -> String {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(body))
    }

    #[tokio::test]
    async fn a_transient_fetch_failure_is_retried_until_it_succeeds() {
        let body = b"the source".to_vec();
        let (addr, taken) = scripted_server(vec![
            reply("503 Service Unavailable", 0, b""),
            reply("200 OK", body.len(), &body[..3]),
            reply("200 OK", body.len(), &body),
        ])
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("fetched");
        let client = fetch_client(CONNECT_TIMEOUT).unwrap();
        let url = format!("http://{addr}/pkg.tar.gz");
        let sha = sha256_hex(&body);

        retrying_transient(3, std::time::Duration::from_millis(10), || {
            fetch_once(&client, CONNECT_TIMEOUT, &url, &sha, &out)
        })
        .await
        .expect("the third attempt succeeds");

        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(std::fs::read(&out).unwrap(), body);
    }

    #[tokio::test]
    async fn a_persistent_server_error_gives_up_after_the_retries() {
        let (addr, taken) = scripted_server(vec![
            reply("500 Internal Server Error", 0, b""),
            reply("502 Bad Gateway", 0, b""),
            reply("429 Too Many Requests", 0, b""),
            reply("503 Service Unavailable", 0, b""),
        ])
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("fetched");
        let client = fetch_client(CONNECT_TIMEOUT).unwrap();
        let url = format!("http://{addr}/pkg.tar.gz");

        let e = retrying_transient(3, std::time::Duration::from_millis(10), || {
            fetch_once(&client, CONNECT_TIMEOUT, &url, SHA, &out)
        })
        .await
        .expect_err("every attempt fails");

        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 4);
        assert!(e.to_string().contains("503 Service Unavailable"), "{e}");
    }

    #[tokio::test]
    async fn a_client_error_or_a_hash_mismatch_is_not_retried() {
        let backoff = std::time::Duration::from_secs(30);
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("fetched");
        let client = fetch_client(CONNECT_TIMEOUT).unwrap();
        for (status, body) in [("404 Not Found", &b""[..]), ("200 OK", &b"other bytes"[..])] {
            let (addr, taken) = scripted_server(vec![reply(status, body.len(), body)]).await;
            let url = format!("http://{addr}/pkg.tar.gz");
            let started = std::time::Instant::now();

            retrying_transient(3, backoff, || {
                fetch_once(&client, CONNECT_TIMEOUT, &url, SHA, &out)
            })
            .await
            .expect_err("the attempt fails");

            assert_eq!(
                taken.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{status}"
            );
            assert!(started.elapsed() < backoff, "{status}");
        }
    }

    #[tokio::test]
    async fn a_refused_connect_is_not_retried() {
        let (_closed, addr) = refusing_addr();
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("fetched");
        let client = fetch_client(CONNECT_TIMEOUT).unwrap();
        let url = format!("http://{addr}/pkg.tar.gz");
        let backoff = std::time::Duration::from_secs(30);
        let attempts = std::sync::atomic::AtomicU32::new(0);

        let started = std::time::Instant::now();
        let e = retrying_transient(3, backoff, || {
            attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            fetch_once(&client, CONNECT_TIMEOUT, &url, SHA, &out)
        })
        .await
        .expect_err("the port is closed");

        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(started.elapsed() < backoff);
        assert!(
            e.to_string()
                .starts_with(&format!("could not connect to {addr}: ")),
            "{e}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unanswered_connect_is_not_retried() {
        let (addr, _held, _listener) = dropping_port().await;
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("fetched");
        let bound = std::time::Duration::from_millis(300);
        let client = fetch_client(bound).unwrap();
        let url = format!("http://{addr}/pkg.tar.gz");
        let backoff = std::time::Duration::from_secs(30);
        let attempts = std::sync::atomic::AtomicU32::new(0);

        let started = std::time::Instant::now();
        let e = retrying_transient(3, backoff, || {
            attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            fetch_once(&client, bound, &url, SHA, &out)
        })
        .await
        .expect_err("the address drops every packet");
        let took = started.elapsed();

        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(took < bound * 2, "took {took:?}");
        assert_eq!(
            e.to_string(),
            format!("could not connect to {addr}: no answer after 300ms")
        );
    }

    /// Waits of nothing, so four attempts take no longer than one each.
    const NO_WAITS: &[std::time::Duration] = &[std::time::Duration::ZERO; 3];

    /// Waits longer than any test here takes, so a test that retried would be seen to.
    const LONG_WAITS: &[std::time::Duration] = &[std::time::Duration::from_secs(30); 3];

    /// A [`RemoteStorage`] caching under `dir` that waits `waits` between attempts.
    async fn storage_waiting(dir: &Path, waits: &'static [std::time::Duration]) -> RemoteStorage {
        RemoteStorage {
            retry_waits: waits,
            ..RemoteStorage::new(dir.to_path_buf(), false).await.unwrap()
        }
    }

    /// A [`RemoteStorage`] that reads buckets from `addr`, anonymously, and waits `waits`
    /// between attempts.
    async fn gcs_storage_at(
        addr: std::net::SocketAddr,
        dir: &Path,
        waits: &'static [std::time::Duration],
    ) -> RemoteStorage {
        RemoteStorage {
            client: Storage::builder()
                .with_endpoint(format!("http://{addr}"))
                .with_credentials(google_cloud_auth::credentials::anonymous::Builder::new().build())
                .build()
                .await
                .unwrap(),
            cache: file_cache::FileCache::new_with_offline(dir.to_path_buf(), false).unwrap(),
            retry_waits: waits,
            read_timeout: FETCH_READ_TIMEOUT,
        }
    }

    #[tokio::test]
    async fn a_gs_source_fails_when_no_answer_comes() {
        let silent = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = silent.local_addr().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let storage = gcs_storage_at(addr, tmp.path(), NO_WAITS).await;

        let bound = std::time::Duration::from_millis(200);
        let e = storage
            .download_gcs_within(
                bound,
                "bucket".to_string(),
                "pkg.tar.gz",
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("no answer comes");
        assert_eq!(
            e.to_string(),
            "could not connect to storage.googleapis.com:443: no answer after 200ms"
        );
    }

    #[tokio::test]
    async fn only_the_bounds_timeout_reads_as_no_answer() {
        let bound = std::time::Duration::from_millis(200);
        let elapsed = tokio::time::timeout(std::time::Duration::ZERO, std::future::pending::<()>())
            .await
            .expect_err("the future never completes");

        let ours = gcs_failure(google_cloud_storage::Error::timeout(elapsed), bound);
        assert_eq!(
            ours.to_string(),
            "could not connect to storage.googleapis.com:443: no answer after 200ms"
        );

        let clients = google_cloud_storage::Error::timeout("the client's own deadline");
        let text = clients.to_string();
        assert_eq!(gcs_failure(clients, bound).to_string(), text);
    }

    #[tokio::test]
    async fn a_gs_source_that_never_answers_fails_after_four_attempts() {
        let silent = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = silent.local_addr().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let storage = gcs_storage_at(addr, tmp.path(), NO_WAITS).await;
        let bound = std::time::Duration::from_millis(200);

        let started = std::time::Instant::now();
        let e = storage
            .download_gcs_retrying(
                bound,
                "bucket".to_string(),
                "pkg.tar.gz",
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("no answer comes");

        assert_eq!(
            e.to_string(),
            "could not connect to storage.googleapis.com:443: no answer after 200ms (4 attempts)"
        );
        assert!(started.elapsed() >= bound * 4, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_gs_object_the_bucket_does_not_have_is_asked_for_once() {
        let (addr, taken) = scripted_server(vec![reply("404 Not Found", 0, b"")]).await;
        let tmp = tempfile::tempdir().unwrap();
        let storage = gcs_storage_at(addr, tmp.path(), LONG_WAITS).await;

        let e = storage
            .download_with_verification_and_caching(
                "bucket".to_string(),
                "pkg.tar.gz",
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("the object is missing");

        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!e.to_string().ends_with("attempts)"), "{e:#}");
    }

    #[tokio::test]
    async fn a_gs_source_whose_host_refuses_is_tried_once() {
        let (_closed, addr) = refusing_addr();
        let tmp = tempfile::tempdir().unwrap();
        let storage = gcs_storage_at(addr, tmp.path(), LONG_WAITS).await;

        let started = std::time::Instant::now();
        let e = storage
            .download_with_verification_and_caching(
                "bucket".to_string(),
                "pkg.tar.gz",
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("the port is closed");

        // The storage client's own retries would take until the bound, 15 s, to end.
        assert!(
            started.elapsed() < CONNECT_TIMEOUT,
            "{:?}",
            started.elapsed()
        );
        let text = e.to_string();
        assert!(
            text.starts_with(&format!("could not connect to {addr}: "))
                && !text.ends_with("attempts)"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_gs_source_that_keeps_failing_is_asked_once_per_attempt() {
        let (addr, taken) = scripted_server(vec![reply("503 Service Unavailable", 0, b"")]).await;
        let tmp = tempfile::tempdir().unwrap();
        let storage = gcs_storage_at(addr, tmp.path(), NO_WAITS).await;

        let e = storage
            .download_with_verification_and_caching(
                "bucket".to_string(),
                "pkg.tar.gz",
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("every attempt answers 503");

        // The storage client's own retries would ask again within each attempt.
        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 4);
        assert!(e.to_string().ends_with(" (4 attempts)"), "{e:#}");
    }

    #[tokio::test]
    async fn a_source_that_fails_for_a_while_is_fetched_on_a_later_attempt() {
        let body = b"the source".to_vec();
        let (addr, taken) = scripted_server(vec![
            reply("503 Service Unavailable", 0, b""),
            // The body is cut off after three bytes.
            reply("200 OK", body.len(), &body[..3]),
            reply("200 OK", body.len(), &body),
        ])
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let storage = storage_waiting(tmp.path(), NO_WAITS).await;
        let op = OpTracker::new_root();

        let fetched = storage
            .download_web_with_verification_and_caching(
                &format!("http://{addr}/pkg.tar.gz"),
                &sha256_hex(&body),
                &op,
            )
            .await
            .expect("the third attempt succeeds");

        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(std::fs::read(&fetched).unwrap(), body);
        // The cut-off attempt's three bytes do not count.
        let length = body.len() as u64;
        assert_eq!(
            op.snapshot()[0].progress,
            Some(ot::Progress {
                pos: length,
                len: Some(length),
            })
        );
        let beside: Vec<_> = std::fs::read_dir(fetched.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            beside,
            [fetched.file_name().unwrap()],
            "the cut-off attempt left a file"
        );
    }

    #[tokio::test]
    async fn a_source_that_keeps_failing_reports_the_last_error() {
        let (addr, taken) = scripted_server(vec![
            reply("500 Internal Server Error", 0, b""),
            reply("502 Bad Gateway", 0, b""),
            reply("429 Too Many Requests", 0, b""),
            reply("503 Service Unavailable", 0, b""),
        ])
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let storage = storage_waiting(tmp.path(), NO_WAITS).await;

        let e = storage
            .download_web_with_verification_and_caching(
                &format!("http://{addr}/pkg.tar.gz"),
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("every attempt fails");

        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 4);
        let text = e.to_string();
        assert!(
            text.contains("503 Service Unavailable") && text.ends_with(" (4 attempts)"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_missing_source_or_a_hash_mismatch_is_fetched_once() {
        for (status, body) in [
            ("404 Not Found", &b""[..]),
            ("403 Forbidden", &b""[..]),
            ("200 OK", &b"other bytes"[..]),
        ] {
            let (addr, taken) = scripted_server(vec![reply(status, body.len(), body)]).await;
            let tmp = tempfile::tempdir().unwrap();
            let storage = storage_waiting(tmp.path(), LONG_WAITS).await;

            let e = storage
                .download_web_with_verification_and_caching(
                    &format!("http://{addr}/pkg.tar.gz"),
                    SHA,
                    &OpTracker::new_root(),
                )
                .await
                .expect_err("the attempt fails");

            assert_eq!(
                taken.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "{status}"
            );
            assert!(!e.to_string().ends_with("attempts)"), "{status}: {e:#}");
        }
    }

    #[tokio::test]
    async fn a_hash_mismatch_after_a_503_keeps_its_type() {
        let (addr, taken) = scripted_server(vec![
            reply("503 Service Unavailable", 0, b""),
            reply("200 OK", 11, b"other bytes"),
        ])
        .await;
        let tmp = tempfile::tempdir().unwrap();
        let storage = storage_waiting(tmp.path(), NO_WAITS).await;

        let e = storage
            .download_web_with_verification_and_caching(
                &format!("http://{addr}/pkg.tar.gz"),
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("the second attempt's bytes do not match");

        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(
            matches!(
                e.downcast_ref::<file_cache::FileCacheError>(),
                Some(file_cache::FileCacheError::HashMismatch { .. })
            ),
            "{e:#}"
        );
    }

    /// The storage client turns a failed connect into this error kind (`map_send_error`), and
    /// its own policy retries that kind. A certificate failure is one, and recurs every attempt.
    #[test]
    fn a_gs_certificate_failure_is_not_retried() {
        let connect = |text: &str| {
            google_cloud_storage::Error::connect(std::io::Error::other(text.to_string()))
        };
        let cert = connect("invalid peer certificate: UnknownIssuer");
        assert!(cert.is_transient_and_before_rpc());
        assert!(!source_transient(&anyhow::Error::from(cert)));
        assert!(source_transient(&anyhow::Error::from(connect(
            "connection reset by peer"
        ))));
    }

    #[tokio::test]
    async fn a_refused_connect_is_tried_once() {
        let (_closed, addr) = refusing_addr();
        let tmp = tempfile::tempdir().unwrap();
        let storage = storage_waiting(tmp.path(), LONG_WAITS).await;

        let started = std::time::Instant::now();
        let e = storage
            .download_web_with_verification_and_caching(
                &format!("http://{addr}/pkg.tar.gz"),
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("the port is closed");

        assert!(started.elapsed() < LONG_WAITS[0], "{:?}", started.elapsed());
        let text = e.to_string();
        assert!(
            text.starts_with(&format!("could not connect to {addr}: "))
                && !text.ends_with("attempts)"),
            "{text}"
        );
    }

    /// The texts are those the standard library gives a failed `getaddrinfo`, so each platform's
    /// is checked on every platform without a lookup, whose answer depends on the machine.
    #[test]
    fn only_a_name_that_does_not_exist_is_settled() {
        let lookup = |text: &str| {
            std::io::Error::other(format!("failed to lookup address information: {text}"))
        };
        for text in NO_SUCH_NAME.iter().copied() {
            assert!(no_such_name(&lookup(text)), "{text}");
        }
        // `EAI_AGAIN` from glibc, musl and macOS: a lookup that failed for the moment.
        for text in [
            "Temporary failure in name resolution",
            "Try again",
            "temporary failure in name resolution",
        ] {
            assert!(!no_such_name(&lookup(text)), "{text}");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_web_source_that_never_answers_fails_after_four_attempts() {
        let (addr, _held, _listener) = dropping_port().await;
        let tmp = tempfile::tempdir().unwrap();
        let storage = storage_waiting(tmp.path(), NO_WAITS).await;
        let bound = std::time::Duration::from_millis(200);

        let started = std::time::Instant::now();
        let e = storage
            .download_web_retrying(
                bound,
                &format!("http://{addr}/pkg.tar.gz"),
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("the address drops every packet");

        assert_eq!(
            e.to_string(),
            format!("could not connect to {addr}: no answer after 200ms (4 attempts)")
        );
        assert!(started.elapsed() >= bound * 4, "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_web_source_that_accepts_and_stays_silent_fails_after_four_attempts() {
        let silent = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = silent.local_addr().unwrap();
        let taken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = taken.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(stream);
            }
        });
        let tmp = tempfile::tempdir().unwrap();
        let read_timeout = std::time::Duration::from_millis(200);
        let storage = RemoteStorage {
            read_timeout,
            ..storage_waiting(tmp.path(), NO_WAITS).await
        };

        let started = std::time::Instant::now();
        let e = storage
            .download_web_with_verification_and_caching(
                &format!("http://{addr}/pkg.tar.gz"),
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("the server never answers");
        let took = started.elapsed();

        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 4);
        assert!(e.to_string().ends_with(" (4 attempts)"), "{e:#}");
        assert!(took >= read_timeout * 4, "took {took:?}");
        assert!(took < std::time::Duration::from_secs(10), "took {took:?}");
    }

    #[tokio::test]
    async fn an_offline_miss_is_not_retried() {
        let (addr, taken) = scripted_server(vec![reply("200 OK", 0, b"")]).await;
        let tmp = tempfile::tempdir().unwrap();
        let storage = RemoteStorage {
            retry_waits: LONG_WAITS,
            ..RemoteStorage::new_with_offline(tmp.path().to_path_buf(), false, true)
                .await
                .unwrap()
        };

        let e = storage
            .download_web_with_verification_and_caching(
                &format!("http://{addr}/pkg.tar.gz"),
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("the cache is offline and empty");

        assert!(
            matches!(
                e.downcast_ref::<file_cache::FileCacheError>(),
                Some(file_cache::FileCacheError::OfflineCacheMiss { .. })
            ),
            "{e:#}"
        );
        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// A loopback port whose accept queue is full, so the kernel drops every new SYN to it.
    #[cfg(target_os = "linux")]
    pub(super) async fn dropping_port() -> (
        std::net::SocketAddr,
        Vec<tokio::net::TcpStream>,
        tokio::net::TcpListener,
    ) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket
            .bind((std::net::Ipv4Addr::LOCALHOST, 0).into())
            .unwrap();
        let listener = socket.listen(0).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut held = Vec::new();
        loop {
            let attempt = tokio::time::timeout(
                std::time::Duration::from_millis(300),
                tokio::net::TcpStream::connect(addr),
            )
            .await;
            match attempt {
                Ok(Ok(stream)) => held.push(stream),
                _ => break,
            }
            assert!(held.len() < 64, "the accept queue never filled");
        }
        (addr, held, listener)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_unplaced_connect_to_a_dropping_address_times_out() {
        let (addr, _held, _listener) = dropping_port().await;
        let tmp = tempfile::tempdir().unwrap();
        let storage = RemoteStorage::new(tmp.path().to_path_buf(), false)
            .await
            .unwrap();
        let bound = std::time::Duration::from_millis(300);

        let started = std::time::Instant::now();
        let e = storage
            .download_web_within(
                bound,
                &format!("http://{addr}/pkg.tar.gz"),
                SHA,
                &OpTracker::new_root(),
            )
            .await
            .expect_err("the address drops every packet");
        let took = started.elapsed();

        assert_eq!(
            e.to_string(),
            format!("could not connect to {addr}: no answer after 300ms")
        );
        assert!(took < bound * 2, "took {took:?}");
    }
}

#[cfg(test)]
mod span_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};

    #[derive(Default)]
    struct Fields(Arc<Mutex<Vec<String>>>);

    struct Collect<'a>(&'a str, &'a mut Vec<String>);

    impl Visit for Collect<'_> {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.1
                .push(format!("{}.{}={:?}", self.0, field.name(), value));
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            self.1
                .push(format!("{}.{}={}", self.0, field.name(), value));
        }
    }

    impl tracing::Subscriber for Fields {
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, span: &Attributes<'_>) -> Id {
            let mut seen = self.0.lock().unwrap();
            span.record(&mut Collect(span.metadata().name(), &mut seen));
            Id::from_u64(seen.len() as u64 + 1)
        }
        fn record(&self, _: &Id, values: &Record<'_>) {
            values.record(&mut Collect("record", &mut self.0.lock().unwrap()));
        }
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            event.record(&mut Collect("event", &mut self.0.lock().unwrap()));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    #[tokio::test]
    async fn download_web_spans_record_a_stripped_url() {
        let closed = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let url = format!(
            "https://user:hunter2@{addr}/pkg.tar.gz?X-Goog-Signature=s3cr3ttoken#fragsecret"
        );
        let shown = format!("https://{addr}/pkg.tar.gz");
        assert_eq!(stripped_url(&url).as_deref(), Some(shown.as_str()));

        let tmp = tempfile::tempdir().unwrap();
        let storage = RemoteStorage::new(tmp.path().to_path_buf(), false)
            .await
            .unwrap();
        let sha = "0".repeat(64);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let _guard =
            tracing::dispatcher::set_default(&tracing::Dispatch::new(Fields(seen.clone())));

        storage
            .download_web_with_verification_and_caching(&url, &sha, &OpTracker::new_root())
            .await
            .expect_err("the port is closed");
        let seen = seen.lock().unwrap().join("\n");
        let field = format!("download_web_with_verification_and_caching.url={shown}");
        assert!(seen.contains(&field), "{field} in {seen}");
        for secret in [
            "hunter2",
            "s3cr3ttoken",
            "X-Goog-Signature",
            "fragsecret",
            "user:",
        ] {
            assert!(!seen.contains(secret), "{secret} in {seen}");
        }
    }

    #[tokio::test]
    async fn a_retried_fetch_logs_no_signed_query() {
        use super::connect_tests::{reply, scripted_server};
        let (addr, taken) = scripted_server(vec![reply("503 Service Unavailable", 0, b"")]).await;
        let url = format!(
            "http://user:hunter2@{addr}/pkg.tar.gz?X-Goog-Signature=s3cr3ttoken#fragsecret"
        );
        let tmp = tempfile::tempdir().unwrap();
        let storage = RemoteStorage {
            retry_waits: &[std::time::Duration::ZERO],
            ..RemoteStorage::new(tmp.path().to_path_buf(), false)
                .await
                .unwrap()
        };
        let sha = "0".repeat(64);
        let seen = Arc::new(Mutex::new(Vec::new()));
        // A dispatcher of this test's own, for this thread only. Creating it rebuilds the
        // interest of every callsite, so the retry warning is seen even when a test without a
        // subscriber reached it first.
        let _guard =
            tracing::dispatcher::set_default(&tracing::Dispatch::new(Fields(seen.clone())));

        let e = storage
            .download_web_with_verification_and_caching(&url, &sha, &OpTracker::new_root())
            .await
            .expect_err("every attempt answers 503");
        assert_eq!(taken.load(std::sync::atomic::Ordering::SeqCst), 2);
        // The error itself quotes no part of the URL, which a path or a password holding a
        // parenthesis could carry past `strip_urls`.
        let returned = format!("{e:#}");
        assert!(returned.contains("503"), "{returned}");
        assert!(!returned.contains("pkg.tar.gz"), "{returned}");
        let seen = seen.lock().unwrap().join("\n");
        let warning = "event.message=a fetch failed, trying again in 0.0s: ";
        assert!(seen.contains(warning), "{warning} in {seen}");
        assert!(seen.contains("503"), "the 503 in {seen}");
        for secret in [
            "hunter2",
            "s3cr3ttoken",
            "X-Goog-Signature",
            "fragsecret",
            "user:",
        ] {
            assert!(!seen.contains(secret), "{secret} in {seen}");
        }
    }
}
