//! Abstractions over reading data from the network.

use bytes::{Bytes, BytesMut};
use futures::future::FutureExt;
use google_cloud_storage::Error as GcsError;
use google_cloud_storage::client::Storage;
use reqwest::{Client, Error as ReqwestError, Request, Response, Url as UpstreamReqwestUrl};

use std::future::Future;

/// Newtype of [reqwest::Url] to wire reqwest as a [FetchBackend].
#[derive(Clone, Debug)]
pub struct ReqwestUrl(UpstreamReqwestUrl);

impl TryFrom<String> for ReqwestUrl {
    type Error = url::ParseError;

    fn try_from(s: String) -> Result<Self, url::ParseError> {
        UpstreamReqwestUrl::parse(&s).map(ReqwestUrl)
    }
}

impl TryFrom<&str> for ReqwestUrl {
    type Error = url::ParseError;

    fn try_from(s: &str) -> Result<Self, url::ParseError> {
        UpstreamReqwestUrl::parse(s).map(ReqwestUrl)
    }
}

impl core::str::FromStr for ReqwestUrl {
    type Err = url::ParseError;

    fn from_str(s: &str) -> Result<Self, url::ParseError> {
        UpstreamReqwestUrl::parse(s).map(ReqwestUrl)
    }
}

impl From<UpstreamReqwestUrl> for ReqwestUrl {
    fn from(url: UpstreamReqwestUrl) -> Self {
        Self(url)
    }
}

impl ReqwestUrl {
    /// The host the URL names, without its scheme or port.
    pub fn host_str(&self) -> Option<&str> {
        self.0.host_str()
    }

    /// The port the URL names, when it has one.
    pub fn port(&self) -> Option<u16> {
        self.0.port()
    }
}

/// The `User-Agent` a web fetch sends, such as `minimal/0.8.0 (+https://minimal.dev)`.
///
/// Some hosts refuse a request with no agent (ftp.gnu.org answers 403). A release build names the
/// version in `MINIMAL_RELEASE_VERSION` and any other build sends `minimal (+https://minimal.dev)`.
/// The `version` crate is not used because it is rebuilt on every commit, and so would be this
/// crate and every crate that depends on it.
pub fn user_agent() -> &'static str {
    static AGENT: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| agent_for(option_env!("MINIMAL_RELEASE_VERSION")));
    &AGENT
}

/// A release version with a character outside SemVer's is left out, so the agent is always a valid
/// header value.
fn agent_for(release: Option<&str>) -> String {
    match release.map(str::trim).filter(|v| is_semver_text(v)) {
        Some(version) => format!("minimal/{version} (+https://minimal.dev)"),
        None => "minimal (+https://minimal.dev)".to_string(),
    }
}

fn is_semver_text(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
}

/// The builder of every client that fetches a web source, with [`user_agent`] set.
pub fn web_client_builder() -> reqwest::ClientBuilder {
    Client::builder().user_agent(user_agent())
}

#[cfg(test)]
mod user_agent_tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn a_release_build_names_its_version() {
        assert_eq!(
            agent_for(Some("0.8.0")),
            "minimal/0.8.0 (+https://minimal.dev)"
        );
        assert_eq!(
            agent_for(Some("0.8.0-rc.1+g1e236070")),
            "minimal/0.8.0-rc.1+g1e236070 (+https://minimal.dev)"
        );
    }

    #[test]
    fn a_build_without_a_usable_version_sends_the_bare_agent() {
        const UNUSABLE: [Option<&str>; 5] = [
            None,
            Some(""),
            Some("  "),
            Some("0.8.0\r\nx: y"),
            Some("0.8 0"),
        ];
        for release in UNUSABLE {
            assert_eq!(
                agent_for(release),
                "minimal (+https://minimal.dev)",
                "{release:?}"
            );
        }
    }

    #[test]
    fn the_agent_is_a_valid_header_value() {
        HeaderValue::from_str(user_agent()).expect("a valid header value");
        web_client_builder().build().expect("the client builds");
    }
}

/// Walks `err`'s source chain for a TLS certificate-verification failure, which rustls surfaces as
/// `"invalid peer certificate: <reason>"`. Returns the matched message, with `host` appended when
/// known, or `None` for every other error.
///
/// It matches by message so that `common` need not depend on `rustls`. The result is a
/// diagnostic that no security decision depends on, so a message match is enough.
pub fn tls_cert_cause(
    err: &(dyn std::error::Error + 'static),
    host: Option<&str>,
) -> Option<String> {
    const MARKER: &str = "invalid peer certificate";
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        let msg = e.to_string();
        if msg.contains(MARKER) {
            return Some(match host {
                Some(host) => format!("{msg} (from {host})"),
                None => msg,
            });
        }
        current = e.source();
    }
    None
}

/// The response to an RPC for some resource.
pub trait FetchResponse: std::fmt::Debug + Sized {
    type Error: std::fmt::Debug;

    fn error_for_status(self) -> Result<Self, Self::Error>;
    fn is_success(&self) -> bool;
    fn status_code(&self) -> usize;
    fn content_length(&self) -> Option<u64>;

    fn bytes(self) -> impl Future<Output = Result<Bytes, Self::Error>> + Send;

    fn chunk(&mut self) -> impl Future<Output = Result<Option<Bytes>, Self::Error>>;

    /// Returns the object's GCS generation, if the backend has one. Writers use it for
    /// compare-and-swap.
    fn generation(&self) -> Option<i64> {
        None
    }

    /// Returns a human-readable cause when `err` is a TLS certificate-verification failure, and
    /// `None` otherwise. Such a failure recurs until the trust path is fixed, so callers surface it
    /// instead of retrying it. The usual cause is a TLS-inspecting proxy re-signing traffic with a
    /// CA the client does not trust. Only backends that terminate TLS override the default.
    fn tls_cert_error(_err: &Self::Error) -> Option<String> {
        None
    }
}

impl FetchResponse for Response {
    type Error = ReqwestError;

    fn is_success(&self) -> bool {
        self.status().is_success()
    }
    fn status_code(&self) -> usize {
        self.status().as_u16() as usize
    }
    fn error_for_status(self) -> Result<Self, Self::Error> {
        Response::error_for_status(self)
    }
    fn content_length(&self) -> Option<u64> {
        self.content_length()
    }

    fn bytes(self) -> impl Future<Output = Result<Bytes, Self::Error>> {
        Response::bytes(self)
    }

    fn chunk(&mut self) -> impl Future<Output = Result<Option<Bytes>, Self::Error>> {
        Response::chunk(self)
    }

    fn tls_cert_error(err: &Self::Error) -> Option<String> {
        tls_cert_cause(err, err.url().and_then(UpstreamReqwestUrl::host_str))
    }
}

/// A URL which can be consumed by implementations of [FetchBackend].
pub trait FetchUrl: std::fmt::Debug + Clone {
    type JoinError: std::fmt::Debug;
    fn join(&self, input: &str) -> Result<Self, Self::JoinError>;

    fn filename(&self) -> String;

    /// Where the URL points, for a span or a log line: the scheme, host and port, and nothing of
    /// the user, path or query, which may carry a token. There is no default, because one could
    /// only print the whole URL.
    fn origin(&self) -> String;
}

impl FetchUrl for ReqwestUrl {
    type JoinError = url::ParseError;

    fn join(&self, input: &str) -> Result<Self, Self::JoinError> {
        UpstreamReqwestUrl::join(&self.0, input).map(ReqwestUrl)
    }
    fn origin(&self) -> String {
        // `port` is `None` for the scheme's default port, so a cache on a
        // port of its own is told apart from one on the same host's default.
        let host = self.0.host_str().unwrap_or("");
        match self.0.port() {
            Some(port) => format!("{}://{host}:{port}", self.0.scheme()),
            None => format!("{}://{host}", self.0.scheme()),
        }
    }
    fn filename(&self) -> String {
        let path = self.0.path();
        match path.rfind("/") {
            Some(idx) => path[idx + 1..].to_string(),
            None => path.to_string(),
        }
    }
}

/// An implementation that is able to make async network requests.
pub trait FetchBackend: std::fmt::Debug {
    type Url: FetchUrl;

    type Request: std::fmt::Debug;
    type Response: FetchResponse;

    fn get(
        &self,
        url: Self::Url,
    ) -> Result<Self::Request, <Self::Response as FetchResponse>::Error>;

    fn execute(
        &self,
        req: Self::Request,
    ) -> impl Future<Output = Result<Self::Response, <Self::Response as FetchResponse>::Error>>;
}

/// Wiring to allow reqwest to be used as a [FetchBackend].
impl FetchBackend for Client {
    type Url = ReqwestUrl;

    type Request = Request;
    type Response = Response;

    fn get(
        &self,
        url: Self::Url,
    ) -> Result<Self::Request, <Self::Response as FetchResponse>::Error> {
        self.get(url.0).build()
    }

    fn execute(
        &self,
        req: Self::Request,
    ) -> impl Future<Output = Result<Self::Response, <Self::Response as FetchResponse>::Error>>
    {
        self.execute(req)
    }
}

/// Newtype to wire GCS buckets as a [FetchUrl].
#[derive(Clone, Debug)]
pub struct GcsUrl {
    pub bucket: String,
    pub object: String,
}

impl FetchUrl for GcsUrl {
    type JoinError = ();

    fn origin(&self) -> String {
        // `bucket` holds the storage API's resource name,
        // `projects/_/buckets/<id>`, and a bucket's URL names the id alone.
        let id = self
            .bucket
            .strip_prefix("projects/_/buckets/")
            .unwrap_or(&self.bucket);
        format!("gs://{id}")
    }

    fn join(&self, input: &str) -> Result<Self, Self::JoinError> {
        let mut out = self.clone();
        if out.object.is_empty() {
            out.object = input.into();
            Ok(out)
        } else {
            out.object.push('/');
            out.object.push_str(input);
            Ok(out)
        }
    }
    fn filename(&self) -> String {
        let url = &self.object;
        match url.rfind("/") {
            Some(idx) => url[idx + 1..].to_string(),
            None => url.to_string(),
        }
    }
}

impl FetchResponse for Result<google_cloud_storage::read_object::ReadObjectResponse, GcsError> {
    type Error = GcsError;

    fn is_success(&self) -> bool {
        self.is_ok()
    }
    fn error_for_status(self) -> Result<Self, Self::Error> {
        match self {
            Ok(_) => Ok(self),
            Err(e) => Err(e),
        }
    }

    async fn bytes(self) -> Result<Bytes, Self::Error> {
        let mut s = self?;
        let mut buf = BytesMut::with_capacity(s.object().size as usize);

        while let Some(chunk) = s.next().await {
            buf.extend_from_slice(&chunk?[..]);
        }

        Ok(buf.into())
    }

    fn chunk(&mut self) -> impl Future<Output = Result<Option<Bytes>, Self::Error>> {
        let s = self.as_mut().unwrap();
        s.next().map(|v| match v {
            None => Ok(None),
            Some(Ok(chunk)) => Ok(Some(chunk)),
            Some(Err(e)) => Err(e),
        })
    }

    fn status_code(&self) -> usize {
        match self {
            Ok(_) => 200,
            // A transport error (DNS, connect, timeout) has no HTTP status.
            // 0 is never a success or a 404, so callers take their error path
            // and `error_for_status` returns the error itself.
            Err(e) => e.http_status_code().map_or(0, |sc| sc as usize),
        }
    }
    fn content_length(&self) -> Option<u64> {
        match self {
            Ok(s) => Some(s.object().size as u64),
            Err(_) => None,
        }
    }
    fn generation(&self) -> Option<i64> {
        match self {
            Ok(s) => Some(s.object().generation),
            Err(_) => None,
        }
    }
}

/// Wiring to allow GCS buckets to be used as a [FetchBackend].
impl FetchBackend for Storage {
    type Url = GcsUrl;

    type Request = google_cloud_storage::builder::storage::ReadObject;
    type Response = Result<google_cloud_storage::read_object::ReadObjectResponse, GcsError>;

    fn get(
        &self,
        url: Self::Url,
    ) -> Result<Self::Request, <Self::Response as FetchResponse>::Error> {
        Ok(self.read_object(url.bucket, url.object))
    }

    fn execute(
        &self,
        req: Self::Request,
    ) -> impl futures::Future<Output = Result<Self::Response, <Self::Response as FetchResponse>::Error>>
    {
        req.send().map(Ok)
    }
}

/// A [FetchUrl] over either a GCS bucket URL or a plain HTTPS URL.
#[derive(Clone, Debug)]
pub enum AnyUrl {
    Https(ReqwestUrl),
    Gcs(GcsUrl),
}

/// Join error for [AnyUrl].
#[derive(Debug)]
pub enum AnyJoinError {
    Https(url::ParseError),
    Gcs(()),
}

impl FetchUrl for AnyUrl {
    type JoinError = AnyJoinError;

    fn join(&self, input: &str) -> Result<Self, Self::JoinError> {
        match self {
            AnyUrl::Https(u) => u
                .join(input)
                .map(AnyUrl::Https)
                .map_err(AnyJoinError::Https),
            AnyUrl::Gcs(u) => u.join(input).map(AnyUrl::Gcs).map_err(AnyJoinError::Gcs),
        }
    }

    fn filename(&self) -> String {
        match self {
            AnyUrl::Https(u) => u.filename(),
            AnyUrl::Gcs(u) => u.filename(),
        }
    }

    fn origin(&self) -> String {
        match self {
            AnyUrl::Https(u) => u.origin(),
            AnyUrl::Gcs(u) => u.origin(),
        }
    }
}

/// A [FetchResponse] from either backend.
#[derive(Debug)]
pub enum AnyResponse {
    Https(Response),
    Gcs(Result<google_cloud_storage::read_object::ReadObjectResponse, GcsError>),
}

/// Error from an [AnyResponse] (or from constructing an [AnyBackend]).
#[derive(Debug)]
pub enum AnyRespError {
    Https(ReqwestError),
    Gcs(GcsError),
    /// The configured plain-HTTPS read URL could not be parsed.
    InvalidUrl(url::ParseError),
}

impl FetchResponse for AnyResponse {
    type Error = AnyRespError;

    fn error_for_status(self) -> Result<Self, Self::Error> {
        match self {
            AnyResponse::Https(r) => FetchResponse::error_for_status(r)
                .map(AnyResponse::Https)
                .map_err(AnyRespError::Https),
            AnyResponse::Gcs(r) => FetchResponse::error_for_status(r)
                .map(AnyResponse::Gcs)
                .map_err(AnyRespError::Gcs),
        }
    }

    fn is_success(&self) -> bool {
        match self {
            AnyResponse::Https(r) => FetchResponse::is_success(r),
            AnyResponse::Gcs(r) => FetchResponse::is_success(r),
        }
    }

    fn status_code(&self) -> usize {
        match self {
            AnyResponse::Https(r) => FetchResponse::status_code(r),
            AnyResponse::Gcs(r) => FetchResponse::status_code(r),
        }
    }

    fn content_length(&self) -> Option<u64> {
        match self {
            AnyResponse::Https(r) => FetchResponse::content_length(r),
            AnyResponse::Gcs(r) => FetchResponse::content_length(r),
        }
    }

    async fn bytes(self) -> Result<Bytes, Self::Error> {
        match self {
            AnyResponse::Https(r) => FetchResponse::bytes(r).await.map_err(AnyRespError::Https),
            AnyResponse::Gcs(r) => FetchResponse::bytes(r).await.map_err(AnyRespError::Gcs),
        }
    }

    async fn chunk(&mut self) -> Result<Option<Bytes>, Self::Error> {
        match self {
            AnyResponse::Https(r) => FetchResponse::chunk(r).await.map_err(AnyRespError::Https),
            AnyResponse::Gcs(r) => FetchResponse::chunk(r).await.map_err(AnyRespError::Gcs),
        }
    }

    fn generation(&self) -> Option<i64> {
        match self {
            AnyResponse::Https(r) => FetchResponse::generation(r),
            AnyResponse::Gcs(r) => FetchResponse::generation(r),
        }
    }

    fn tls_cert_error(err: &Self::Error) -> Option<String> {
        match err {
            AnyRespError::Https(e) => <Response as FetchResponse>::tls_cert_error(e),
            AnyRespError::Gcs(_) | AnyRespError::InvalidUrl(_) => None,
        }
    }
}

/// A request for either backend. The variants are boxed to keep the enum small
/// (clippy::large_enum_variant).
#[derive(Debug)]
pub enum AnyRequest {
    Https(Box<Request>),
    Gcs(Box<google_cloud_storage::builder::storage::ReadObject>),
}

/// A [FetchBackend] that is either the GCS client or a reqwest HTTPS client, selected at
/// construction. The remote cache's reader is chosen at runtime from config, a GCS bucket or a
/// plain HTTPS mirror, and this enum keeps a backend type parameter out of every consumer of
/// `RemoteCache`. The `Storage` handle is boxed because it is far larger than a `Client`.
/// Writers use `Storage` directly, because compare-and-swap needs GCS object generations, which
/// plain HTTPS does not have.
#[derive(Clone, Debug)]
pub enum AnyBackend {
    Https(Client),
    Gcs(Box<Storage>),
}

impl FetchBackend for AnyBackend {
    type Url = AnyUrl;
    type Request = AnyRequest;
    type Response = AnyResponse;

    fn get(
        &self,
        url: Self::Url,
    ) -> Result<Self::Request, <Self::Response as FetchResponse>::Error> {
        match (self, url) {
            (AnyBackend::Https(c), AnyUrl::Https(u)) => FetchBackend::get(c, u)
                .map(|r| AnyRequest::Https(Box::new(r)))
                .map_err(AnyRespError::Https),
            (AnyBackend::Gcs(s), AnyUrl::Gcs(u)) => FetchBackend::get(&**s, u)
                .map(|r| AnyRequest::Gcs(Box::new(r)))
                .map_err(AnyRespError::Gcs),
            // A RemoteCache always pairs a backend with a matching url, so a mismatch is a
            // construction bug.
            _ => unreachable!("AnyBackend: url does not match backend variant"),
        }
    }

    async fn execute(
        &self,
        req: Self::Request,
    ) -> Result<Self::Response, <Self::Response as FetchResponse>::Error> {
        match (self, req) {
            (AnyBackend::Https(c), AnyRequest::Https(r)) => FetchBackend::execute(c, *r)
                .await
                .map(AnyResponse::Https)
                .map_err(AnyRespError::Https),
            (AnyBackend::Gcs(s), AnyRequest::Gcs(r)) => FetchBackend::execute(&**s, *r)
                .await
                .map(AnyResponse::Gcs)
                .map_err(AnyRespError::Gcs),
            _ => unreachable!("AnyBackend: request does not match backend variant"),
        }
    }
}

#[cfg(test)]
mod any_backend_tests {
    use super::*;

    fn https(base: &str) -> AnyUrl {
        AnyUrl::Https(ReqwestUrl::try_from(base).unwrap())
    }
    fn gcs(object: &str) -> AnyUrl {
        AnyUrl::Gcs(GcsUrl {
            bucket: "projects/_/buckets/b".into(),
            object: object.into(),
        })
    }

    #[test]
    fn origin_keeps_scheme_host_and_port_and_drops_user_path_and_query() {
        let url = "https://user:pw@cache.example.com/pkgs/a.tar?token=s3cr3t#frag";
        assert_eq!(https(url).origin(), "https://cache.example.com");
        let url = "http://cache.example.com:8443/pkgs/a.tar?token=s3cr3t";
        assert_eq!(https(url).origin(), "http://cache.example.com:8443");
        assert_eq!(
            https("https://cache.example.com:443/x").origin(),
            "https://cache.example.com"
        );
        assert_eq!(gcs("pkgs/a.tar").origin(), "gs://b");
        let bare = AnyUrl::Gcs(GcsUrl {
            bucket: "b".into(),
            object: "pkgs/a.tar".into(),
        });
        assert_eq!(bare.origin(), "gs://b");
    }

    #[test]
    fn any_url_https_join_appends_segment() {
        let joined = https("https://cache.example.com/")
            .join("index.shisha")
            .unwrap();
        match &joined {
            AnyUrl::Https(u) => assert_eq!(u.0.as_str(), "https://cache.example.com/index.shisha"),
            other => panic!("expected Https, got {other:?}"),
        }
        assert_eq!(joined.filename(), "index.shisha");
    }

    #[test]
    fn any_url_https_join_requires_trailing_slash() {
        // Without a trailing slash on the base, Url::join replaces the last path segment, so a
        // mirror base URL must end in `/`.
        let no_slash = https("https://cache.example.com/prefix")
            .join("a.zst")
            .unwrap();
        match &no_slash {
            AnyUrl::Https(u) => assert_eq!(u.0.as_str(), "https://cache.example.com/a.zst"),
            other => panic!("expected Https, got {other:?}"),
        }
        let with_slash = https("https://cache.example.com/prefix/")
            .join("a.zst")
            .unwrap();
        match &with_slash {
            AnyUrl::Https(u) => assert_eq!(u.0.as_str(), "https://cache.example.com/prefix/a.zst"),
            other => panic!("expected Https, got {other:?}"),
        }
    }

    #[test]
    fn any_url_gcs_join_and_filename() {
        let joined = gcs("").join("abc.zst").unwrap();
        match &joined {
            AnyUrl::Gcs(u) => assert_eq!(u.object, "abc.zst"),
            other => panic!("expected Gcs, got {other:?}"),
        }
        assert_eq!(joined.filename(), "abc.zst");
        assert_eq!(gcs("dir").join("file.zst").unwrap().filename(), "file.zst");
    }

    #[test]
    fn any_backend_get_dispatches_to_https() {
        let backend = AnyBackend::Https(Client::new());
        let req = backend
            .get(https("https://cache.example.com/index.shisha"))
            .unwrap();
        assert!(matches!(req, AnyRequest::Https(_)));
    }

    #[test]
    #[should_panic(expected = "does not match backend")]
    fn any_backend_get_rejects_url_backend_mismatch() {
        let backend = AnyBackend::Https(Client::new());
        let _ = backend.get(gcs("o"));
    }
}

#[cfg(test)]
mod transport_error_tests {
    use super::*;

    #[test]
    fn gcs_transport_error_is_an_error_not_a_panic() {
        let resp = AnyResponse::Gcs(Err(GcsError::exhausted("dns error")));
        assert!(!FetchResponse::is_success(&resp));
        assert_eq!(FetchResponse::status_code(&resp), 0);
        assert!(FetchResponse::error_for_status(resp).is_err());
    }

    #[derive(Debug)]
    struct StubError {
        message: String,
        source: Option<Box<StubError>>,
    }

    impl std::fmt::Display for StubError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.message)
        }
    }

    impl std::error::Error for StubError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source
                .as_deref()
                .map(|s| s as &(dyn std::error::Error + 'static))
        }
    }

    #[test]
    fn tls_cert_cause_finds_marker_in_source_chain() {
        let err = StubError {
            message: "error sending request for url (https://cache.minimal.dev/index.shisha)"
                .into(),
            source: Some(Box::new(StubError {
                message: "invalid peer certificate: UnknownIssuer".into(),
                source: None,
            })),
        };

        let cause = tls_cert_cause(&err, Some("cache.minimal.dev")).expect("a cert cause");
        assert!(cause.contains("UnknownIssuer"), "{cause}");
        assert!(cause.contains("cache.minimal.dev"), "{cause}");
    }

    #[test]
    fn tls_cert_cause_ignores_non_cert_errors() {
        let err = StubError {
            message: "connection reset by peer".into(),
            source: None,
        };
        assert!(tls_cert_cause(&err, Some("cache.minimal.dev")).is_none());
    }
}
