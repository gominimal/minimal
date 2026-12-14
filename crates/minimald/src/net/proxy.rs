//! The host-side egress proxy. It routes HTTP/1.1 requests and `CONNECT` tunnels by `Host:` header or
//! authority to the target PTask through the [`HostnameRegistry`](super::dns::HostnameRegistry).
//! The host resolver is never consulted. Every refused request is logged with the host, the reason and the status.
//!
//! A request the switch would drop is refused before dialing, by the shared verdict
//! [`super::switch::proxied_request_verdict`]. A connection that opens with the HTTP/2 prior-knowledge preface
//! is closed, and an `Upgrade: h2c` offer is stripped.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};
use tokio::net::{TcpListener, TcpStream};

use boxes::SessionId;

use super::dns::HostnameRegistry;
use super::policy::Direction;
use super::switch::ProxiedRequest;

/// The port a daemon started without a configured port tries first. The recipes that export `HTTP(S)_PROXY`
/// assume it. Only when it is busy does the daemon ask the OS for a free port.
pub const DEFAULT_EGRESS_PROXY_PORT: u16 = 7654;

pub const DEFAULT_PROXY_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_EGRESS_PROXY_PORT);

const DEFAULT_UPSTREAM_PORT: u16 = 80;

const MAX_HEAD: usize = 8 * 1024;

/// Bounds a client that opens the socket but never finishes the request head. It is answered with `408`.
const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// A dead lease drops the SYN silently, so without this bound the client would wait out the kernel's SYN
/// retries (about two minutes).
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

const OWNER_WALK_INTERVAL: Duration = Duration::from_secs(1);

/// A connection past this is refused as a caller the proxy cannot name. While one box holds every place,
/// another box's connection is refused until the next walk takes the batch.
const OWNER_LOOKUP_WAITING: usize = 64;

const OWNER_LOOKUP_WAIT: Duration = Duration::from_secs(5);

/// The routing table and caller registry the proxy reads for each request.
pub trait HostRoute: Send + Sync + 'static {
    /// Resolves a `Host:`-header host to the route its requests forward on.
    fn resolve_host(&self, host: &str) -> Option<super::dns::Route>;

    /// `None` when no live box holds the lease, which is what a host-side peer is (the developer's browser,
    /// the daemon's own lanes).
    fn caller_at(&self, lease: Ipv4Addr) -> Option<super::dns::Caller>;

    /// The host-address box `owner` that owns a connecting socket, with its egress rules compiled with `from`
    /// as their source. `None` when `owner` is no live host-address box with caller facts, and the proxy then
    /// refuses the connection as unattributed.
    fn caller_owning(&self, owner: SessionId, from: Ipv4Addr) -> Option<super::dns::Caller>;

    /// Whether any live caller holds no switch lease. While none does, a connection from the node's address
    /// cannot be a box's, and the proxy skips the socket-owner lookup.
    fn has_unleased_callers(&self) -> bool;

    /// Whether any live caller is an own-address box whose switch lease is not reported yet. While one is, a
    /// peer at an address the node does not hold can be that box, and the proxy refuses it as unattributed.
    fn has_unreported_lease_callers(&self) -> bool;
}

impl HostRoute for HostnameRegistry {
    fn resolve_host(&self, host: &str) -> Option<super::dns::Route> {
        self.resolve(host)
    }

    fn caller_at(&self, lease: Ipv4Addr) -> Option<super::dns::Caller> {
        self.caller_at(lease)
    }

    fn caller_owning(&self, owner: SessionId, from: Ipv4Addr) -> Option<super::dns::Caller> {
        self.caller_owning(owner, from)
    }

    fn has_unleased_callers(&self) -> bool {
        self.has_unleased_callers()
    }

    fn has_unreported_lease_callers(&self) -> bool {
        self.has_unreported_lease_callers()
    }
}

impl HostRoute for std::sync::RwLock<HostnameRegistry> {
    fn resolve_host(&self, host: &str) -> Option<super::dns::Route> {
        // Recovers from a poisoned lock because the registry holds no cross-field invariant a panicked writer
        // could break, and returning `None` would make every `*.min.internal` request 502 with no signal.
        match self.read() {
            Ok(guard) => guard.resolve(host),
            Err(poisoned) => poisoned.into_inner().resolve(host),
        }
    }

    fn caller_at(&self, lease: Ipv4Addr) -> Option<super::dns::Caller> {
        match self.read() {
            Ok(guard) => guard.caller_at(lease),
            Err(poisoned) => poisoned.into_inner().caller_at(lease),
        }
    }

    fn caller_owning(&self, owner: SessionId, from: Ipv4Addr) -> Option<super::dns::Caller> {
        match self.read() {
            Ok(guard) => guard.caller_owning(owner, from),
            Err(poisoned) => poisoned.into_inner().caller_owning(owner, from),
        }
    }

    fn has_unleased_callers(&self) -> bool {
        match self.read() {
            Ok(guard) => guard.has_unleased_callers(),
            Err(poisoned) => poisoned.into_inner().has_unleased_callers(),
        }
    }

    fn has_unreported_lease_callers(&self) -> bool {
        match self.read() {
            Ok(guard) => guard.has_unreported_lease_callers(),
            Err(poisoned) => poisoned.into_inner().has_unreported_lease_callers(),
        }
    }
}

pub const LOOPBACK_ONLY_LISTENER_RULE: &str = "loopback-only listener";

/// The body of the refusal for a request to a port that only a `127.0.0.1` listener holds.
pub const LOOPBACK_ONLY_LISTENER_REASON: &str =
    "The box listens on this port at 127.0.0.1 only. Bind it to 0.0.0.0 to reach it by name.";

/// The admit-or-drop decision every proxied request is put to before the proxy dials. A function pointer so
/// the router stays a small `Clone` value.
pub type SharedVerdict = fn(Option<&super::dns::Caller>, &super::dns::Route, u16) -> ProxiedRequest;

/// Names the box that owns the client end of a connection from the node's address, given `(peer, local)` as
/// the accepting side sees them.
pub type SocketOwner = fn(SocketAddrV4, SocketAddrV4) -> super::dns::ConnectingOwner;

/// Names the owners of many connections in one pass: one answer for each `(peer, local)` pair, in order.
pub type SocketOwners = fn(&[(SocketAddrV4, SocketAddrV4)]) -> Vec<super::dns::ConnectingOwner>;

const OWNER_LOOKUPS: usize = 4;

/// The owners of `pairs` from `owner`, on at most [`OWNER_LOOKUPS`] threads. Only a test that replaces the
/// lookup with [`Router::with_socket_owner`] asks one pair at a time.
fn owners_one_by_one(
    owner: SocketOwner,
    pairs: &[(SocketAddrV4, SocketAddrV4)],
) -> Vec<super::dns::ConnectingOwner> {
    if pairs.len() <= 1 {
        return pairs
            .iter()
            .map(|(peer, local)| owner(*peer, *local))
            .collect();
    }
    let chunk = pairs.len().div_ceil(OWNER_LOOKUPS);
    std::thread::scope(|scope| {
        let handles: Vec<_> = pairs
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .map(|(peer, local)| owner(*peer, *local))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| vec![super::dns::ConnectingOwner::Unknown; chunk])
            })
            .collect()
    })
}

/// Who a proxied connection came from, named when the proxy accepts it.
enum CallerLookup {
    /// A box, with the egress rules its request is put to.
    Box(super::dns::Caller),
    /// No box: a host-side client such as the developer's browser.
    NoBox,
    /// A connection from the node's address whose owner the proxy cannot name while a host-address box is
    /// live. It can be that box's, so the proxy refuses it.
    Unattributed,
    /// A connection from the node's address that got no owner lookup, because [`OWNER_LOOKUP_WAITING`]
    /// connections already waited or the walk did not answer in time. `waiting` is how many waited then.
    /// The proxy refuses it as [`Self::Unattributed`].
    NoLookup { waiting: usize },
}

type Waiting = Vec<(
    SocketAddrV4,
    SocketAddrV4,
    tokio::sync::oneshot::Sender<super::dns::ConnectingOwner>,
)>;

/// One task walks `/proc` for every connection waiting when it starts, at most once each
/// [`OWNER_WALK_INTERVAL`].
struct OwnerWalk {
    state: std::sync::Mutex<OwnerWalkState>,
    walks: std::sync::atomic::AtomicUsize,
}

#[derive(Clone, Copy)]
enum OwnerSource {
    One(SocketOwner),
    Batch(SocketOwners),
}

#[derive(Default)]
struct OwnerWalkState {
    waiting: Waiting,
    walking: bool,
    last_walk: Option<tokio::time::Instant>,
}

impl OwnerWalk {
    fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(OwnerWalkState::default()),
            walks: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, OwnerWalkState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The owner of the connection from `peer` to `local`, from the next shared walk. `Err(waiting)` when it got
    /// no answer, with the number of connections that waited on the walk then.
    async fn lookup(
        self: &Arc<Self>,
        owner: OwnerSource,
        peer: SocketAddrV4,
        local: SocketAddrV4,
    ) -> Result<super::dns::ConnectingOwner, usize> {
        let answer = {
            let mut state = self.state();
            // A connection that timed out or went away dropped its receiver, so its entry holds no place.
            state.waiting.retain(|(_, _, tx)| !tx.is_closed());
            if state.waiting.len() >= OWNER_LOOKUP_WAITING {
                return Err(state.waiting.len());
            }
            let (tx, rx) = tokio::sync::oneshot::channel();
            state.waiting.push((peer, local, tx));
            if !state.walking {
                state.walking = true;
                // The walk answers other connections than this one, so it
                // outlives this connection's request.
                crate::traced::spawn_detached(
                    tracing::debug_span!(parent: None, "proxy.owner_walk"),
                    Arc::clone(self).walk(owner),
                );
            }
            rx
        };
        match tokio::time::timeout(OWNER_LOOKUP_WAIT, answer).await {
            Ok(Ok(found)) => Ok(found),
            _ => Err(self.state().waiting.len()),
        }
    }

    async fn walk(self: Arc<Self>, owner: OwnerSource) {
        loop {
            let last = self.state().last_walk;
            if let Some(last) = last {
                tokio::time::sleep_until(last + OWNER_WALK_INTERVAL).await;
            }
            let batch = {
                let mut state = self.state();
                if state.waiting.is_empty() {
                    state.walking = false;
                    return;
                }
                state.last_walk = Some(tokio::time::Instant::now());
                let mut batch = std::mem::take(&mut state.waiting);
                batch.retain(|(_, _, tx)| !tx.is_closed());
                batch
            };
            if batch.is_empty() {
                continue;
            }
            let pairs: Vec<(SocketAddrV4, SocketAddrV4)> = batch
                .iter()
                .map(|(peer, local, _)| (*peer, *local))
                .collect();
            let found = crate::traced::spawn_blocking(move || match owner {
                OwnerSource::One(owner) => owners_one_by_one(owner, &pairs),
                OwnerSource::Batch(owners) => owners(&pairs),
            })
            .await
            .unwrap_or_default();
            let walk = 1 + self
                .walks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tracing::debug!(
                component = "dns-proxy",
                walk,
                connections = batch.len(),
                "walked /proc once for the owners of proxied connections from the node's address"
            );
            let unknown = std::iter::repeat(super::dns::ConnectingOwner::Unknown);
            for ((_, _, tx), owner) in batch.into_iter().zip(found.into_iter().chain(unknown)) {
                let _ = tx.send(owner);
            }
        }
    }
}

/// Maps an HTTP authority (`host` or `host:port`) to the upstream socket address a request forwards to.
pub struct Router<T> {
    table: Arc<T>,
    verdict: SharedVerdict,
    owner: SocketOwner,
    /// `None` only in a test that asks [`Self::owner`] one connection at a time.
    owners: Option<SocketOwners>,
    walk: Arc<OwnerWalk>,
}

// Manual so `T: Clone` is not required.
impl<T> Clone for Router<T> {
    fn clone(&self) -> Self {
        Self {
            table: Arc::clone(&self.table),
            verdict: self.verdict,
            owner: self.owner,
            owners: self.owners,
            walk: Arc::clone(&self.walk),
        }
    }
}

impl<T: HostRoute> Router<T> {
    #[must_use]
    pub fn new(table: Arc<T>, verdict: SharedVerdict) -> Self {
        Self {
            table,
            verdict,
            owner: super::dns::connecting_box,
            owners: Some(super::dns::connecting_boxes),
            walk: Arc::new(OwnerWalk::new()),
        }
    }

    /// Replaces the socket-owner lookup. A test process runs in no box's classifier leaf, so the kernel lookup
    /// can never name a box for it.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_socket_owner(mut self, owner: SocketOwner) -> Self {
        self.owner = owner;
        self.owners = None;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_socket_owners(mut self, owners: SocketOwners) -> Self {
        self.owners = Some(owners);
        self
    }

    /// Routes an authority to its upstream socket address, or `None` if no live PTask owns the host or the host
    /// does not carry the requested port. An absent `:port` selects [`DEFAULT_UPSTREAM_PORT`].
    /// An `OwnIp` box routes only the ports its ingress declaration publishes, as the switch's ingress gate does.
    ///
    /// A `HostNet` box gates no port, because a host-address box has no ingress declaration. The upstream port
    /// comes from the client-supplied authority, so its hostname can route to `127.0.0.1:<any-port>`. Where
    /// mutually untrusted PTasks share loopback, this is a loopback-SSRF surface.
    #[must_use]
    pub fn route(&self, authority: &str) -> Option<SocketAddr> {
        let (host, port) = split_authority(authority);
        self.resolve(host)?
            .upstream(port.unwrap_or(DEFAULT_UPSTREAM_PORT))
    }

    fn resolve(&self, host: &str) -> Option<super::dns::Route> {
        self.table.resolve_host(host)
    }

    fn caller_at(&self, lease: Ipv4Addr) -> Option<super::dns::Caller> {
        self.table.caller_at(lease)
    }

    /// The caller a connection from `peer` to `local` stands for.
    /// A peer at a live box's switch lease is that box. Any other peer is the node's address, and the caller is
    /// the host-address box that owns the connecting socket, if one does. The socket lookup reads `/proc`, so it
    /// runs off the async workers, and only while some live caller holds no switch lease.
    /// A lookup that cannot name the holder is [`CallerLookup::Unattributed`], never no caller, because the
    /// client can close its socket before the proxy looks. A box the registry holds no caller facts for is
    /// [`CallerLookup::Unattributed`] too. A socket that no box owns is [`CallerLookup::NoBox`], and so is a
    /// peer at an address the node does not hold, unless an own-address box is waiting for its lease report.
    /// Such a box connects from a lease the node does not hold, so the peer is then Unattributed.
    async fn caller_for(&self, peer: SocketAddrV4, local: Option<SocketAddr>) -> CallerLookup {
        if let Some(caller) = self.caller_at(*peer.ip()) {
            return CallerLookup::Box(caller);
        }
        if !self.table.has_unleased_callers() {
            return CallerLookup::NoBox;
        }
        let Some(SocketAddr::V4(local)) = local else {
            return CallerLookup::Unattributed;
        };
        let source = self
            .owners
            .map_or(OwnerSource::One(self.owner), OwnerSource::Batch);
        // A burst of connections cannot fill the blocking pool, hold another box's lookup past the next walk,
        // or open the gate: a connection past the cap or unanswered in time is not attributed and is refused.
        let found = match self.walk.lookup(source, peer, local).await {
            Ok(found) => found,
            Err(waiting) => {
                tracing::debug!(
                    component = "dns-proxy",
                    %peer,
                    waiting,
                    "no owner lookup answered a proxied connection from the node's address"
                );
                return CallerLookup::NoLookup { waiting };
            }
        };
        let box_id = match found {
            super::dns::ConnectingOwner::Box(box_id) => box_id,
            super::dns::ConnectingOwner::NoBox => return CallerLookup::NoBox,
            super::dns::ConnectingOwner::OffNode => {
                if !self.table.has_unreported_lease_callers() {
                    return CallerLookup::NoBox;
                }
                tracing::debug!(
                    component = "dns-proxy",
                    %peer,
                    "a proxied connection from off the node can be a box whose lease is not reported yet"
                );
                return CallerLookup::Unattributed;
            }
            super::dns::ConnectingOwner::Unknown => {
                tracing::debug!(
                    component = "dns-proxy",
                    %peer,
                    "found no owner for a proxied connection from the node's address"
                );
                return CallerLookup::Unattributed;
            }
        };
        let caller = self.table.caller_owning(box_id, *peer.ip());
        tracing::debug!(
            component = "dns-proxy",
            %peer,
            %box_id,
            caller = caller.as_ref().map_or("none", super::dns::Caller::name),
            "named the box that owns a proxied connection from the node's address"
        );
        caller.map_or(CallerLookup::Unattributed, CallerLookup::Box)
    }
}

/// Splits an HTTP authority into host and optional port. The port of a bracketed IPv6 literal follows the
/// closing bracket.
fn split_authority(authority: &str) -> (&str, Option<u16>) {
    let host = super::dns::host_component(authority);
    let port = authority[host.len()..]
        .strip_prefix(':')
        .and_then(|rest| rest.parse().ok());
    (host, port)
}

/// Why a host-side proxy listener could not bind its address, with the one remedy that clears it.
#[derive(Debug, Clone)]
pub struct BindFailure {
    /// What failed: the address and the OS error.
    pub reason: String,
    /// The remedy: free the listen address so the daemon's retry can bind it.
    pub remedy: String,
    /// The OS error's kind. [`Self::is_addr_in_use`] matches the kind and never the text, because glibc and
    /// musl (the guest build) do not agree on how `EADDRINUSE` reads.
    pub kind: io::ErrorKind,
}

impl BindFailure {
    #[must_use]
    pub fn reported(&self) -> String {
        format!("{}. Remedy: {}", self.reason, self.remedy)
    }

    /// Whether the listen address was busy. Any other failure is not another daemon holding the port, and
    /// moving the listener would hide it, so the caller keeps retrying the address it named.
    #[must_use]
    pub fn is_addr_in_use(&self) -> bool {
        self.kind == io::ErrorKind::AddrInUse
    }
}

/// Binds the egress-proxy listener at `addr`. The success event reports `reachable` because binding proves
/// only that the address was free, not that anything accepts. A failure is not logged here, because only the
/// caller knows the retry schedule its log line reports.
///
/// The bind is the platform default of [`TcpListener::bind`]: `SO_REUSEADDR` on Unix and never `SO_REUSEPORT`,
/// which would let a second daemon listen beside a live holder.
/// On Linux `SO_REUSEADDR` still refuses a port another daemon listens on, and it lets a restart rebind over
/// `TIME_WAIT` sockets, so a native daemon restarted in place keeps [`DEFAULT_EGRESS_PROXY_PORT`]. A microVM
/// daemon binds inside its guest's own netns, so this bind never shadows another VM's host port.
///
/// # Errors
///
/// Returns a [`BindFailure`] when the address cannot be bound.
pub async fn bind_listener(addr: SocketAddr) -> Result<TcpListener, BindFailure> {
    match TcpListener::bind(addr).await {
        Ok(listener) => {
            tracing::info!(
                component = "dns-proxy",
                %addr,
                status = "reachable",
                "host-side egress proxy listen address is bindable"
            );
            Ok(listener)
        }
        Err(error) => Err(BindFailure {
            reason: format!("the daemon could not bind {addr}: {error}"),
            remedy: format!(
                "free the listen address; `lsof -nP -iTCP:{} -sTCP:LISTEN` names the holder",
                addr.port()
            ),
            kind: error.kind(),
        }),
    }
}

/// Serves the egress proxy on `listener`, spawning a task per connection that
/// routes it through `router`. Runs until the listener errors.
///
/// # Errors
///
/// Returns the accept error if the listener fails.
pub async fn serve<T: HostRoute>(listener: TcpListener, router: Router<T>) -> io::Result<()> {
    loop {
        let (client, peer) = listener.accept().await?;
        let router = router.clone();
        crate::traced::spawn(async move {
            let local = client.local_addr().ok();
            if let Err(error) = handle_connection_io(client, Some(peer), local, &router).await {
                tracing::debug!(
                    component = "dns-proxy",
                    %peer,
                    %error,
                    "proxy connection closed with error"
                );
            }
        });
    }
}

#[derive(Debug, Clone, Copy)]
enum RequestKind {
    Connect,
    Forward,
}

struct ParsedRequest<'a> {
    kind: RequestKind,
    authority: &'a str,
}

/// Handles one client connection over any byte stream: reads the request head, routes it by authority, then
/// returns a gateway error or splices it to the upstream PTask. `peer` and `local` name the caller whose egress
/// rules the request is put to. Every refusal is logged as a warn line.
async fn handle_connection_io<C, T>(
    mut client: C,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    router: &Router<T>,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    T: HostRoute,
{
    // The caller is named before the head is read, while the client still holds its socket. A peer that is no
    // box, such as the developer's browser, is ungated here as a direct connection from it would be.
    let lookup = match peer {
        Some(SocketAddr::V4(peer)) => router.caller_for(peer, local).await,
        _ => CallerLookup::NoBox,
    };

    let head = match tokio::time::timeout(HEAD_READ_TIMEOUT, read_head(&mut client)).await {
        Ok(result) => result?,
        Err(_elapsed) => {
            log_refusal(
                None,
                "no complete request head within the read timeout",
                "408 Request Timeout",
            );
            return write_status(&mut client, "408 Request Timeout").await;
        }
    };

    // A connection that opens with the HTTP/2 prior-knowledge preface is closed with no status, because there is
    // no HTTP/1.1 exchange to answer inside. Tunneling it would bypass the routing refusals.
    if is_h2_prior_knowledge_preface(&head) {
        tracing::warn!(
            component = "dns-proxy",
            reason = "the proxy routes HTTP/1.1 requests and CONNECT tunnels only; \
                      closed an HTTP/2 prior-knowledge connection",
            "refused a proxied connection"
        );
        return Ok(());
    }

    // The upstream leg is plain TCP, so forwarding an absolute-form `https://` target would send the request in
    // plaintext to a port expecting TLS. A client tunnels TLS with `CONNECT` instead.
    if is_https_absolute_form(&head) {
        log_refusal(
            None,
            "absolute-form https:// target; use CONNECT to tunnel TLS",
            "400 Bad Request",
        );
        return write_status(&mut client, "400 Bad Request").await;
    }

    // A head the proxy and the box could read two ways is refused before any route lookup or dial. Two `Host`
    // fields could route by one and be served by the other (RFC 9112 §3.2), and `Content-Length` beside
    // `Transfer-Encoding` could end the body in two places (RFC 9112 §6.1).
    if let Some(reason) = ambiguous_head(&head) {
        log_refusal(None, reason, "400 Bad Request");
        return write_status(&mut client, "400 Bad Request").await;
    }

    let Some(request) = parse_request(&head) else {
        log_refusal(None, "unparseable request head", "400 Bad Request");
        return write_status(&mut client, "400 Bad Request").await;
    };

    let (host, port) = split_authority(request.authority);

    let Some(route) = router.resolve(host) else {
        log_refusal(
            Some(host),
            "no live box owns this hostname",
            "502 Bad Gateway",
        );
        return write_status(&mut client, "502 Bad Gateway").await;
    };
    let kind = request.kind;
    let port = port.unwrap_or(DEFAULT_UPSTREAM_PORT);

    let caller = match lookup {
        CallerLookup::Box(caller) => Some(caller),
        CallerLookup::NoBox => None,
        lookup @ (CallerLookup::Unattributed | CallerLookup::NoLookup { .. }) => {
            let reason = "the proxy cannot tell which box opened this connection";
            let waiting = match lookup {
                CallerLookup::NoLookup { waiting } => Some(waiting),
                _ => None,
            };
            tracing::warn!(
                component = "dns-proxy",
                host,
                waiting_lookups = ?waiting,
                session = route.session(),
                caller = "unknown",
                peer = ?peer,
                port,
                direction = %Direction::Egress,
                reason,
                status = "403 Forbidden",
                "refused a proxied request"
            );
            return write_refusal_status(&mut client, "403 Forbidden", reason).await;
        }
    };

    // A request the switch's gates would refuse is refused here, because dialing into a gate that drops the
    // SYN is a silent connect hang.
    let upstream_addr = match (router.verdict)(caller.as_ref(), &route, port) {
        ProxiedRequest::Forward(upstream_addr) => upstream_addr,
        ProxiedRequest::Refused(refusal) => {
            let reason = match refusal.direction {
                Direction::Egress => "the caller's egress policy denies this target",
                Direction::Ingress => "the box has not published this port",
            };
            // The fields follow the relay's drop line. `session` is the target and `caller` the caller.
            tracing::warn!(
                component = "dns-proxy",
                host,
                session = route.session(),
                caller = caller.as_ref().map_or("none", super::dns::Caller::name),
                port,
                // `none` for an ingress refusal, the source for an egress one.
                route_source = route
                    .source(port)
                    .map_or("none", super::dns::RouteSource::as_str),
                direction = %refusal.direction,
                remote_addr = refusal
                    .other
                    .map_or_else(|| "none".to_string(), |addr| addr.to_string()),
                proto = "tcp",
                dst_port = port,
                rule_matched = refusal.rule,
                reason,
                status = "403 Forbidden",
                "network policy violation"
            );
            return write_refusal_status(&mut client, "403 Forbidden", reason).await;
        }
    };
    // A host-address box shares loopback with the host, so a port that only a 127.0.0.1 listener holds can be a
    // host service. It is refused before dialing. A check that cannot run refuses with 502, never admits.
    let probe = route.clone();
    let reach = match crate::traced::spawn_blocking(move || probe.host_address_listener(port)).await
    {
        Ok(reach) => reach,
        Err(error) => {
            tracing::warn!(
                component = "dns-proxy",
                host,
                session = route.session(),
                port,
                %error,
                status = "502 Bad Gateway",
                "the loopback-only listener check did not finish; refusing the request"
            );
            return write_status(&mut client, "502 Bad Gateway").await;
        }
    };
    if reach == Some(super::dns::ListenerReach::Unreadable) {
        tracing::warn!(
            component = "dns-proxy",
            host,
            session = route.session(),
            port,
            status = "502 Bad Gateway",
            "cannot read the socket tables for the loopback-only listener check; refusing the request"
        );
        return write_status(&mut client, "502 Bad Gateway").await;
    }
    if reach == Some(super::dns::ListenerReach::LoopbackOnly) {
        tracing::warn!(
            component = "dns-proxy",
            host,
            session = route.session(),
            caller = caller.as_ref().map_or("none", super::dns::Caller::name),
            port,
            route_source = super::dns::RouteSource::Ungated.as_str(),
            direction = %Direction::Ingress,
            remote_addr = "none",
            proto = "tcp",
            dst_port = port,
            rule_matched = LOOPBACK_ONLY_LISTENER_RULE,
            reason = LOOPBACK_ONLY_LISTENER_REASON,
            status = "403 Forbidden",
            "network policy violation"
        );
        return write_refusal_status(&mut client, "403 Forbidden", LOOPBACK_ONLY_LISTENER_REASON)
            .await;
    }
    // At `info`, so the daemon's default filter keeps the line in the log a `min bug` bundle carries.
    tracing::info!(
        component = "dns-proxy",
        host,
        session = route.session(),
        port,
        upstream = %upstream_addr,
        route_source = route
            .source(port)
            .map_or("none", super::dns::RouteSource::as_str),
        "forwarding a proxied request"
    );

    let mut upstream = match tokio::time::timeout(
        UPSTREAM_DIAL_TIMEOUT,
        TcpStream::connect(upstream_addr),
    )
    .await
    {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(error)) => {
            tracing::warn!(
                component = "dns-proxy",
                host = %host,
                session = route.session(),
                %error,
                reason = "the upstream box refused the connection",
                status = "502 Bad Gateway",
                "refused a proxied request"
            );
            return write_status(&mut client, "502 Bad Gateway").await;
        }
        Err(_elapsed) => {
            tracing::warn!(
                component = "dns-proxy",
                host = %host,
                session = route.session(),
                upstream = %upstream_addr,
                reason = "the upstream box did not answer within the dial timeout",
                status = "504 Gateway Timeout",
                "refused a proxied request"
            );
            return write_status(&mut client, "504 Gateway Timeout").await;
        }
    };

    match kind {
        RequestKind::Connect => {
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        }
        // The proxy routes one request per client connection, because a keep-alive connection spliced as raw
        // bytes would carry later requests to the first request's upstream whatever box their `Host:` names.
        // So only this request's head and body reach the upstream, any bytes after the body are discarded, and
        // both heads carry `Connection: close`. An upgrade request keeps its `Connection: Upgrade` and becomes
        // a raw tunnel only when the box answers `101 Switching Protocols`. An absolute-form target is
        // rewritten to origin-form with `Host:` set to its authority (RFC 9112 §3.2.2), because many origin
        // servers reject the absolute URI. An h2c upgrade offer is stripped first.
        RequestKind::Forward => {
            // The proxy ends the head at the first `\r\n\r\n`, and an upstream that tolerates bare LF could end it
            // earlier and read a second request out of what the proxy took for one head.
            if has_bare_lf(head.get(..head_end(&head)).unwrap_or_default()) {
                log_refusal(
                    Some(host),
                    "the request head has a bare-LF line ending",
                    "400 Bad Request",
                );
                return write_status(&mut client, "400 Bad Request").await;
            }
            let stripped = strip_h2c_upgrade(&head);
            let rewritten = rewrite_absolute_form(&stripped);
            let lines = head_lines(rewritten.get(..head_end(&rewritten)).unwrap_or_default());
            let is_upgrade = carries_upgrade(&lines);
            let Some(body) = request_body(&lines) else {
                log_refusal(
                    Some(host),
                    "the request body's framing cannot be delimited",
                    "400 Bad Request",
                );
                return write_status(&mut client, "400 Bad Request").await;
            };
            let head = if is_upgrade {
                rewritten.into_owned()
            } else {
                set_connection_close(&rewritten).into_owned()
            };
            let (head, buffered) = head.split_at(head_end(&head));
            upstream.write_all(head).await?;
            let relayed =
                relay_exchange(&mut client, &mut upstream, buffered, body, is_upgrade).await;
            // `to_client=0` with an error tells an upstream that closed or reset before answering from silence.
            match &relayed {
                Ok(to_client) => {
                    tracing::debug!(
                        component = "dns-proxy",
                        host,
                        session = route.session(),
                        upstream = %upstream_addr,
                        to_client,
                        "ended a proxied exchange"
                    );
                }
                Err(error) => {
                    tracing::debug!(
                        component = "dns-proxy",
                        host,
                        session = route.session(),
                        upstream = %upstream_addr,
                        error_kind = ?error.kind(),
                        %error,
                        "a proxied exchange ended in an error"
                    );
                }
            }
            relayed?;
        }
    }

    Ok(())
}

/// Parses the authority to route to out of a buffered request head: a `CONNECT` request line's authority, else
/// an absolute-form target's authority, else the `Host:` header. Only the head is decoded as text, because body
/// bytes buffered after the end-of-head marker can be anything.
fn parse_request(head: &[u8]) -> Option<ParsedRequest<'_>> {
    let head_end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(head.len(), |at| at + 4);
    let text = std::str::from_utf8(head.get(..head_end)?).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?;

    if method.eq_ignore_ascii_case("CONNECT") {
        let authority = parts.next()?;
        return Some(ParsedRequest {
            kind: RequestKind::Connect,
            authority,
        });
    }

    // An absolute-form target's authority takes precedence over `Host:` (RFC 9112 §3.2.3).
    let path = parts.next()?;
    let authority = if let Some((auth, _)) = split_absolute_form(path) {
        auth
    } else {
        lines.find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("host")
                .then(|| value.trim())
        })?
    };
    Some(ParsedRequest {
        kind: RequestKind::Forward,
        authority,
    })
}

/// Why a request head is ambiguous, or `None`: more than one `Host` field (RFC 9112 §3.2), both
/// `Content-Length` and `Transfer-Encoding` (RFC 9112 §6.1), or differing `Content-Length` values (RFC 9112
/// §6.3). A `Content-Length` that is not a decimal number is left to [`request_body`], which refuses it.
fn ambiguous_head(head: &[u8]) -> Option<&'static str> {
    let lines = head_lines(head.get(..head_end(head)).unwrap_or_default());
    let headers: Vec<(&[u8], &[u8])> = lines
        .iter()
        .skip(1)
        .filter_map(|line| header_parts(line))
        .collect();
    let values = |want: &'static [u8]| {
        headers
            .iter()
            .filter(move |(name, _)| is_header(name, want))
            .map(|(_, value)| *value)
    };
    let lengths: BTreeSet<u64> = values(b"content-length")
        .flat_map(value_tokens)
        .filter_map(|token| std::str::from_utf8(token).ok()?.parse().ok())
        .collect();
    if values(b"host").count() > 1 {
        Some("the request head has more than one Host header")
    } else if values(b"content-length").next().is_some()
        && values(b"transfer-encoding").next().is_some()
    {
        Some("the request head has both Content-Length and Transfer-Encoding")
    } else if lengths.len() > 1 {
        Some("the request head has Content-Length values that differ")
    } else {
        None
    }
}

/// Whether the head opens with the HTTP/2 prior-knowledge request line (`PRI * HTTP/2.0`, RFC 9113 §3.4).
/// Matched on the request line alone, because `read_head` stops at the `\r\n\r\n` inside the preface and the
/// full 24-byte preface is never buffered.
fn is_h2_prior_knowledge_preface(head: &[u8]) -> bool {
    head.starts_with(b"PRI * HTTP/2.0")
}

/// Strips an h2c upgrade from a request head: the `Upgrade: h2c` token, the `HTTP2-Settings` header and the
/// tokens naming them in `Connection`. Any other upgrade offer, such as a websocket, passes through verbatim.
/// Bytes after the end-of-head marker are preserved and never scanned for headers.
fn strip_h2c_upgrade(head: &[u8]) -> Cow<'_, [u8]> {
    let head_end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(head.len(), |at| at + 4);
    let (headers, rest) = head.split_at(head_end);
    let lines = head_lines(headers);
    if !carries_h2c(&lines) {
        return Cow::Borrowed(head);
    }

    // An `Upgrade: h2c, websocket` keeps the websocket, so a surviving offer keeps its `Connection: Upgrade`
    // token.
    let upgrades_survive = lines.iter().any(|line| {
        header_parts(line).is_some_and(|(name, value)| {
            is_header(name, b"upgrade") && value_tokens(value).any(|t| !is_token(t, b"h2c"))
        })
    });

    let mut out = Vec::with_capacity(head.len());
    for line in lines {
        let Some((name, value)) = header_parts(line) else {
            // Not an h2c header, kept verbatim.
            out.extend_from_slice(line);
            continue;
        };
        if is_header(name, b"upgrade") {
            let offered: Vec<&[u8]> = value_tokens(value)
                .filter(|t| !is_token(t, b"h2c"))
                .collect();
            if offered.is_empty() {
                continue; // `Upgrade: h2c` alone: the whole header goes.
            }
            out.extend(rewritten_header(line, name, &offered));
            continue;
        }
        if is_header(name, b"http2-settings") {
            continue; // h2c-only: the header RFC 7540 §3.2 pairs with `h2c`.
        }
        if is_header(name, b"connection") {
            let kept: Vec<&[u8]> = value_tokens(value)
                .filter(|t| {
                    !is_token(t, b"http2-settings")
                        && !(is_token(t, b"upgrade") && !upgrades_survive)
                })
                .collect();
            if kept.is_empty() {
                continue; // The stripped headers were all it named.
            }
            out.extend(rewritten_header(line, name, &kept));
            continue;
        }
        out.extend_from_slice(line);
    }
    out.extend_from_slice(rest);
    Cow::Owned(out)
}

/// Whether the request line carries an absolute-form `https://` target. The scheme matches
/// case-insensitively (RFC 3986 §3.1).
fn is_https_absolute_form(head: &[u8]) -> bool {
    const SCHEME: &str = "https://";
    head.split(|&b| b == b'\n')
        .next()
        .and_then(|line| std::str::from_utf8(line).ok())
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|target| target.get(..SCHEME.len()))
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(SCHEME))
}

/// Splits an absolute-form target (`http://authority/path?query`) into its authority and the rest, or `None`
/// for any other form. Only `http` is split, because an `https://` target is refused before routing.
/// The authority ends at the first `/`, `?` or `#` (RFC 3986 §3.2) and carries no `userinfo@`. The fragment is
/// dropped from the rest, because it is never sent.
fn split_absolute_form(target: &str) -> Option<(&str, &str)> {
    const SCHEME: &str = "http://";
    let rest = target
        .get(..SCHEME.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(SCHEME))
        .and_then(|_| target.get(SCHEME.len()..))?;
    let rest = rest.split_once('#').map_or(rest, |(before, _)| before);
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(authority_end);
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    Some((authority, rest))
}

/// Rewrites an absolute-form request line to origin-form (RFC 9112 §3.2.2):
/// `GET http://host:port/path?query HTTP/1.1` becomes `GET /path?query HTTP/1.1`. The `Host:` header is
/// replaced by one carrying the target's authority, or added when absent. Other headers and buffered body bytes
/// pass through verbatim. A head with any other target is returned as is.
fn rewrite_absolute_form(head: &[u8]) -> Cow<'_, [u8]> {
    let head_end = head
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(head.len(), |at| at + 4);
    let (headers, rest) = head.split_at(head_end);

    let Some(request_line_end) = headers.iter().position(|&b| b == b'\n') else {
        return Cow::Borrowed(head);
    };
    let request_line = &headers[..request_line_end + 1];

    // `METHOD SP http://authority/path?query SP HTTP/1.1`
    let Some(text) = std::str::from_utf8(request_line).ok() else {
        return Cow::Borrowed(head);
    };
    let mut parts = text.splitn(3, ' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Cow::Borrowed(head);
    };

    let Some((authority, origin_target)) = split_absolute_form(target) else {
        return Cow::Borrowed(head);
    };

    let mut out = Vec::with_capacity(head.len());
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    // An empty path is sent as `/` (RFC 9112 §3.2.1), ahead of any query.
    if !origin_target.starts_with('/') {
        out.push(b'/');
    }
    out.extend_from_slice(origin_target.as_bytes());
    out.push(b' ');
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(authority.as_bytes());
    out.extend_from_slice(b"\r\n");
    for line in head_lines(&headers[request_line_end + 1..]) {
        if header_parts(line).is_some_and(|(name, _)| is_header(name, b"host")) {
            continue; // Replaced by the target's authority above.
        }
        out.extend_from_slice(line);
    }
    out.extend_from_slice(rest);
    Cow::Owned(out)
}

/// The lines of a head's header block, each with its terminator. Line 0 is the request line and the last is
/// the end-of-head marker's own `\r\n`.
fn head_lines(headers: &[u8]) -> Vec<&[u8]> {
    headers.split_inclusive(|&b| b == b'\n').collect()
}

/// The `(name, value)` of one header line, or `None` for a line with no `:`.
#[expect(
    clippy::indexing_slicing,
    reason = "cut at `colon`, an index `position` found inside `line`"
)]
fn header_parts(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let line = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line);
    let colon = line.iter().position(|&b| b == b':')?;
    Some((line[..colon].trim_ascii(), &line[colon + 1..]))
}

fn is_header(name: &[u8], want: &[u8]) -> bool {
    name.eq_ignore_ascii_case(want)
}

fn is_token(token: &[u8], want: &[u8]) -> bool {
    token.eq_ignore_ascii_case(want)
}

fn value_tokens(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.split(|&b| b == b',').map(|t| t.trim_ascii())
}

/// Whether any `Upgrade` header's token list carries `h2c`.
fn carries_h2c(lines: &[&[u8]]) -> bool {
    lines.iter().skip(1).any(|line| {
        header_parts(line).is_some_and(|(name, value)| {
            is_header(name, b"upgrade") && value_tokens(value).any(|t| is_token(t, b"h2c"))
        })
    })
}

fn carries_upgrade(lines: &[&[u8]]) -> bool {
    lines
        .iter()
        .skip(1)
        .any(|line| header_parts(line).is_some_and(|(name, _value)| is_header(name, b"upgrade")))
}

/// Rewrites a head's `Connection` header to `close`, dropping every other token, and adds the header when it
/// is absent. The head is borrowed when `Connection` is already `close` alone.
fn set_connection_close(head: &[u8]) -> Cow<'_, [u8]> {
    let (headers, rest) = head.split_at(head_end(head));
    let lines = head_lines(headers);

    let mut already_close = false;
    for line in &lines {
        if let Some((name, value)) = header_parts(line)
            && is_header(name, b"connection")
        {
            let tokens: Vec<&[u8]> = value_tokens(value).collect();
            if matches!(tokens.as_slice(), [only] if is_token(only, b"close")) {
                already_close = true;
            }
            break;
        }
    }
    if already_close {
        return Cow::Borrowed(head);
    }

    let mut out = Vec::with_capacity(head.len() + 32);
    let mut connection_written = false;
    for line in &lines {
        let Some((name, _value)) = header_parts(line) else {
            out.extend_from_slice(line);
            continue;
        };
        if is_header(name, b"connection") {
            out.extend(rewritten_header(line, name, &[b"close"]));
            connection_written = true;
            continue;
        }
        out.extend_from_slice(line);
    }
    if !connection_written {
        // The last line is the `\r\n` that ends the head, so insert before it.
        let last = out
            .len()
            .saturating_sub(lines.last().map_or(0, |l| l.len()));
        let inserted = b"Connection: close\r\n";
        out.splice(last..last, inserted.iter().copied());
    }
    out.extend_from_slice(rest);
    Cow::Owned(out)
}

fn has_bare_lf(headers: &[u8]) -> bool {
    headers.first() == Some(&b'\n')
        || headers
            .windows(2)
            .any(|w| matches!(w, [prev, b'\n'] if *prev != b'\r'))
}

fn head_end(head: &[u8]) -> usize {
    head.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(head.len(), |at| at + 4)
}

/// How a forwarded request's body is delimited (RFC 9112 §6.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestBody {
    None,
    Length(u64),
    Chunked,
}

/// The body framing a request head declares, or `None` when the proxy cannot delimit the body the way the
/// upstream would: a transfer coding not ending in `chunked`, a `Content-Length` that is not one decimal
/// number, or both headers. RFC 9112 §6.3 lets a server reject both headers, and rejecting them here keeps the
/// proxy and the upstream from disagreeing on where the request ends.
fn request_body(lines: &[&[u8]]) -> Option<RequestBody> {
    let mut transfer_encoded = false;
    let mut last_coding: Option<&[u8]> = None;
    let mut length: Option<u64> = None;
    for line in lines.iter().skip(1) {
        let Some((name, value)) = header_parts(line) else {
            continue;
        };
        if is_header(name, b"transfer-encoding") {
            transfer_encoded = true;
            last_coding = value_tokens(value).last();
        } else if is_header(name, b"content-length") {
            for token in value_tokens(value) {
                if token.is_empty() || !token.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                let declared: u64 = std::str::from_utf8(token).ok()?.parse().ok()?;
                if length.is_some_and(|seen| seen != declared) {
                    return None;
                }
                length = Some(declared);
            }
        }
    }
    match (transfer_encoded, length) {
        (true, Some(_)) => None,
        (true, None) => last_coding
            .is_some_and(|coding| is_token(coding, b"chunked"))
            .then_some(RequestBody::Chunked),
        (false, Some(length)) => Some(RequestBody::Length(length)),
        (false, None) => Some(RequestBody::None),
    }
}

/// Relays one forwarded request's exchange once its head has been replayed to `upstream`. Both directions
/// run at once, so a body the upstream must read whole before answering never stalls the exchange. Past the
/// request's own body the client's bytes are discarded, because a later request may name another box. Only
/// when `upgrade` is set and the upstream answers `101 Switching Protocols` do the client's later bytes go on
/// to it. The exchange ends when the upstream's side does.
///
/// Until the response head arrives the client is not read past its body, so a client that closes during a
/// long-poll is noticed only once the upstream answers or closes.
///
/// Returns how many of the upstream's bytes reached the client, heads included.
async fn relay_exchange<C: AsyncRead + AsyncWrite + Unpin>(
    client: &mut C,
    upstream: &mut TcpStream,
    buffered: &[u8],
    body: RequestBody,
    upgrade: bool,
) -> io::Result<u64> {
    let (client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = upstream.split();
    let (switched_tx, switched_rx) = tokio::sync::oneshot::channel::<bool>();

    let to_client = async {
        let (switched, head_bytes) =
            relay_response_head(&mut upstream_read, &mut client_write, upgrade).await?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "an error only means the request side has already ended"
        )]
        let _ = switched_tx.send(switched);
        let body_bytes = tokio::io::copy(&mut upstream_read, &mut client_write).await?;
        client_write.shutdown().await?;
        Ok::<_, io::Error>(head_bytes.saturating_add(body_bytes))
    };
    let to_upstream = async {
        let mut reader = tokio::io::BufReader::new(AsyncReadExt::chain(buffered, client_read));
        forward_body(&mut reader, &mut upstream_write, body).await?;
        if switched_rx.await.unwrap_or(false) {
            tokio::io::copy(&mut reader, &mut upstream_write).await?;
        } else {
            tokio::io::copy(&mut reader, &mut tokio::io::sink()).await?;
        }
        upstream_write.shutdown().await
    };

    tokio::pin!(to_client);
    tokio::select! {
        done = &mut to_client => done,
        sent = to_upstream => {
            sent?;
            to_client.await
        }
    }
}

/// Relays the upstream's response heads up to the final one, and returns whether the exchange switched
/// protocols and how many bytes it wrote to the client. Interim `1xx` heads pass through. The final head's
/// `Connection` is set to `close`, so the client never reuses the connection. A `101` answer to an `upgrade`
/// request passes through unchanged and switches.
///
/// # Errors
///
/// Errors if a head exceeds [`MAX_HEAD`], or a read or a write to the client
/// fails.
async fn relay_response_head<U, C>(
    upstream: &mut U,
    client: &mut C,
    upgrade: bool,
) -> io::Result<(bool, u64)>
where
    U: AsyncRead + Unpin,
    C: AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(512);
    let mut written: usize = 0;
    loop {
        // An upstream that ends before a whole head (bare-LF line endings, say) has its bytes passed on
        // unchanged. The exchange ends with the upstream, so the client reuses nothing.
        if let Err(error) = fill_head(upstream, &mut buf).await {
            if error.kind() != io::ErrorKind::UnexpectedEof {
                return Err(error);
            }
            client.write_all(&buf).await?;
            return Ok((false, byte_count(written + buf.len())));
        }
        let (head, rest) = buf.split_at(head_end(&buf));
        match response_status(head) {
            Some(101) if upgrade => {
                client.write_all(&buf).await?;
                return Ok((true, byte_count(written + buf.len())));
            }
            Some(status) if (100..200).contains(&status) && status != 101 => {
                client.write_all(head).await?;
                written += head.len();
                buf = rest.to_vec();
            }
            _ => {
                let head = set_connection_close(head);
                client.write_all(&head).await?;
                client.write_all(rest).await?;
                return Ok((false, byte_count(written + head.len() + rest.len())));
            }
        }
    }
}

fn byte_count(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// Reads from `stream` into `buf` until `buf` holds a whole head.
///
/// # Errors
///
/// Errors if the head exceeds [`MAX_HEAD`] or the stream ends before the marker.
async fn fill_head<R: AsyncRead + Unpin>(stream: &mut R, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut chunk = [0u8; 512];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response head exceeded the maximum size",
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "stream ended before end of response head",
            ));
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    Ok(())
}

fn response_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\n').next()?;
    let code = line.trim_ascii().split(|&b| b == b' ').nth(1)?;
    if code.len() != 3 || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

const MAX_BODY_LINE: u64 = 4 * 1024;

/// Forwards exactly the request body `body` delimits from `reader` to
/// `upstream`, and nothing past it.
///
/// # Errors
///
/// Errors if the client ends mid-body, a chunked body is malformed, or a write
/// to the upstream fails.
async fn forward_body<R, W>(reader: &mut R, upstream: &mut W, body: RequestBody) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match body {
        RequestBody::None => Ok(()),
        RequestBody::Length(length) => forward_exact(reader, upstream, length).await,
        RequestBody::Chunked => loop {
            let line = read_body_line(reader).await?;
            upstream.write_all(&line).await?;
            let size = chunk_size(&line)
                .ok_or_else(|| malformed_chunked("a malformed chunk-size line"))?;
            if size == 0 {
                loop {
                    let line = read_body_line(reader).await?;
                    upstream.write_all(&line).await?;
                    if line.trim_ascii().is_empty() {
                        return Ok(());
                    }
                }
            }
            forward_exact(reader, upstream, size).await?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
            if &crlf != b"\r\n" {
                return Err(malformed_chunked("chunk data not followed by CRLF"));
            }
            upstream.write_all(&crlf).await?;
        },
    }
}

/// Copies exactly `length` bytes from `reader` to `upstream`.
///
/// # Errors
///
/// Errors if the client ends before `length` bytes, or a write fails.
async fn forward_exact<R, W>(reader: &mut R, upstream: &mut W, length: u64) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let copied = tokio::io::copy(&mut (&mut *reader).take(length), upstream).await?;
    if copied < length {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the client ended mid-body",
        ));
    }
    Ok(())
}

/// One line of a chunked body (a chunk-size line or a trailer), with its
/// terminator, bounded by [`MAX_BODY_LINE`].
///
/// # Errors
///
/// Errors if the line is unterminated within the bound, or the read fails.
async fn read_body_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    (&mut *reader)
        .take(MAX_BODY_LINE)
        .read_until(b'\n', &mut line)
        .await?;
    if !line.ends_with(b"\n") {
        return Err(malformed_chunked("an unterminated or overlong line"));
    }
    Ok(line)
}

fn chunk_size(line: &[u8]) -> Option<u64> {
    let digits = line
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

fn malformed_chunked(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("chunked request body: {what}"),
    )
}

/// One header line rebuilt to carry only `tokens`, keeping the original name's case and the line's
/// terminator.
#[expect(
    clippy::indexing_slicing,
    reason = "`body` is `line` less a suffix, so its length starts a valid slice"
)]
fn rewritten_header<'a>(line: &'a [u8], name: &'a [u8], tokens: &[&[u8]]) -> Vec<u8> {
    let body = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line);
    let terminator = &line[body.len()..];
    let mut out = Vec::with_capacity(line.len());
    out.extend_from_slice(name);
    out.push(b':');
    out.push(b' ');
    for (i, token) in tokens.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(token);
    }
    out.extend_from_slice(terminator);
    out
}

/// Reads from `client` up to and including the end-of-head marker (`\r\n\r\n`),
/// returning the buffered head.
///
/// # Errors
///
/// Errors if the head exceeds [`MAX_HEAD`] or the stream ends before the marker.
async fn read_head<C: AsyncRead + Unpin>(client: &mut C) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "stream ended before end of request head",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head exceeded the maximum size",
            ));
        }
    }
}

async fn write_status<C: AsyncWrite + Unpin>(client: &mut C, status: &str) -> io::Result<()> {
    let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    client.write_all(response.as_bytes()).await
}

/// Writes the status line and a plain-text body carrying the reason, the same wording the refusal's warn line
/// records, so a refused client reads why. A port the box never published answers `403`, which differs from the
/// instant connection-refused of a declared port with nothing listening yet.
async fn write_refusal_status<C: AsyncWrite + Unpin>(
    client: &mut C,
    status: &str,
    reason: &str,
) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reason}",
        reason.len(),
    );
    client.write_all(response.as_bytes()).await
}

/// Emits the refusal warn line with the host asked for, when the head carried one, the reason and the status.
/// A refusal whose host resolved is logged by its own call site, which adds the session.
fn log_refusal(host: Option<&str>, reason: &str, status: &str) {
    match host {
        Some(host) => tracing::warn!(
            component = "dns-proxy",
            host,
            reason,
            status,
            "refused a proxied request"
        ),
        None => tracing::warn!(
            component = "dns-proxy",
            reason,
            status,
            "refused a proxied request"
        ),
    }
}

/// Spawns a backend that answers every connection with a fixed `200 OK` and closes, returning its port. It
/// listens at `0.0.0.0`, as a host-address box must for its name to reach it. Shared with the rpc module's
/// tests.
#[cfg(test)]
pub(crate) async fn spawn_backend() -> u16 {
    let backend = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let port = backend.local_addr().unwrap().port();
    crate::traced::spawn(async move {
        while let Ok((mut sock, _)) = backend.accept().await {
            crate::traced::spawn(async move {
                let mut scratch = [0u8; 1024];
                let _ = sock.read(&mut scratch).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });
    port
}

/// Drives the proxy with a `GET` carrying `Host: <authority>` and returns the raw response. Shared with the
/// rpc module's tests.
#[cfg(test)]
pub(crate) async fn proxy_get(proxy_addr: SocketAddr, authority: &str) -> String {
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::SocketAddrV4;
    use std::sync::{Mutex, RwLock};

    use boxes::core::egress::{self, FrameVerdict};
    use boxes::{BoxPolicy, EgressPolicy, IngressPolicy, IpProto, PortMapping, SessionId};
    use tokio::net::TcpSocket;

    use crate::net::SwitchSubnet;
    use crate::net::dns::DEFAULT_HOST_ID;
    use crate::net::policy::Direction;
    use crate::net::switch::{
        BoxGate, NO_INGRESS_MAPPING_RULE, ProxiedRequest, Refusal, declared_request_ports,
        proxied_request_verdict,
    };
    use crate::test_harness::CaptureWriter;

    #[tokio::test]
    async fn host_header_routes_through_proxy_then_not_found_after_deregister() {
        let backend_port = spawn_backend().await;

        let shared = Arc::new(RwLock::new(HostnameRegistry::new("dev", false)));
        shared
            .write()
            .unwrap()
            .register_host_net(SessionId::nil(), "myservice");
        let router = Router::new(Arc::clone(&shared), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let authority = format!("myservice.min.internal:{backend_port}");
        let routed = proxy_get(proxy_addr, &authority).await;
        assert!(
            routed.contains("200 OK"),
            "expected a routed 200, got: {routed}"
        );

        shared.write().unwrap().deregister("myservice");
        let not_found = proxy_get(proxy_addr, &authority).await;
        assert!(
            not_found.contains("502 Bad Gateway"),
            "expected a gateway error after deregister, got: {not_found}"
        );
    }

    /// A request still routes after the answerer is bound and the reserved local range is present, so a client
    /// that captured `HTTP(S)_PROXY` at activation keeps working.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn proxy_keeps_serving_after_supersession() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::time::Duration;

        use tempfile::TempDir;

        let dir = TempDir::new().unwrap();
        let state =
            crate::server::ServerStateHandle::new(crate::server::test_config(dir.path()), None)
                .await
                .unwrap();

        let compressed =
            crate::server::RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20));
        crate::server::retry_zone_answerer_until_serving(
            state.clone(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            compressed,
        )
        .await;
        let answerer_port = state
            .zone_answerer_port()
            .await
            .expect("the answerer's driver records the port it bound");
        assert_ne!(
            answerer_port, 0,
            "the recorded answerer port is the bind the replies report as bound"
        );

        let range_present = crate::net::loopback::probe().present();
        assert!(
            range_present,
            "the reserved local range must be present on this host for the native condition \
             to hold here"
        );

        let backend_port = spawn_backend().await;
        let shared = Arc::new(RwLock::new(HostnameRegistry::new("dev", false)));
        shared
            .write()
            .unwrap()
            .register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::clone(&shared), proxied_request_verdict);
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let routed = proxy_get(proxy_addr, &format!("web.min.internal:{backend_port}")).await;
        assert!(
            routed.contains("200 OK"),
            "the native condition holds — answerer bound on {answerer_port}, range present — \
             and the proxy still routes: {routed}"
        );
    }

    /// On a VM host an own-address box's name routes to its lease, with the requested port translated through
    /// the ingress declaration. The lease is loopback so the upstream is connectable. A `HostNet` box still
    /// routes to host loopback at the raw port.
    #[tokio::test]
    async fn proxy_routes_min_internal_for_own_ip_session_on_vm_host() {
        let backend_port = spawn_backend().await;
        let lease = Ipv4Addr::LOCALHOST;
        let mut ports = BTreeMap::new();
        ports.insert(18080, backend_port);

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(SessionId::nil(), "web", lease, ports);
        reg.register_host_net(SessionId::nil(), "static");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        assert_eq!(
            router.route("web.min.internal:18080"),
            Some(SocketAddr::new(IpAddr::V4(lease), backend_port))
        );
        assert_eq!(
            router.route("static.min.internal:18080"),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18080))
        );

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let routed = proxy_get(proxy_addr, "web.min.internal:18080").await;
        assert!(
            routed.contains("200 OK"),
            "expected the own-address box's published port to reach its internal listener, got: {routed}"
        );
    }

    /// A request naming a port the ingress declaration does not publish, or the internal port behind the map,
    /// is refused with `403 Forbidden` and a warn line instead of dialed, because a dropped SYN is a silent
    /// connect hang.
    #[tokio::test]
    async fn proxy_refuses_an_unpublished_port_and_logs_why() {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        let mut ports = BTreeMap::new();
        ports.insert(18080, 8080);
        reg.report_own_address(SessionId::nil(), "web", Ipv4Addr::LOCALHOST, ports);
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        assert_eq!(
            router.route("web.min.internal:18080"),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080))
        );
        assert_eq!(
            router.route("web.min.internal:8080"),
            None,
            "the internal port behind the map is not itself addressable"
        );
        assert_eq!(router.route("web.min.internal:9000"), None);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let refused = proxy_get(proxy_addr, "web.min.internal:9000").await;
        assert!(
            refused.contains("403 Forbidden"),
            "expected the unpublished port to be refused, got: {refused}"
        );
        assert!(
            refused.contains("the box has not published this port"),
            "expected the refusal's body to say the port is not published, got: {refused}"
        );

        drop(_guard);
        let logged = buf.contents();
        assert!(
            logged.contains(r#"host="web.min.internal""#),
            "expected the refusal to name the host, got: {logged}"
        );
        assert!(
            logged.contains(r#"session="web""#),
            "expected the refusal to name the resolved session, got: {logged}"
        );
        assert!(
            logged.contains("port=9000"),
            "expected the refusal to name the blocked port, got: {logged}"
        );
        assert!(
            logged.contains("the box has not published this port"),
            "expected the unpublished-port reason, got: {logged}"
        );
        assert!(
            logged.contains(r#"status="403 Forbidden""#),
            "expected the refusal to name the status it sent, got: {logged}"
        );
    }

    /// A request to a port that only a `127.0.0.1` listener holds is refused with `403 Forbidden` before
    /// anything is dialed. The same port at `0.0.0.0` is forwarded.
    #[tokio::test]
    async fn proxy_refuses_loopback_only_host_address_port() {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let host_service = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let host_port = host_service.local_addr().unwrap().port();

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let refused = proxy_get(proxy_addr, &format!("web.min.internal:{host_port}")).await;
        assert!(
            refused.starts_with("HTTP/1.1 403 Forbidden"),
            "a loopback-only port is refused, got: {refused}"
        );
        assert!(
            refused.ends_with(LOOPBACK_ONLY_LISTENER_REASON),
            "the refusal's body tells the user to bind to 0.0.0.0, got: {refused}"
        );
        assert_eq!(
            LOOPBACK_ONLY_LISTENER_REASON,
            "The box listens on this port at 127.0.0.1 only. Bind it to 0.0.0.0 to reach it by name."
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), host_service.accept())
                .await
                .is_err(),
            "the proxy never dials the 127.0.0.1 listener"
        );

        let backend = spawn_backend().await;
        let forwarded = proxy_get(proxy_addr, &format!("web.min.internal:{backend}")).await;
        assert!(
            forwarded.contains("200 OK"),
            "a port a 0.0.0.0 listener holds is forwarded, got: {forwarded}"
        );

        drop(_guard);
        let logged = buf.contents();
        let line = logged
            .lines()
            .find(|line| line.contains("network policy violation"))
            .unwrap_or_else(|| panic!("a refusal line is logged, got: {logged}"));
        assert!(
            line.contains(r#"rule_matched="loopback-only listener""#),
            "the refusal line names the rule, got: {line}"
        );
        assert!(
            line.contains(r#"session="web""#) && line.contains(&format!("port={host_port}")),
            "the refusal line names the box and the port, got: {line}"
        );
    }

    /// The three-label name routes to the same entry as the two-label one and logs a deprecation notice.
    #[test]
    fn legacy_local_zone_routes_with_deprecation() {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
        assert_eq!(router.route("web.local.min.internal:8080"), Some(loopback));
        assert_eq!(router.route("web.min.internal:8080"), Some(loopback));

        drop(_guard);
        let logged = buf.contents();
        assert!(
            logged.contains(r#"two_label="web.min.internal""#),
            "expected the deprecation notice to name the two-label form, got: {logged}"
        );
        assert!(
            logged.contains("deprecated three-label hostname"),
            "expected the deprecation notice, got: {logged}"
        );
        assert!(
            !logged.contains(r#"two_label="web.local""#)
                && !logged.contains(r#"host="web.min.internal""#),
            "the notice is for the legacy request only, got: {logged}"
        );
    }

    /// Every refusal is logged with the host asked for, the reason and the status sent. The head-timeout
    /// refusal shares the helper, and its 30-second bound makes it impractical to drive here.
    #[tokio::test]
    async fn proxy_refusal_is_logged_with_reason() {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        // A just-released address makes the connect refusal deterministic.
        let dead_port = {
            let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            held.local_addr().unwrap().port()
        };

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let no_route = proxy_get(proxy_addr, "ghost.min.internal").await;
        assert!(
            no_route.contains("502 Bad Gateway"),
            "expected a no-route gateway error, got: {no_route}"
        );

        let refused = proxy_get(proxy_addr, &format!("web.min.internal:{dead_port}")).await;
        assert!(
            refused.contains("502 Bad Gateway"),
            "expected a connect-failure gateway error, got: {refused}"
        );

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(b"this is not http\r\n\r\n").await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let bad = String::from_utf8_lossy(&response).into_owned();
        assert!(
            bad.contains("400 Bad Request"),
            "expected a bad-request refusal, got: {bad}"
        );

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(b"GET https://web.min.internal/ HTTP/1.1\r\nHost: web.min.internal\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let https = String::from_utf8_lossy(&response).into_owned();
        assert!(
            https.contains("400 Bad Request"),
            "expected an https absolute-form refusal, got: {https}"
        );

        drop(_guard);
        let logged = buf.contents();

        assert!(
            logged.contains("absolute-form https:// target"),
            "expected the https refusal reason, got: {logged}"
        );

        assert!(
            logged.contains(r#"host="ghost.min.internal""#),
            "expected the no-route refusal to name the host, got: {logged}"
        );
        assert!(
            logged.contains("no live box owns this hostname"),
            "expected the no-route reason, got: {logged}"
        );

        assert!(
            logged.contains(r#"session="web""#),
            "expected the connect-failure refusal to name the resolved session, got: {logged}"
        );
        assert!(
            logged.contains("the upstream box refused the connection"),
            "expected the connect-failure reason, got: {logged}"
        );

        assert!(
            logged.contains("unparseable request head"),
            "expected the bad-request reason, got: {logged}"
        );

        assert!(
            logged.matches(r#"status="502 Bad Gateway""#).count() >= 2,
            "expected both gateway refusals to name the status, got: {logged}"
        );
        assert!(
            logged.contains(r#"status="400 Bad Request""#),
            "expected the bad-request refusal to name the status, got: {logged}"
        );
    }

    /// A dead lease drops the SYN silently, so a stalled dial is answered with `504 Gateway Timeout` after
    /// [`UPSTREAM_DIAL_TIMEOUT`]. The stalled upstream is a loopback listener whose accept queue is full, so
    /// Linux drops every further SYN.
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn proxy_answers_504_when_the_upstream_dial_stalls() {
        // At 0.0.0.0, as a host-address box must listen to be reached by
        // name, and dialed on loopback.
        let stalled = TcpSocket::new_v4().unwrap();
        stalled
            .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            .unwrap();
        let stalled = stalled.listen(0).unwrap();
        let stalled_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            stalled.local_addr().unwrap().port(),
        );

        // Blocking std dials on real time, which the paused clock does not touch.
        let mut held = Vec::new();
        loop {
            match std::net::TcpStream::connect_timeout(&stalled_addr, Duration::from_millis(250)) {
                Ok(stream) => held.push(stream),
                Err(error) => {
                    assert_eq!(
                        error.kind(),
                        io::ErrorKind::TimedOut,
                        "expected a stalled dial once the accept queue is full"
                    );
                    break;
                }
            }
            assert!(held.len() < 64, "the accept queue never filled");
        }

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        // An in-memory client leaves the stalled dial as the only real socket.
        let (mut client, proxy_side) = tokio::io::duplex(1024);
        let request = format!(
            "GET / HTTP/1.1\r\nHost: web.min.internal:{}\r\n\r\n",
            stalled_addr.port()
        );
        client.write_all(request.as_bytes()).await.unwrap();

        let started = tokio::time::Instant::now();
        tokio::time::timeout(
            Duration::from_secs(60),
            handle_connection_io(proxy_side, None, None, &router),
        )
        .await
        .expect("the proxy must bound the upstream dial, not wait out the SYN retries")
        .unwrap();
        assert!(
            started.elapsed() >= UPSTREAM_DIAL_TIMEOUT,
            "the 504 must come from the dial timeout, after {:?}",
            started.elapsed()
        );

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.contains("504 Gateway Timeout"),
            "expected a gateway timeout for a stalled dial, got: {response}"
        );
        drop(held);
    }

    #[tokio::test]
    async fn bind_failure_warns_dns_proxy_unavailable() {
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = held.local_addr().unwrap();

        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let listener = bind_listener(addr).await;
        drop(guard);

        let failure = listener.expect_err("a bind to a held address must fail");
        assert!(
            failure.reported().contains("could not bind"),
            "the failure must name the bind failure, got: {}",
            failure.reported()
        );
        let logged = buf.contents();
        assert!(
            logged.is_empty(),
            "bind_listener must not log on failure; the caller owns the log line, got: {logged}"
        );
    }

    /// A real bind's failure carries its OS error's kind, so the busy-port predicate holds under both libcs.
    /// musl reads `EADDRINUSE` as "Address in use" and glibc as "Address already in use".
    #[tokio::test]
    async fn busy_port_predicate_matches_the_error_kind_not_the_text() {
        for text in ["Address already in use", "Address in use"] {
            let failure = BindFailure {
                reason: format!("the daemon could not bind 127.0.0.1:7654: {text}"),
                remedy: "free the listen address".to_owned(),
                kind: io::ErrorKind::AddrInUse,
            };
            assert!(
                failure.is_addr_in_use(),
                "an EADDRINUSE is busy whatever its libc renders, got: {text}"
            );
        }

        // A report whose text carries the busy phrase is not busy when the kernel said otherwise.
        let not_busy = BindFailure {
            reason: "the daemon could not bind 192.0.2.1:7654: Cannot assign requested \
                 address — not Address already in use"
                .to_owned(),
            remedy: "free the listen address".to_owned(),
            kind: io::ErrorKind::AddrNotAvailable,
        };
        assert!(
            !not_busy.is_addr_in_use(),
            "a non-busy bind failure must not read as busy, whatever its text"
        );

        let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = held.local_addr().unwrap();
        let failure = bind_listener(addr)
            .await
            .expect_err("a bind to a held address must fail");
        drop(held);
        assert_eq!(
            failure.kind,
            io::ErrorKind::AddrInUse,
            "a held listen address must report EADDRINUSE, got: {:?}",
            failure.kind
        );
    }

    /// The bind is the platform default: `SO_REUSEADDR` on Unix, never `SO_REUSEPORT`. A second bind to a port
    /// an active listener holds still fails with `EADDRINUSE`. `SO_REUSEPORT` is read off the bound socket,
    /// because the kernel's answer is the pin.
    #[tokio::test]
    async fn proxy_bind_refuses_a_port_already_held_on_loopback() {
        use std::os::fd::AsRawFd as _;

        let held = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = held.local_addr().unwrap();
        let failure = bind_listener(addr)
            .await
            .expect_err("a held port must be refused, not shared");
        assert_eq!(
            failure.kind,
            io::ErrorKind::AddrInUse,
            "the refused bind must report the kernel's EADDRINUSE, got: {}",
            failure.reported()
        );
        assert!(
            failure.reported().contains("could not bind"),
            "the refusal must be the surfaced error the reports carry, got: {}",
            failure.reported()
        );
        drop(held);

        // `SO_REUSEPORT` is read off the socket as a defence against a default that ever changes.
        let listener = bind_listener((IpAddr::V4(Ipv4Addr::LOCALHOST), 0).into())
            .await
            .expect("a free loopback port binds");
        let value = socket_option(listener.as_raw_fd(), libc::SO_REUSEPORT);
        assert_eq!(
            value, 0,
            "the proxy's listener must never bind with SO_REUSEPORT, got {value}"
        );
    }

    /// A restart rebinds the documented port over the `TIME_WAIT` sockets the previous run's accepted
    /// connections left, which is `SO_REUSEADDR`'s one effect on Linux. The control bind carries `SO_REUSEADDR`
    /// off and is refused the port, which proves the `TIME_WAIT` tuple is held and the rebind is not racing
    /// past it.
    #[tokio::test]
    async fn proxy_bind_rebinds_over_the_time_wait_a_restart_leaves() {
        // One accepted connection closed first by the listener's side leaves the listener's own address in
        // TIME_WAIT.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        drop(accepted);
        drop(client);
        drop(listener);

        // A bind with `SO_REUSEADDR` off is refused the port. The kernel moves the closed socket into
        // TIME_WAIT asynchronously, so poll for the refusal.
        let mut refused = false;
        for _ in 0..100 {
            let socket = TcpSocket::new_v4().unwrap();
            socket.set_reuseaddr(false).unwrap();
            match socket.bind(addr) {
                Ok(()) => drop(socket),
                Err(error) => {
                    assert_eq!(
                        error.kind(),
                        io::ErrorKind::AddrInUse,
                        "the TIME_WAIT port must refuse a no-reuse bind with EADDRINUSE, \
                         got: {error}"
                    );
                    refused = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            refused,
            "a bind with SO_REUSEADDR off was never refused, so the TIME_WAIT \
             tuple never formed and the rebind below proves nothing"
        );

        use std::os::fd::AsRawFd as _;
        let rebound = bind_listener(addr)
            .await
            .expect("a restart must rebind over the TIME_WAIT sockets its previous run left");
        let value = socket_option(rebound.as_raw_fd(), libc::SO_REUSEADDR);
        assert_eq!(
            value, 1,
            "the proxy's listener must bind with the platform-default SO_REUSEADDR on, \
             got {value}"
        );
    }

    /// Reads one `SOL_SOCKET` socket option off `fd`. Returns `-1` when the read fails, so the assertion that
    /// follows names the unreadable option.
    fn socket_option(fd: std::os::fd::RawFd, option: libc::c_int) -> libc::c_int {
        let mut value: libc::c_int = -1;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is a live socket this test owns and holds for the call;
        // `value` and `len` are the buffers the kernel writes into, both
        // correctly sized for one `c_int`.
        let status = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                std::ptr::addr_of_mut!(value).cast::<libc::c_void>(),
                std::ptr::addr_of_mut!(len),
            )
        };
        assert_eq!(status, 0, "reading the socket option must succeed");
        value
    }

    /// An absolute-form target's authority ends at its first `/` or `?`, and
    /// the rewrite keeps path and query, drops any fragment, and supplies the
    /// `/` an empty path needs, so a query-only target stays origin-form.
    #[test]
    fn absolute_form_targets_split_and_rewrite_to_origin_form() {
        let parsed =
            parse_request(b"GET http://web.min.internal?next=/a HTTP/1.1\r\nHost: x\r\n\r\n")
                .unwrap();
        assert_eq!(parsed.authority, "web.min.internal");
        // The scheme matches case-insensitively, and userinfo is not routed on.
        let parsed =
            parse_request(b"GET HTTP://u:p@web.min.internal:81/p HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(parsed.authority, "web.min.internal:81");

        let rewrite =
            |head: &[u8]| String::from_utf8(rewrite_absolute_form(head).into_owned()).unwrap();
        assert_eq!(
            rewrite(
                b"GET http://web.min.internal:8080/p?q=1#frag HTTP/1.1\r\nA: 1\r\nhost: x\r\n\r\nbody"
            ),
            "GET /p?q=1 HTTP/1.1\r\nHost: web.min.internal:8080\r\nA: 1\r\n\r\nbody"
        );
        assert_eq!(
            rewrite(b"GET http://web.min.internal?next=/a HTTP/1.1\r\n\r\n"),
            "GET /?next=/a HTTP/1.1\r\nHost: web.min.internal\r\n\r\n"
        );
        assert_eq!(
            rewrite(b"GET Http://web.min.internal HTTP/1.0\r\n\r\n"),
            "GET / HTTP/1.0\r\nHost: web.min.internal\r\n\r\n"
        );
        assert_eq!(
            rewrite(b"GET /already HTTP/1.1\r\n\r\n"),
            "GET /already HTTP/1.1\r\n\r\n"
        );
        // The rewrite leaves `Connection` and `Upgrade` alone, because the forward path sets them.
        assert_eq!(
            rewrite(
                b"GET http://web.min.internal/ws HTTP/1.1\r\n\
                  Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
            ),
            "GET /ws HTTP/1.1\r\nHost: web.min.internal\r\n\
             Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        );
        assert_eq!(
            rewrite(
                b"GET http://web.min.internal/ws HTTP/1.1\r\n\
                  Upgrade: websocket\r\nconnection: keep-alive , UPGRADE\r\n\r\n"
            ),
            "GET /ws HTTP/1.1\r\nHost: web.min.internal\r\n\
             Upgrade: websocket\r\nconnection: keep-alive , UPGRADE\r\n\r\n"
        );
        assert_eq!(
            rewrite(
                b"GET http://web.min.internal/ws HTTP/1.1\r\n\
                  Upgrade: websocket\r\nConnection: keep-alive\r\n\r\n"
            ),
            "GET /ws HTTP/1.1\r\nHost: web.min.internal\r\n\
             Upgrade: websocket\r\nConnection: keep-alive\r\n\r\n"
        );
        assert_eq!(
            rewrite(b"GET http://web.min.internal/ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n"),
            "GET /ws HTTP/1.1\r\nHost: web.min.internal\r\nUpgrade: websocket\r\n\r\n"
        );
    }

    /// Body bytes the head read buffered past the end-of-head marker are not
    /// decoded as text: a non-UTF-8 body still parses, and the rewrite
    /// forwards it byte for byte.
    #[test]
    fn absolute_form_with_non_utf8_buffered_body_parses_and_rewrites() {
        let head: &[u8] = b"POST http://web.min.internal/u HTTP/1.1\r\n\
              Content-Length: 3\r\n\r\n\xff\xfe\x00";
        let parsed = parse_request(head).expect("a non-UTF-8 body must not fail the parse");
        assert!(matches!(parsed.kind, RequestKind::Forward));
        assert_eq!(parsed.authority, "web.min.internal");
        let expected: &[u8] = b"POST /u HTTP/1.1\r\nHost: web.min.internal\r\n\
              Content-Length: 3\r\n\r\n\xff\xfe\x00";
        assert_eq!(rewrite_absolute_form(head).as_ref(), expected);
    }

    /// An absolute-form `https://` target is refused, whatever the scheme's
    /// case: the upstream leg is plain TCP. `http://` and `CONNECT` are not.
    #[test]
    fn https_absolute_form_is_detected_for_refusal() {
        assert!(is_https_absolute_form(
            b"GET https://web.min.internal/ HTTP/1.1\r\n\r\n"
        ));
        assert!(is_https_absolute_form(
            b"GET HTTPS://web.min.internal/ HTTP/1.1\r\n\r\n"
        ));
        assert!(!is_https_absolute_form(
            b"GET http://web.min.internal/ HTTP/1.1\r\n\r\n"
        ));
        assert!(!is_https_absolute_form(
            b"CONNECT web.min.internal:443 HTTP/1.1\r\n\r\n"
        ));
        assert!(!is_https_absolute_form(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(split_absolute_form("https://web.min.internal/").is_none());
    }

    #[test]
    fn parse_request_reads_connect_and_host_authorities() {
        let connect = parse_request(b"CONNECT web.min.internal:443 HTTP/1.1\r\n\r\n").unwrap();
        assert!(matches!(connect.kind, RequestKind::Connect));
        assert_eq!(connect.authority, "web.min.internal:443");

        let forward =
            parse_request(b"GET / HTTP/1.1\r\nHost: web.min.internal:8080\r\n\r\n").unwrap();
        assert!(matches!(forward.kind, RequestKind::Forward));
        assert_eq!(forward.authority, "web.min.internal:8080");
    }

    // Whatever the method, path, header casing or padding, the parser reads back the authority the head was
    // built with.
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn property_check_runs(
            host in r"[a-z0-9-]{1,8}(\.[a-z0-9-]{1,8}){0,3}",
            port in any::<u16>(),
            method in prop::sample::select(vec![
                "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH",
            ]),
            path in r"/[!-~]{0,16}",
            header_name in prop::sample::select(vec!["Host", "host", "HOST", "hOsT"]),
            pad in prop::sample::select(vec!["", " ", "  ", "\t"]),
        ) {
            let authority = format!("{host}:{port}");

            let connect_head = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            let connect = parse_request(connect_head.as_bytes())
                .expect("a CONNECT head carrying an authority must parse");
            prop_assert!(matches!(connect.kind, RequestKind::Connect));
            prop_assert_eq!(connect.authority, authority.as_str());

            let forward_head = format!(
                "{method} {path} HTTP/1.1\r\n{header_name}:{pad}{authority}{pad}\r\n\r\n"
            );
            let forward = parse_request(forward_head.as_bytes())
                .expect("a forward head carrying a Host header must parse");
            prop_assert!(matches!(forward.kind, RequestKind::Forward));
            prop_assert_eq!(forward.authority, authority);
        }
    }

    /// A client configured with `HTTP_PROXY` sends an absolute-form target. The proxy routes it by the URI
    /// authority and rewrites the request line to origin-form before forwarding.
    #[tokio::test]
    async fn forward_proxy_rewrites_absolute_form_target_to_origin_form() {
        let backend = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let received_bg = Arc::clone(&received);
        crate::traced::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            received_bg.lock().unwrap().extend_from_slice(&buf[..n]);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let mut reg = HostnameRegistry::new("dev", false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let request_line = format!("GET http://web.min.internal:{backend_port}/path HTTP/1.1");
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                format!("{request_line}\r\nHost: web.min.internal:{backend_port}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(
            String::from_utf8_lossy(&response).contains("200 OK"),
            "expected the absolute-form request to route, got: {}",
            String::from_utf8_lossy(&response)
        );

        let upstream_head = String::from_utf8(received.lock().unwrap().clone()).unwrap();
        assert!(
            upstream_head.starts_with("GET /path HTTP/1.1"),
            "expected absolute-form target rewritten to origin-form, got: {upstream_head}"
        );
    }

    /// An absolute-form request whose URI authority differs from the `Host:` header routes by the URI
    /// authority (RFC 9112 §3.2.3), and the forwarded head carries the URI authority as `Host:`.
    #[tokio::test]
    async fn absolute_form_uri_authority_overrides_host_header() {
        let backend = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let received_bg = Arc::clone(&received);
        crate::traced::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            received_bg.lock().unwrap().extend_from_slice(&buf[..n]);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let mut reg = HostnameRegistry::new("dev", false);
        // Registers the URI authority's host, not the `Host:` header's.
        reg.register_host_net(SessionId::nil(), "real");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                format!(
                    "GET http://real.min.internal:{backend_port}/data HTTP/1.1\r\n\
                     Host: other.min.internal:{backend_port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(
            String::from_utf8_lossy(&response).contains("200 OK"),
            "expected the absolute-form request to route by URI authority, got: {}",
            String::from_utf8_lossy(&response)
        );

        let upstream_head = String::from_utf8(received.lock().unwrap().clone()).unwrap();
        assert!(
            upstream_head.starts_with("GET /data HTTP/1.1"),
            "expected origin-form target, got: {upstream_head}"
        );
        assert!(
            upstream_head.contains(&format!("\r\nHost: real.min.internal:{backend_port}\r\n")),
            "expected Host: replaced by the URI authority, got: {upstream_head}"
        );
        assert!(
            !upstream_head.contains("other.min.internal"),
            "expected the received Host: dropped, got: {upstream_head}"
        );
    }

    /// A plain `GET` routes through `serve`, and a TLS ClientHello draws no response bytes.
    #[tokio::test]
    async fn proxy_serves_http_only() {
        let backend_port = spawn_backend().await;
        let mut reg = HostnameRegistry::new("dev", false);
        reg.register_host_net(SessionId::nil(), "mysvc");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let authority = format!("mysvc.min.internal:{backend_port}");
        client
            .write_all(format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response_str = String::from_utf8_lossy(&response);
        assert!(
            response_str.contains("200 OK"),
            "expected the plain-HTTP request to route, got: {response_str}"
        );

        // A ClientHello never ends an HTTP head. Half-closing the write side makes `read_head` hit EOF, and
        // nothing may come back.
        let mut tls_client = TcpStream::connect(proxy_addr).await.unwrap();
        tls_client
            .write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00])
            .await
            .unwrap();
        tls_client.shutdown().await.unwrap();
        let mut tls_response = Vec::new();
        tls_client.read_to_end(&mut tls_response).await.unwrap();
        assert!(
            tls_response.is_empty(),
            "the proxy must serve plain HTTP only; a TLS handshake must draw no \
             response bytes, got: {:?}",
            String::from_utf8_lossy(&tls_response)
        );
    }

    /// A connection that opens with the HTTP/2 prior-knowledge preface is closed with no response bytes and
    /// logged as a refusal. A plain HTTP/1.1 request on the same listener still routes.
    #[tokio::test]
    async fn hostname_proxy_closes_h2_preface() {
        let backend_port = spawn_backend().await;
        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let (buf, guard) = capture_logs();

        // The head the proxy buffers ends at the `\r\n\r\n` inside the preface.
        let mut h2 = TcpStream::connect(proxy_addr).await.unwrap();
        h2.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        h2.read_to_end(&mut response).await.unwrap();
        assert!(
            response.is_empty(),
            "an HTTP/2 prior-knowledge connection must draw no response bytes, got {:?}",
            String::from_utf8_lossy(&response)
        );

        drop(guard);
        let logged = buf.contents();
        assert!(
            logged.contains("the proxy routes HTTP/1.1 requests and CONNECT tunnels only"),
            "expected the h2 closure to be logged as a refusal, got: {logged}"
        );

        let routed = proxy_get(proxy_addr, &format!("web.min.internal:{backend_port}")).await;
        assert!(
            routed.contains("200 OK"),
            "a plain HTTP/1.1 request must still route after an h2 preface, got: {routed}"
        );
    }

    /// A request offering `Upgrade: h2c` is routed as HTTP/1.1: the `Upgrade: h2c` header, `HTTP2-Settings` and
    /// the `Connection` tokens naming them are stripped, and every other header arrives verbatim. A websocket
    /// upgrade passes through untouched.
    #[tokio::test]
    async fn hostname_proxy_strips_h2c_upgrade() {
        let (h2c_port, h2c_received) = spawn_recording_backend().await;
        let (ws_port, ws_received) = spawn_recording_backend().await;

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        // RFC 7540 §3.2's wire shape, with an unrelated header riding along.
        let request = format!(
            "GET / HTTP/1.1\r\n\
             Host: web.min.internal:{h2c_port}\r\n\
             Connection: Upgrade, HTTP2-Settings\r\n\
             Upgrade: h2c\r\n\
             HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAAA\r\n\
             X-Carried: along\r\n\
             \r\n"
        );
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(
            String::from_utf8_lossy(&response).contains("200 OK"),
            "expected the stripped request to route, got: {}",
            String::from_utf8_lossy(&response)
        );

        let head = String::from_utf8(h2c_received.lock().unwrap().clone()).unwrap();
        assert!(
            head.contains("GET / HTTP/1.1\r\nHost: web.min.internal:"),
            "expected the request line and host header verbatim, got: {head}"
        );
        assert!(
            head.contains("X-Carried: along\r\n"),
            "expected the headers the requirement does not name to arrive verbatim, got: {head}"
        );
        assert!(
            !head.to_ascii_lowercase().contains("h2c"),
            "the h2c offer must not reach the upstream, got: {head}"
        );
        assert!(
            !head.to_ascii_lowercase().contains("http2-settings"),
            "the HTTP2-Settings header must not reach the upstream, got: {head}"
        );
        assert!(
            head.to_ascii_lowercase().contains("connection: close"),
            "the proxy sets `Connection: close` on the stripped head so the upstream \
             closes after one response, got: {head}"
        );
        assert!(
            !head.to_ascii_lowercase().contains("upgrade"),
            "the stripped upgrade must not be named anywhere in the head, got: {head}"
        );

        let request = format!(
            "GET /chat HTTP/1.1\r\n\
             Host: web.min.internal:{ws_port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             \r\n"
        );
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(
            String::from_utf8_lossy(&response).contains("200 OK"),
            "expected the websocket upgrade to route, got: {}",
            String::from_utf8_lossy(&response)
        );
        let passthrough = String::from_utf8(ws_received.lock().unwrap().clone()).unwrap();
        assert!(
            passthrough.contains("Upgrade: websocket\r\nConnection: Upgrade\r\n"),
            "an upgrade that is not h2c must pass through untouched, got: {passthrough}"
        );
        assert!(
            passthrough.contains("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"),
            "expected the websocket headers verbatim, got: {passthrough}"
        );

        let mixed = strip_h2c_upgrade(
            b"GET / HTTP/1.1\r\nConnection: Upgrade, keep-alive\r\nUpgrade: websocket, h2c\r\n\r\n",
        );
        let mixed = String::from_utf8_lossy(&mixed);
        assert!(
            mixed.contains("Upgrade: websocket\r\n"),
            "expected the non-h2c offer to survive the strip, got: {mixed}"
        );
        assert!(
            mixed.contains("Connection: Upgrade, keep-alive\r\n"),
            "expected the surviving offer's Connection token to stay, got: {mixed}"
        );
        assert!(
            !mixed.to_ascii_lowercase().contains("h2c"),
            "the h2c token must go from a mixed offer, got: {mixed}"
        );

        let plain = b"GET / HTTP/1.1\r\nHost: web\r\n\r\nextra";
        assert_eq!(strip_h2c_upgrade(plain).as_ref(), plain.as_slice());
    }

    #[tokio::test]
    async fn proxy_closes_after_one_request_so_next_request_routes_independently() {
        let (box_a_port, box_a_received) = spawn_recording_backend().await;
        let (box_b_port, box_b_received) = spawn_recording_backend().await;

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "box-a");
        reg.register_host_net(SessionId::nil(), "box-b");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!(
            "GET / HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\nConnection: keep-alive\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let first = String::from_utf8_lossy(&response);
        assert!(
            first.contains("200 OK"),
            "expected the first request to route, got: {first}"
        );
        assert!(
            first.to_ascii_lowercase().contains("connection: close"),
            "expected the first response to carry `Connection: close`, got: {first}"
        );

        let box_a_head = String::from_utf8(box_a_received.lock().unwrap().clone()).unwrap();
        assert!(
            box_a_head.contains("Host: box-a.min.internal:"),
            "expected the first request to reach box-a, got: {box_a_head}"
        );
        let box_b_head = String::from_utf8(box_b_received.lock().unwrap().clone()).unwrap();
        assert!(
            box_b_head.is_empty(),
            "box-b must not have received anything yet, got: {box_b_head}"
        );

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!(
            "GET / HTTP/1.1\r\nHost: box-b.min.internal:{box_b_port}\r\nConnection: keep-alive\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let second = String::from_utf8_lossy(&response);
        assert!(
            second.contains("200 OK"),
            "expected the second request to route, got: {second}"
        );
        assert!(
            second.to_ascii_lowercase().contains("connection: close"),
            "expected the second response to carry `Connection: close`, got: {second}"
        );

        let box_b_head = String::from_utf8(box_b_received.lock().unwrap().clone()).unwrap();
        assert!(
            box_b_head.contains("Host: box-b.min.internal:"),
            "expected the second request to reach box-b, got: {box_b_head}"
        );
    }

    /// A bare-LF head is refused with 400 and nothing reaches the box, because an upstream that tolerates bare LF
    /// could end the head at `\n\n` and read the bytes after it as a second request.
    #[tokio::test]
    async fn bare_lf_request_head_is_refused_before_the_upstream_sees_it() {
        let (box_a_port, box_a_received) = spawn_recording_backend().await;

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "box-a");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!(
            "GET /a HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\nX: y\n\nGET /b HTTP/1.1\r\nHost: box-b.min.internal\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "expected a bare-LF head to be refused, got: {response}"
        );
        assert!(
            box_a_received.lock().unwrap().is_empty(),
            "the box must receive nothing of a refused head"
        );

        assert!(has_bare_lf(b"GET / HTTP/1.1\nHost: a\r\n\r\n"));
        assert!(has_bare_lf(b"\nGET / HTTP/1.1\r\n\r\n"));
        assert!(!has_bare_lf(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
    }

    #[tokio::test]
    async fn bare_lf_response_is_passed_through_when_the_upstream_closes() {
        let backend = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        crate::traced::spawn(async move {
            let (mut sock, _) = backend.accept().await.unwrap();
            let mut scratch = [0u8; 1024];
            let _ = sock.read(&mut scratch).await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\n\nhi").await;
        });

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!("GET / HTTP/1.1\r\nHost: web.min.internal:{backend_port}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"HTTP/1.1 200 OK\n\nhi");
    }

    #[tokio::test]
    async fn proxy_adds_connection_close_when_upstream_omits_it() {
        let backend = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        crate::traced::spawn(async move {
            while let Ok((mut sock, _)) = backend.accept().await {
                crate::traced::spawn(async move {
                    let mut scratch = [0u8; 1024];
                    let _ = sock.read(&mut scratch).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!("GET / HTTP/1.1\r\nHost: web.min.internal:{backend_port}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.contains("200 OK"),
            "expected the request to route, got: {text}"
        );
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "expected the proxy to add `Connection: close` when the upstream omits it, got: {text}"
        );
    }

    #[tokio::test]
    async fn proxy_passes_websocket_upgrade_through() {
        let backend = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        crate::traced::spawn(async move {
            while let Ok((mut sock, _)) = backend.accept().await {
                crate::traced::spawn(async move {
                    let mut scratch = [0u8; 2048];
                    let n = sock.read(&mut scratch).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&scratch[..n]);
                    if head.contains("Upgrade: websocket") {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 101 Switching Protocols\r\n\
                                  Upgrade: websocket\r\n\
                                  Connection: Upgrade\r\n\
                                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
                                  \r\n",
                            )
                            .await;
                        let mut frame = [0u8; 256];
                        let n = sock.read(&mut frame).await.unwrap_or(0);
                        let _ = sock.write_all(&frame[..n]).await;
                    }
                });
            }
        });

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!(
            "GET /chat HTTP/1.1\r\n\
             Host: web.min.internal:{backend_port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             \r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();

        let mut response = Vec::new();
        let mut buf = [0u8; 1024];
        let n = client.read(&mut buf).await.unwrap();
        response.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.contains("101 Switching Protocols"),
            "expected a 101 response, got: {text}"
        );
        assert!(
            text.contains("Connection: Upgrade"),
            "expected the 101 response to keep `Connection: Upgrade`, got: {text}"
        );
        assert!(
            !text.to_ascii_lowercase().contains("connection: close"),
            "the 101 response must not be rewritten to `Connection: close`, got: {text}"
        );

        let frame = b"\x82\x05hello";
        client.write_all(frame).await.unwrap();
        let mut echo = [0u8; 32];
        let n = client.read(&mut echo).await.unwrap();
        assert_eq!(
            &echo[..n],
            frame,
            "expected the websocket frame to echo back through the spliced tunnel"
        );
    }

    /// Ignores `Connection: close`. It records every byte the proxy forwards until the proxy closes its side,
    /// answers once the recorded bytes end with `answer_on` (after a `100 Continue` on its first read when `interim`),
    /// and keeps the connection alive.
    async fn spawn_keepalive_backend(
        answer_on: &'static [u8],
        interim: bool,
    ) -> (u16, Arc<Mutex<Vec<u8>>>) {
        let backend = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&received);
        crate::traced::spawn(async move {
            while let Ok((mut sock, _)) = backend.accept().await {
                let sink = Arc::clone(&sink);
                crate::traced::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let mut continued = !interim;
                    let mut answered = false;
                    loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let ends_on_answer = {
                            let mut seen = sink.lock().unwrap();
                            seen.extend_from_slice(&buf[..n]);
                            seen.ends_with(answer_on)
                        };
                        if !continued {
                            continued = true;
                            sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                                .await
                                .unwrap();
                        }
                        if !answered && ends_on_answer {
                            answered = true;
                            sock.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\
                                  Connection: keep-alive\r\n\r\nok",
                            )
                            .await
                            .unwrap();
                        }
                    }
                });
            }
        });
        (port, received)
    }

    async fn read_through(client: &mut TcpStream, marker: &[u8]) -> Vec<u8> {
        let mut seen = Vec::new();
        let mut byte = [0u8; 1];
        while !seen.ends_with(marker) {
            let n = client.read(&mut byte).await.unwrap();
            assert_ne!(n, 0, "the proxy closed before {marker:?}, got: {seen:?}");
            seen.push(byte[0]);
        }
        seen
    }

    async fn spawn_two_box_proxy() -> SocketAddr {
        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "box-a");
        reg.register_host_net(SessionId::nil(), "box-b");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));
        proxy_addr
    }

    #[tokio::test]
    async fn pipelined_request_for_another_box_never_reaches_the_first_box() {
        let (box_a_port, box_a_received) = spawn_keepalive_backend(b"\r\n\r\n", false).await;
        let (box_b_port, box_b_received) = spawn_recording_backend().await;
        let proxy_addr = spawn_two_box_proxy().await;

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let requests = format!(
            "GET /a HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\nConnection: keep-alive\r\n\r\n\
             GET /b HTTP/1.1\r\nHost: box-b.min.internal:{box_b_port}\r\nCookie: for-box-b\r\n\r\n"
        );
        client.write_all(requests.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response).to_ascii_lowercase();
        assert!(response.contains("200 ok"), "got: {response}");
        assert!(response.contains("connection: close"), "got: {response}");
        assert!(!response.contains("keep-alive"), "got: {response}");

        let box_a = String::from_utf8(box_a_received.lock().unwrap().clone()).unwrap();
        assert!(box_a.starts_with("GET /a "), "got: {box_a}");
        assert!(
            !box_a.contains("box-b") && !box_a.contains("GET /b"),
            "box-a must never see the request for box-b, got: {box_a}"
        );
        assert!(box_b_received.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn later_request_on_a_kept_connection_never_reaches_the_first_box() {
        let (box_a_port, box_a_received) = spawn_keepalive_backend(b"\r\n\r\n", false).await;
        let (box_b_port, box_b_received) = spawn_recording_backend().await;
        let proxy_addr = spawn_two_box_proxy().await;

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let first = format!("GET /a HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\n\r\n");
        client.write_all(first.as_bytes()).await.unwrap();
        let head = read_through(&mut client, b"\r\n\r\nok").await;
        let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
        assert!(head.contains("connection: close"), "got: {head}");

        let second = format!("GET /b HTTP/1.1\r\nHost: box-b.min.internal:{box_b_port}\r\n\r\n");
        drop(client.write_all(second.as_bytes()).await);
        drop(client.shutdown().await);
        let mut rest = Vec::new();
        drop(client.read_to_end(&mut rest).await);

        let box_a = String::from_utf8(box_a_received.lock().unwrap().clone()).unwrap();
        assert!(
            !box_a.contains("box-b") && !box_a.contains("GET /b"),
            "box-a must never see the request for box-b, got: {box_a}"
        );
        assert!(box_b_received.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn content_length_body_is_forwarded_whole_and_nothing_after_it() {
        let proxy_addr = spawn_two_box_proxy().await;
        let (box_a_port, box_a_received) = spawn_keepalive_backend(b"END", false).await;
        let body = format!("{}END", "x".repeat(64 * 1024));
        let first = format!(
            "POST /up HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\nConnection: close\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let second = "GET /b HTTP/1.1\r\nHost: box-b.min.internal\r\n\r\n";

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(first.as_bytes()).await.unwrap();
        client.write_all(second.as_bytes()).await.unwrap();
        let head = read_through(&mut client, b"\r\n\r\nok").await;
        assert!(String::from_utf8_lossy(&head).contains("200 OK"));
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();

        let box_a = String::from_utf8(box_a_received.lock().unwrap().clone()).unwrap();
        assert_eq!(box_a.len(), first.len());
        assert!(
            box_a == first,
            "box-a must get the request and its body exactly"
        );
    }

    #[tokio::test]
    async fn chunked_body_is_forwarded_through_its_trailer_and_nothing_after_it() {
        let proxy_addr = spawn_two_box_proxy().await;
        let (box_a_port, box_a_received) = spawn_keepalive_backend(b"\r\n\r\n", false).await;
        let first = format!(
            "POST /up HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\nConnection: close\r\n\
             Transfer-Encoding: chunked\r\n\r\n\
             5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nX-Trailer: t\r\n\r\n"
        );
        let second = "GET /b HTTP/1.1\r\nHost: box-b.min.internal\r\n\r\n";

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(first.as_bytes()).await.unwrap();
        client.write_all(second.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(String::from_utf8_lossy(&response).contains("200 OK"));

        let box_a = String::from_utf8(box_a_received.lock().unwrap().clone()).unwrap();
        assert_eq!(box_a, first, "box-a must get the chunked request exactly");
    }

    #[tokio::test]
    async fn final_response_after_100_continue_still_carries_close() {
        let proxy_addr = spawn_two_box_proxy().await;
        let (box_a_port, _received) = spawn_keepalive_backend(b"hello", true).await;
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let head = format!(
            "POST /up HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\n\
             Expect: 100-continue\r\nContent-Length: 5\r\n\r\n"
        );
        client.write_all(head.as_bytes()).await.unwrap();
        let interim = read_through(&mut client, b"\r\n\r\n").await;
        assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        client.write_all(b"hello").await.unwrap();
        let last = read_through(&mut client, b"\r\n\r\nok").await;
        let last = String::from_utf8_lossy(&last).to_ascii_lowercase();
        assert!(last.starts_with("http/1.1 200 ok"), "got: {last}");
        assert!(last.contains("connection: close"), "got: {last}");
        assert!(!last.contains("keep-alive"), "got: {last}");
        client.shutdown().await.unwrap();
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
    }

    #[tokio::test]
    async fn request_with_both_body_framings_is_refused() {
        let proxy_addr = spawn_two_box_proxy().await;
        let (box_a_port, box_a_received) = spawn_recording_backend().await;
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\n\
             Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert!(
            String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400 Bad Request"),
            "got: {}",
            String::from_utf8_lossy(&response)
        );
        assert!(box_a_received.lock().unwrap().is_empty());
    }

    /// Returns the response, the log lines, and whether the proxy dialed the box.
    async fn drive_toward_unanswered_box(head: impl Fn(u16) -> String) -> (String, String, bool) {
        let upstream = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, false);
        reg.register_host_net(SessionId::nil(), "web");
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let (buf, guard) = capture_logs();
        let (mut client, proxy_side) = tokio::io::duplex(1024);
        client.write_all(head(port).as_bytes()).await.unwrap();
        handle_connection_io(proxy_side, None, None, &router)
            .await
            .unwrap();
        drop(guard);

        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let dialed = tokio::time::timeout(Duration::from_millis(200), upstream.accept())
            .await
            .is_ok();
        (
            String::from_utf8_lossy(&response).into_owned(),
            buf.contents(),
            dialed,
        )
    }

    #[tokio::test]
    async fn request_with_two_host_headers_is_refused_before_dialing() {
        let (response, logged, dialed) = drive_toward_unanswered_box(|port| {
            format!(
                "GET / HTTP/1.1\r\nHost: web.min.internal:{port}\r\n\
                 host: other.min.internal:{port}\r\n\r\n"
            )
        })
        .await;
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {response}"
        );
        assert!(
            !dialed,
            "the proxy must not dial the box for an ambiguous head"
        );
        assert!(
            logged.contains("the request head has more than one Host header"),
            "expected the refusal to be logged with its reason, got: {logged}"
        );
    }

    #[tokio::test]
    async fn request_with_length_and_transfer_encoding_is_refused_before_dialing() {
        let (response, logged, dialed) = drive_toward_unanswered_box(|port| {
            format!(
                "POST / HTTP/1.1\r\nHost: web.min.internal:{port}\r\n\
                 Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            )
        })
        .await;
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {response}"
        );
        assert!(
            !dialed,
            "the proxy must not dial the box for an ambiguous head"
        );
        assert!(
            logged.contains("the request head has both Content-Length and Transfer-Encoding"),
            "expected the refusal to be logged with its reason, got: {logged}"
        );
    }

    #[tokio::test]
    async fn request_with_one_host_and_one_framing_header_still_routes() {
        let proxy_addr = spawn_two_box_proxy().await;
        let (box_a_port, box_a_received) = spawn_recording_backend().await;
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\n\
             Content-Length: 4\r\n\r\nping"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK"), "got: {response}");
        assert!(
            String::from_utf8_lossy(&box_a_received.lock().unwrap()).contains("Host: box-a"),
            "the box must receive the request"
        );
    }

    #[tokio::test]
    async fn request_with_differing_content_lengths_is_refused_before_dialing() {
        let (response, logged, dialed) = drive_toward_unanswered_box(|port| {
            format!(
                "POST / HTTP/1.1\r\nHost: web.min.internal:{port}\r\n\
                 Content-Length: 4\r\nContent-Length: 5\r\n\r\nping"
            )
        })
        .await;
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "got: {response}"
        );
        assert!(
            !dialed,
            "the proxy must not dial the box for an ambiguous head"
        );
        assert!(
            logged.contains("the request head has Content-Length values that differ"),
            "expected the refusal to be logged with its reason, got: {logged}"
        );
    }

    #[tokio::test]
    async fn request_with_identical_content_lengths_still_routes() {
        let proxy_addr = spawn_two_box_proxy().await;
        let (box_a_port, box_a_received) = spawn_recording_backend().await;
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let request = format!(
            "POST / HTTP/1.1\r\nHost: box-a.min.internal:{box_a_port}\r\n\
             Content-Length: 4\r\nContent-Length: 4\r\n\r\nping"
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK"), "got: {response}");
        assert!(
            String::from_utf8_lossy(&box_a_received.lock().unwrap()).contains("Host: box-a"),
            "the box must receive the request"
        );
    }

    #[test]
    fn ambiguous_head_flags_duplicate_host_and_dual_framing() {
        assert!(ambiguous_head(b"GET / HTTP/1.1\r\nHost: a\r\nHOST: b\r\n\r\n").is_some());
        assert!(
            ambiguous_head(
                b"POST / HTTP/1.1\r\nHost: a\r\ncontent-length: 1\r\n\
                  transfer-encoding: chunked\r\n\r\n"
            )
            .is_some()
        );
        assert!(ambiguous_head(b"GET http://a:80/ HTTP/1.1\r\nHost: a\r\n\r\n").is_none());
        assert!(
            ambiguous_head(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nHost: b\r\n")
                .is_none()
        );
    }

    #[test]
    fn request_body_framing() {
        let framing = |head: &[u8]| request_body(&head_lines(head));
        assert_eq!(
            framing(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
            Some(RequestBody::None)
        );
        assert_eq!(
            framing(b"POST / HTTP/1.1\r\ncontent-length: 12\r\n\r\n"),
            Some(RequestBody::Length(12))
        );
        assert_eq!(
            framing(b"POST / HTTP/1.1\r\nContent-Length: 3, 3\r\n\r\n"),
            Some(RequestBody::Length(3))
        );
        assert_eq!(
            framing(b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n"),
            Some(RequestBody::Chunked)
        );
        for refused in [
            &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"[..],
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: \r\n\r\n",
        ] {
            assert_eq!(
                framing(refused),
                None,
                "{}",
                String::from_utf8_lossy(refused)
            );
        }
        assert_eq!(chunk_size(b"1aF;name=value\r\n"), Some(0x1af));
        assert_eq!(chunk_size(b"0\r\n"), Some(0));
        assert_eq!(chunk_size(b"+5\r\n"), None);
        assert_eq!(chunk_size(b"\r\n"), None);
        assert_eq!(
            response_status(b"HTTP/1.1 101 Switching Protocols\r\n\r\n"),
            Some(101)
        );
        assert_eq!(response_status(b"HTTP/1.1 2000 Nope\r\n\r\n"), None);
    }

    const CALLER_LEASE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

    const OTHER_LEASE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

    #[tokio::test]
    async fn proxy_undeclared_port_refused_like_direct() {
        let backend_port = spawn_backend().await;

        let policy = BoxPolicy {
            egress: None,
            ingress: Some(IngressPolicy {
                port_mappings: vec![PortMapping {
                    external_port: 18080,
                    internal_port: backend_port,
                    proto: IpProto::Tcp,
                }],
                dynamic_allowed_range: None,
                dynamic_ingress: None,
            }),
            credentialed_upstream: None,
            quic443: None,
        };

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(
            SessionId::nil(),
            "web",
            Ipv4Addr::LOCALHOST,
            BTreeMap::from([(18080, backend_port)]),
        );
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let gate = BoxGate::for_session(
            "web".to_string(),
            Ipv4Addr::LOCALHOST,
            &policy,
            SwitchSubnet::default(),
            None,
        );
        assert!(
            gate.admits_direct_tcp(backend_port),
            "the declaration's own port is the one a direct connection terminates on"
        );
        assert!(
            !gate.admits_direct_tcp(9000),
            "the target's gate refuses a direct connection to an undeclared port"
        );

        let (buf, guard) = capture_logs();

        let routed = proxy_get(proxy_addr, "web.min.internal:18080").await;
        assert!(
            routed.contains("200 OK"),
            "expected the declared port to route, got: {routed}"
        );

        let refused = proxy_get(proxy_addr, "web.min.internal:9000").await;
        assert!(
            refused.contains("403 Forbidden"),
            "expected the undeclared port to be refused, got: {refused}"
        );

        drop(guard);
        let logged = buf.contents();
        assert!(
            logged.contains(r#"session="web""#),
            "expected the refusal to name the target, got: {logged}"
        );
        assert!(
            logged.contains("port=9000"),
            "expected the refusal to name the undeclared port, got: {logged}"
        );
        assert!(
            logged.contains(&format!("rule_matched=\"{NO_INGRESS_MAPPING_RULE}\"")),
            "the proxied refusal must carry the same rule a direct connection's \
             drop logs, got: {logged}"
        );
        assert!(
            logged.contains("direction=ingress"),
            "expected the refusal to carry the ingress direction, got: {logged}"
        );
        assert!(
            logged.contains("the box has not published this port"),
            "expected the undeclared-port reason, got: {logged}"
        );
        assert!(
            logged.contains(r#"status="403 Forbidden""#),
            "expected the refusal to name the status it sent, got: {logged}"
        );
        assert!(
            logged.contains(r#"route_source="none""#),
            "expected the refusal to say the port has no route source, got: {logged}"
        );
    }

    /// The live-gate table is process-wide, so no other test may use this address.
    #[cfg(target_os = "linux")]
    const RUNTIME_LEASE: Ipv4Addr = Ipv4Addr::new(127, 0, 71, 1);

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn proxy_forwards_runtime_published_port() {
        let backend_port = spawn_backend_on(RUNTIME_LEASE, "runtime").await;
        let subnet = SwitchSubnet::default();

        let target = SessionId::parse_str("00000000-0000-0000-0000-000000000071").unwrap();
        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(target, "rtweb", RUNTIME_LEASE, BTreeMap::new());
        let router = Router::new(Arc::new(RwLock::new(reg)), proxied_request_verdict);

        let gate = Arc::new(BoxGate::for_session(
            "rtweb".to_string(),
            RUNTIME_LEASE,
            &BoxPolicy::default(),
            subnet,
            None,
        ));
        crate::net::switch::register_live_gate_for_test(RUNTIME_LEASE, &gate);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));
        let authority = format!("rtweb.min.internal:{backend_port}");

        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);

        assert!(!gate.admits_tcp(backend_port));
        let before = proxy_get(proxy_addr, &authority).await;
        assert!(
            before.contains("403 Forbidden"),
            "an unpublished port is refused before the publish, got: {before}"
        );

        gate.admit_exposed(backend_port);
        assert!(gate.admits_tcp(backend_port));
        let exposed = proxy_get(proxy_addr, &authority).await;
        assert!(
            exposed.contains("200 OK") && exposed.ends_with("runtime"),
            "an exposed port opens through the proxy, got: {exposed}"
        );

        gate.withdraw_exposed(backend_port);
        assert!(!gate.admits_tcp(backend_port));
        let revoked = proxy_get(proxy_addr, &authority).await;
        assert!(
            revoked.contains("403 Forbidden"),
            "a withdrawn expose is refused, got: {revoked}"
        );

        gate.admit_published(backend_port);
        let listened = proxy_get(proxy_addr, &authority).await;
        assert!(
            listened.contains("200 OK") && listened.ends_with("runtime"),
            "a listen-published port opens through the proxy, got: {listened}"
        );
        gate.withdraw_published(backend_port);
        let closed = proxy_get(proxy_addr, &authority).await;
        assert!(
            closed.contains("403 Forbidden"),
            "a closed listener's port is refused, got: {closed}"
        );

        drop(guard);
        let logged = buf.contents();
        let forwarded: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("forwarding a proxied request"))
            .collect();
        assert_eq!(
            forwarded.len(),
            2,
            "one line per admitted request, got: {logged}"
        );
        assert!(
            forwarded
                .iter()
                .all(|line| line.contains(r#"route_source="runtime""#)
                    && line.contains(r#"session="rtweb""#)),
            "each admitted line names the runtime route source, got: {logged}"
        );
        assert_eq!(
            logged
                .lines()
                .filter(|line| line.contains("network policy violation")
                    && line.contains(r#"route_source="none""#))
                .count(),
            3,
            "each refusal says the port had no route source, got: {logged}"
        );
    }

    const HOST_BOX_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
    const OPEN_HOST_BOX_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);
    const BROWSER_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 6);
    const UNATTRIBUTED_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 7);
    const UNREGISTERED_BOX_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 8);
    const OFF_NODE_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 9);
    const HOST_BOX: &str = "00000000-0000-0000-0000-000000000011";
    const OPEN_HOST_BOX: &str = "00000000-0000-0000-0000-000000000012";
    const UNREGISTERED_BOX: &str = "00000000-0000-0000-0000-000000000013";

    /// Stands in for the kernel's answer, since a test process runs in no box's classifier leaf.
    fn stub_socket_owner(
        peer: SocketAddrV4,
        local: SocketAddrV4,
    ) -> crate::net::dns::ConnectingOwner {
        use crate::net::dns::ConnectingOwner;
        assert_eq!(
            *local.ip(),
            Ipv4Addr::LOCALHOST,
            "local is the proxy's address"
        );
        match *peer.ip() {
            HOST_BOX_ADDR => ConnectingOwner::Box(SessionId::parse_str(HOST_BOX).unwrap()),
            OPEN_HOST_BOX_ADDR => {
                ConnectingOwner::Box(SessionId::parse_str(OPEN_HOST_BOX).unwrap())
            }
            UNATTRIBUTED_ADDR => ConnectingOwner::Unknown,
            UNREGISTERED_BOX_ADDR => {
                ConnectingOwner::Box(SessionId::parse_str(UNREGISTERED_BOX).unwrap())
            }
            OFF_NODE_ADDR => ConnectingOwner::OffNode,
            _ => ConnectingOwner::NoBox,
        }
    }

    #[tokio::test]
    async fn proxy_unreported_lease_caller_refused() {
        let backend_port = spawn_backend().await;
        let subnet = SwitchSubnet::default();
        let web = SessionId::parse_str("00000000-0000-0000-0000-000000000010").unwrap();
        let pending = SessionId::parse_str("00000000-0000-0000-0000-000000000014").unwrap();
        let host_box = SessionId::parse_str(HOST_BOX).unwrap();

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(
            web,
            "web",
            Ipv4Addr::LOCALHOST,
            BTreeMap::from([(18080, backend_port)]),
        );
        let deny_all = BoxPolicy {
            egress: Some(EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        // A host-address box keeps the socket-owner lookup running after the pending box reports its lease.
        reg.register_host_net(host_box, "hostbox");
        reg.register_caller(host_box, "hostbox", &deny_all, subnet, None);
        reg.register_caller(pending, "pending", &deny_all, subnet, None);
        assert!(
            !reg.has_unreported_lease_callers(),
            "a registered box that is not attaching runs nothing that can connect"
        );
        reg.begin_lease_attach(pending);
        assert!(reg.has_unreported_lease_callers());
        let table = Arc::new(RwLock::new(reg));
        let router = Router::new(Arc::clone(&table), proxied_request_verdict)
            .with_socket_owner(stub_socket_owner);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let refused = proxy_get_from(proxy_addr, OFF_NODE_ADDR, "web.min.internal:18080").await;
        assert!(
            refused.contains("403 Forbidden"),
            "expected an off-node peer to be refused while a lease is unreported, got: {refused}"
        );

        table.write().unwrap().report_own_address(
            pending,
            "pending",
            Ipv4Addr::new(10, 0, 2, 50),
            BTreeMap::new(),
        );
        assert!(!table.read().unwrap().has_unreported_lease_callers());
        let routed = proxy_get_from(proxy_addr, OFF_NODE_ADDR, "web.min.internal:18080").await;
        assert!(
            routed.contains("200 OK"),
            "expected an off-node peer to route once every lease is reported, got: {routed}"
        );
    }

    #[tokio::test]
    async fn proxy_unattached_lease_caller_not_refused() {
        let backend_port = spawn_backend().await;
        let subnet = SwitchSubnet::default();
        let web = SessionId::parse_str("00000000-0000-0000-0000-000000000010").unwrap();
        let idle = SessionId::parse_str("00000000-0000-0000-0000-000000000014").unwrap();
        let host_box = SessionId::parse_str(HOST_BOX).unwrap();

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(
            web,
            "web",
            Ipv4Addr::LOCALHOST,
            BTreeMap::from([(18080, backend_port)]),
        );
        let deny_all = BoxPolicy {
            egress: Some(EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        // A live host-address box keeps the socket-owner lookup running.
        reg.register_host_net(host_box, "hostbox");
        reg.register_caller(host_box, "hostbox", &deny_all, subnet, None);
        reg.register_caller(idle, "idle", &deny_all, subnet, None);
        assert!(!reg.has_unreported_lease_callers());
        // An attach that failed before it reported a lease.
        reg.begin_lease_attach(idle);
        reg.end_lease_attach(idle);
        assert!(!reg.has_unreported_lease_callers());
        // An attach that was in flight when the box stopped.
        reg.begin_lease_attach(idle);
        reg.mark_stopped(idle);
        assert!(!reg.has_unreported_lease_callers());
        let table = Arc::new(RwLock::new(reg));
        let router = Router::new(Arc::clone(&table), proxied_request_verdict)
            .with_socket_owner(stub_socket_owner);

        let peer = SocketAddrV4::new(OFF_NODE_ADDR, 40000);
        let local = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3128));
        assert!(
            matches!(
                router.caller_for(peer, Some(local)).await,
                CallerLookup::NoBox
            ),
            "an off-node peer is no box while no box is attaching"
        );

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let routed = proxy_get_from(proxy_addr, OFF_NODE_ADDR, "web.min.internal:18080").await;
        assert!(
            routed.contains("200 OK"),
            "expected an off-node peer to route while no box is attaching, got: {routed}"
        );
    }

    #[tokio::test]
    async fn proxy_host_address_caller_egress_denied() {
        let backend_port = spawn_backend().await;
        let subnet = SwitchSubnet::default();
        let web = SessionId::parse_str("00000000-0000-0000-0000-000000000010").unwrap();
        let host_box = SessionId::parse_str(HOST_BOX).unwrap();
        let open_box = SessionId::parse_str(OPEN_HOST_BOX).unwrap();

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(
            web,
            "web",
            Ipv4Addr::LOCALHOST,
            BTreeMap::from([(18080, backend_port)]),
        );
        let deny_all = BoxPolicy {
            egress: Some(EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let no_rules = BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        for (id, name, policy) in [
            (host_box, "hostbox", deny_all),
            (open_box, "openbox", no_rules),
        ] {
            reg.register_host_net(id, name);
            reg.register_caller(id, name, &policy, subnet, None);
        }
        let router = Router::new(Arc::new(RwLock::new(reg)), proxied_request_verdict)
            .with_socket_owner(stub_socket_owner);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let (buf, guard) = capture_logs();

        let refused = proxy_get_from(proxy_addr, HOST_BOX_ADDR, "web.min.internal:18080").await;
        assert!(
            refused.contains("403 Forbidden"),
            "expected the deny-all host-address box's request to be refused, got: {refused}"
        );
        let routed = proxy_get_from(proxy_addr, OPEN_HOST_BOX_ADDR, "web.min.internal:18080").await;
        assert!(
            routed.contains("200 OK"),
            "expected the host-address box with no egress rules to route, got: {routed}"
        );
        let routed = proxy_get_from(proxy_addr, BROWSER_ADDR, "web.min.internal:18080").await;
        assert!(
            routed.contains("200 OK"),
            "expected a connection no box owns to route, got: {routed}"
        );
        let unattributed =
            proxy_get_from(proxy_addr, UNATTRIBUTED_ADDR, "web.min.internal:18080").await;
        assert!(
            unattributed.contains("403 Forbidden")
                && unattributed.contains("the proxy cannot tell which box opened this connection"),
            "expected a connection with no named owner to be refused, got: {unattributed}"
        );
        let unregistered =
            proxy_get_from(proxy_addr, UNREGISTERED_BOX_ADDR, "web.min.internal:18080").await;
        assert!(
            unregistered.contains("403 Forbidden"),
            "expected a connection owned by a box with no caller facts to be refused, got: {unregistered}"
        );

        drop(guard);
        let logged = buf.contents();
        let refusals: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("network policy violation"))
            .collect();
        assert_eq!(
            refusals.len(),
            1,
            "one policy refusal, the deny-all box's: {logged}"
        );
        assert!(
            logged
                .lines()
                .any(|line| line.contains("refused a proxied request")
                    && line.contains(r#"caller="unknown""#)
                    && line.contains(&UNATTRIBUTED_ADDR.to_string())),
            "expected the unattributed refusal to name the peer, got: {logged}"
        );
        assert!(
            logged
                .lines()
                .any(|line| line.contains("refused a proxied request")
                    && line.contains(&UNREGISTERED_BOX_ADDR.to_string())),
            "expected the unregistered box's refusal to name the peer, got: {logged}"
        );
        for expected in [
            r#"caller="hostbox""#,
            r#"session="web""#,
            "direction=egress",
            "port=18080",
            "the caller's egress policy denies this target",
        ] {
            assert!(
                refusals[0].contains(expected),
                "expected the refusal to carry {expected}, got: {logged}"
            );
        }
    }

    /// Uses the real kernel lookup, with this process's PID namespace standing for the deny-all box's.
    /// The process runs in no classifier leaf, as no box does on a host without the classifier.
    fn unplaced_socket_owner(
        peer: SocketAddrV4,
        local: SocketAddrV4,
    ) -> crate::net::dns::ConnectingOwner {
        let own = crate::box_runtime::pid_namespace_of(std::process::id());
        crate::net::dns::connecting_box_with(peer, local, |namespace| {
            (Some(namespace) == own).then(|| SessionId::parse_str(HOST_BOX).unwrap())
        })
    }

    #[cfg(target_os = "linux")]
    #[expect(
        clippy::await_holding_lock,
        reason = "the fact is process-global, so the guard must span the awaited \
                  requests it is set for"
    )]
    #[tokio::test]
    async fn proxy_unplaced_host_address_caller_egress_denied() {
        let _fact_window = crate::box_runtime::PROBE_TEST_MUTEX
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::box_runtime::set_host_ip_enforcement_fact(
            &crate::net::classifier::Decision::undecidable(
                crate::net::classifier::Cause::StepNotInstalled,
            ),
        );
        assert!(!crate::box_runtime::host_ip_enforcement_fact().can_decide_per_box());

        let (backend_port, received) = spawn_recording_backend().await;
        let subnet = SwitchSubnet::default();
        let web = SessionId::parse_str("00000000-0000-0000-0000-000000000010").unwrap();
        let host_box = SessionId::parse_str(HOST_BOX).unwrap();
        let deny_all = BoxPolicy {
            egress: Some(EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let registry = || {
            let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
            reg.report_own_address(
                web,
                "web",
                Ipv4Addr::LOCALHOST,
                BTreeMap::from([(18080, backend_port)]),
            );
            reg.register_host_net(host_box, "hostbox");
            reg.register_caller(host_box, "hostbox", &deny_all, subnet, None);
            Arc::new(RwLock::new(reg))
        };

        let (buf, guard) = capture_logs();
        for (owner, reason) in [
            (
                unplaced_socket_owner as super::SocketOwner,
                "the caller's egress policy denies this target",
            ),
            (
                unknown_socket_owner,
                "the proxy cannot tell which box opened this connection",
            ),
        ] {
            let router = Router::new(registry(), proxied_request_verdict).with_socket_owner(owner);
            let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let proxy_addr = proxy.local_addr().unwrap();
            crate::traced::spawn(serve(proxy, router));
            let refused =
                proxy_get_from(proxy_addr, Ipv4Addr::LOCALHOST, "web.min.internal:18080").await;
            assert!(
                refused.contains("403 Forbidden") && refused.contains(reason),
                "expected 403 with {reason:?}, got: {refused}"
            );
        }
        drop(guard);
        crate::box_runtime::clear_host_ip_enforcement_fact();

        assert!(
            received.lock().unwrap().is_empty(),
            "a refused request never reaches the target"
        );
        let logged = buf.contents();
        assert!(
            logged
                .lines()
                .any(|line| line.contains("network policy violation")
                    && line.contains(r#"caller="hostbox""#)
                    && line.contains("direction=egress")),
            "expected the refusal line to name the caller box, got: {logged}"
        );
    }

    #[tokio::test]
    async fn proxy_launching_box_without_caller_facts_refused() {
        let backend_port = spawn_backend().await;
        let web = SessionId::parse_str("00000000-0000-0000-0000-000000000010").unwrap();
        let ended = SessionId::parse_str(UNREGISTERED_BOX).unwrap();

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(
            web,
            "web",
            Ipv4Addr::LOCALHOST,
            BTreeMap::from([(18080, backend_port)]),
        );
        reg.begin_host_launch(ended);
        assert!(
            reg.has_unleased_callers(),
            "a launching box with no caller facts turns the owner lookup on"
        );
        let router = Router::new(Arc::new(RwLock::new(reg)), proxied_request_verdict)
            .with_socket_owner(stub_socket_owner);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let (buf, guard) = capture_logs();
        let refused =
            proxy_get_from(proxy_addr, UNREGISTERED_BOX_ADDR, "web.min.internal:18080").await;
        assert!(
            refused.contains("403 Forbidden"),
            "expected the launching box's request to be refused, got: {refused}"
        );

        drop(guard);
        let logged = buf.contents();
        assert!(
            logged
                .lines()
                .any(|line| line.contains("refused a proxied request")
                    && line.contains(r#"caller="unknown""#)
                    && line.contains(&UNREGISTERED_BOX_ADDR.to_string())),
            "expected the refusal to name no caller, got: {logged}"
        );
    }

    fn unknown_socket_owner(
        _peer: SocketAddrV4,
        _local: SocketAddrV4,
    ) -> crate::net::dns::ConnectingOwner {
        crate::net::dns::ConnectingOwner::Unknown
    }

    #[tokio::test]
    async fn proxy_stopped_host_address_box_needs_no_owner_lookup() {
        let backend_port = spawn_backend().await;
        let subnet = SwitchSubnet::default();
        let web = SessionId::parse_str("00000000-0000-0000-0000-000000000010").unwrap();
        let host_box = SessionId::parse_str(HOST_BOX).unwrap();

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(
            web,
            "web",
            Ipv4Addr::LOCALHOST,
            BTreeMap::from([(18080, backend_port)]),
        );
        let deny_all = BoxPolicy {
            egress: Some(EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        reg.register_host_net(host_box, "hostbox");
        reg.register_caller(host_box, "hostbox", &deny_all, subnet, None);
        assert!(
            reg.has_unleased_callers(),
            "a running host-address box turns the owner lookup on"
        );
        reg.mark_stopped(host_box);
        assert!(
            !reg.has_unleased_callers(),
            "a stopped host-address box does not turn the owner lookup on"
        );
        let table = Arc::new(RwLock::new(reg));
        let router = Router::new(Arc::clone(&table), proxied_request_verdict)
            .with_socket_owner(unknown_socket_owner);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        // The owner lookup answers Unknown for every socket, so a request that ran it would be refused.
        let routed = proxy_get_from(proxy_addr, BROWSER_ADDR, "web.min.internal:18080").await;
        assert!(
            routed.contains("200 OK"),
            "expected a request from the node's address to route with no owner lookup, got: {routed}"
        );

        // A resume starts the host launch before the host's loop clears the stopped mark.
        // From the launch mark on, the box counts as live.
        table.write().unwrap().begin_host_launch(host_box);
        assert!(
            table.read().unwrap().has_unleased_callers(),
            "a launching host-address box turns the owner lookup on before mark_running"
        );
        let launching = proxy_get_from(proxy_addr, BROWSER_ADDR, "web.min.internal:18080").await;
        assert!(
            launching.contains("403 Forbidden"),
            "expected the owner lookup to run for a launching box and refuse an unnamed owner, \
             got: {launching}"
        );

        table.write().unwrap().mark_running(host_box);
        assert!(
            table.read().unwrap().has_unleased_callers(),
            "the host-address box runs again, so the owner lookup is on again"
        );
        let refused = proxy_get_from(proxy_addr, BROWSER_ADDR, "web.min.internal:18080").await;
        assert!(
            refused.contains("403 Forbidden"),
            "expected the owner lookup to run again and refuse an unnamed owner, got: {refused}"
        );
    }

    #[tokio::test]
    async fn proxy_host_address_caller_egress_denied_after_late_host_stop() {
        let backend_port = spawn_backend().await;
        let subnet = SwitchSubnet::default();
        let web = SessionId::parse_str("00000000-0000-0000-0000-000000000010").unwrap();
        let host_box = SessionId::parse_str(HOST_BOX).unwrap();

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(
            web,
            "web",
            Ipv4Addr::LOCALHOST,
            BTreeMap::from([(18080, backend_port)]),
        );
        let deny_all = BoxPolicy {
            egress: Some(EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        reg.register_host_net(host_box, "hostbox");
        reg.register_caller(host_box, "hostbox", &deny_all, subnet, None);
        let table = Arc::new(RwLock::new(reg));

        let first = table.write().unwrap().begin_host_launch(host_box);
        let second = table.write().unwrap().begin_host_launch(host_box);
        assert!(second > first, "each launch gets a newer number");
        table.write().unwrap().mark_running(host_box);

        crate::box_runtime::NameMarker::new(Arc::clone(&table), host_box, first).mark_stopped();
        assert!(
            table.read().unwrap().has_unleased_callers(),
            "a replaced host's late stop mark leaves the running box live"
        );

        fn host_box_owner(
            _peer: SocketAddrV4,
            _local: SocketAddrV4,
        ) -> crate::net::dns::ConnectingOwner {
            crate::net::dns::ConnectingOwner::Box(SessionId::parse_str(HOST_BOX).unwrap())
        }
        let router = Router::new(Arc::clone(&table), proxied_request_verdict)
            .with_socket_owner(host_box_owner);
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let refused = proxy_get_from(proxy_addr, BROWSER_ADDR, "web.min.internal:18080").await;
        assert!(
            refused.contains("403 Forbidden"),
            "expected the deny-all host-address box's request to be refused, got: {refused}"
        );

        crate::box_runtime::NameMarker::new(Arc::clone(&table), host_box, second).mark_stopped();
        assert!(
            !table.read().unwrap().has_unleased_callers(),
            "the current host's stop mark marks the box stopped"
        );
    }

    fn two_host_box_router() -> Router<RwLock<HostnameRegistry>> {
        let subnet = SwitchSubnet::default();
        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        let deny_all = BoxPolicy {
            egress: Some(EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let no_rules = BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        for (id, name, policy) in [
            (HOST_BOX, "hostbox", deny_all),
            (OPEN_HOST_BOX, "openbox", no_rules),
        ] {
            let id = SessionId::parse_str(id).unwrap();
            reg.register_host_net(id, name);
            reg.register_caller(id, name, &policy, subnet, None);
        }
        Router::new(Arc::new(RwLock::new(reg)), proxied_request_verdict)
    }

    /// Answers each connection's owner after one slow pass of 400 ms.
    fn slow_walk_owners(
        pairs: &[(SocketAddrV4, SocketAddrV4)],
    ) -> Vec<crate::net::dns::ConnectingOwner> {
        std::thread::sleep(Duration::from_millis(400));
        pairs
            .iter()
            .map(|(peer, _)| {
                let id = if *peer.ip() == OPEN_HOST_BOX_ADDR {
                    OPEN_HOST_BOX
                } else {
                    HOST_BOX
                };
                crate::net::dns::ConnectingOwner::Box(SessionId::parse_str(id).unwrap())
            })
            .collect()
    }

    fn caller_name(lookup: &CallerLookup) -> String {
        match lookup {
            CallerLookup::Box(caller) => caller.name().to_string(),
            CallerLookup::NoBox => "no box".to_string(),
            CallerLookup::Unattributed => "unattributed".to_string(),
            CallerLookup::NoLookup { waiting } => format!("no lookup, {waiting} waiting"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn burst_of_connections_does_not_starve_other_boxes_lookups() {
        let router = two_host_box_router();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target = listener.local_addr().unwrap();
        let mut clients = Vec::new();
        let mut accepted = Vec::new();
        for from in std::iter::repeat_n(HOST_BOX_ADDR, 63).chain([OPEN_HOST_BOX_ADDR]) {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket
                .bind(SocketAddr::V4(SocketAddrV4::new(from, 0)))
                .unwrap();
            clients.push(socket.connect(target).await.unwrap());
            let (stream, SocketAddr::V4(peer)) = listener.accept().await.unwrap() else {
                panic!("an IPv4 listener accepts IPv4 peers");
            };
            let local = stream_local(&stream);
            accepted.push((stream, peer, local));
        }
        let (_, other_peer, other_local) = accepted.pop().unwrap();
        let burst: Vec<_> = accepted
            .iter()
            .map(|(_, peer, local)| {
                let (router, peer, local) = (router.clone(), *peer, *local);
                crate::traced::spawn(async move { router.caller_for(peer, local).await })
            })
            .collect();
        let started = std::time::Instant::now();
        let other = router.caller_for(other_peer, other_local).await;
        assert_eq!(
            caller_name(&other),
            "no box",
            "the other connection is named"
        );
        assert!(
            started.elapsed() < OWNER_LOOKUP_WAIT,
            "the other connection's lookup is answered inside the wait bound"
        );
        for lookup in burst {
            assert_eq!(caller_name(&lookup.await.unwrap()), "no box");
        }
        let walks = router.walk.walks.load(std::sync::atomic::Ordering::Relaxed);
        assert!(walks <= 3, "64 connections share walks, got {walks} walks");
        drop(clients);
    }

    fn stream_local(stream: &tokio::net::TcpStream) -> Option<SocketAddr> {
        stream.local_addr().ok()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn burst_from_one_box_does_not_starve_another_box_with_a_slow_walk() {
        let router = two_host_box_router().with_socket_owners(slow_walk_owners);
        let local = Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080)));
        let burst: Vec<_> = (0..63u16)
            .map(|n| {
                let router = router.clone();
                crate::traced::spawn(async move {
                    router
                        .caller_for(SocketAddrV4::new(HOST_BOX_ADDR, 40_000 + n), local)
                        .await
                })
            })
            .collect();
        let started = std::time::Instant::now();
        let other = router
            .caller_for(SocketAddrV4::new(OPEN_HOST_BOX_ADDR, 50_000), local)
            .await;
        assert_eq!(caller_name(&other), "openbox", "the other box is named");
        assert!(
            started.elapsed() < OWNER_LOOKUP_WAIT,
            "the other box's lookup is answered inside the wait bound"
        );
        for lookup in burst {
            assert_eq!(caller_name(&lookup.await.unwrap()), "hostbox");
        }
        let walks = router.walk.walks.load(std::sync::atomic::Ordering::Relaxed);
        assert!(walks <= 3, "64 connections share walks, got {walks} walks");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn owner_lookup_past_the_waiting_cap_is_refused() {
        fn slow_owners(
            pairs: &[(SocketAddrV4, SocketAddrV4)],
        ) -> Vec<crate::net::dns::ConnectingOwner> {
            std::thread::sleep(Duration::from_millis(1500));
            let id = SessionId::parse_str(OPEN_HOST_BOX).unwrap();
            vec![crate::net::dns::ConnectingOwner::Box(id); pairs.len()]
        }
        let router = two_host_box_router().with_socket_owners(slow_owners);
        let local = Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080)));
        let spawn = |port: u16| {
            let router = router.clone();
            crate::traced::spawn(async move {
                router
                    .caller_for(SocketAddrV4::new(OPEN_HOST_BOX_ADDR, port), local)
                    .await
            })
        };
        let first = spawn(40_000);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let waiting: Vec<_> = (1..=64u16).map(|n| spawn(40_000 + n)).collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let refused = router
            .caller_for(SocketAddrV4::new(OPEN_HOST_BOX_ADDR, 50_000), local)
            .await;
        assert_eq!(caller_name(&refused), "no lookup, 64 waiting");
        assert_eq!(caller_name(&first.await.unwrap()), "openbox");
        for lookup in waiting {
            assert_eq!(caller_name(&lookup.await.unwrap()), "openbox");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn owner_lookups_that_stop_waiting_free_the_cap() {
        fn slow_owners(
            pairs: &[(SocketAddrV4, SocketAddrV4)],
        ) -> Vec<crate::net::dns::ConnectingOwner> {
            std::thread::sleep(Duration::from_millis(1500));
            let id = SessionId::parse_str(OPEN_HOST_BOX).unwrap();
            vec![crate::net::dns::ConnectingOwner::Box(id); pairs.len()]
        }
        let router = two_host_box_router().with_socket_owners(slow_owners);
        let local = Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080)));
        let spawn = |port: u16| {
            let router = router.clone();
            crate::traced::spawn(async move {
                router
                    .caller_for(SocketAddrV4::new(OPEN_HOST_BOX_ADDR, port), local)
                    .await
            })
        };
        let first = spawn(40_000);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let gone: Vec<_> = (1..=64u16).map(|n| spawn(40_000 + n)).collect();
        tokio::time::sleep(Duration::from_millis(200)).await;
        for lookup in &gone {
            lookup.abort();
        }
        for lookup in gone {
            let _ = lookup.await;
        }
        let next = router
            .caller_for(SocketAddrV4::new(OPEN_HOST_BOX_ADDR, 50_000), local)
            .await;
        assert_eq!(caller_name(&next), "openbox");
        assert_eq!(caller_name(&first.await.unwrap()), "openbox");
    }

    #[tokio::test]
    async fn proxy_caller_egress_denied() {
        let backend_port = spawn_backend().await;
        let subnet = SwitchSubnet::default();
        let web = SessionId::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let client = SessionId::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
        let allowed = SessionId::parse_str("00000000-0000-0000-0000-000000000003").unwrap();

        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, true);
        reg.report_own_address(
            web,
            "web",
            Ipv4Addr::LOCALHOST,
            BTreeMap::from([(18080, backend_port)]),
        );
        for (id, name, lease, policy) in [
            (client, "client", CALLER_LEASE, egress_denying_the_target()),
            (
                allowed,
                "allowed",
                OTHER_LEASE,
                egress_allowing_the_target(),
            ),
        ] {
            reg.register_caller(id, name, &policy, subnet, None);
            reg.report_own_address(id, name, lease, BTreeMap::new());
        }
        let router = Router::new(Arc::new(reg), proxied_request_verdict);

        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        crate::traced::spawn(serve(proxy, router));

        let (buf, guard) = capture_logs();

        let refused = proxy_get_from(proxy_addr, CALLER_LEASE, "web.min.internal:18080").await;
        assert!(
            refused.contains("403 Forbidden"),
            "expected the denied caller's request to be refused, got: {refused}"
        );

        let routed = proxy_get_from(proxy_addr, OTHER_LEASE, "web.min.internal:18080").await;
        assert!(
            routed.contains("200 OK"),
            "expected the allowed caller's same request to route, got: {routed}"
        );

        drop(guard);
        let logged = buf.contents();
        assert!(
            logged.contains(r#"caller="client""#),
            "expected the refusal to name the caller, got: {logged}"
        );
        assert!(
            logged.contains(r#"session="web""#),
            "expected the refusal to name the target, got: {logged}"
        );
        assert!(
            logged.contains("port=18080"),
            "expected the refusal to name the requested port, got: {logged}"
        );
        assert!(
            logged.contains("rule_matched=\"egress-denied-subnet\""),
            "expected the refusal to carry the rule the caller's own egress drop \
             logs, got: {logged}"
        );
        assert!(
            logged.contains("direction=egress"),
            "expected the refusal to carry the egress direction, got: {logged}"
        );
        assert!(
            logged.contains("remote_addr=\"127.0.0.1:18080\""),
            "expected the refusal to name the refused target, got: {logged}"
        );
        assert!(
            logged.contains("the caller's egress policy denies this target"),
            "expected the caller-egress reason, got: {logged}"
        );
        assert!(
            logged.contains(r#"status="403 Forbidden""#),
            "expected the refusal to name the status it sent, got: {logged}"
        );
        assert!(
            !logged.contains("the upstream box refused the connection"),
            "the refusal must happen before the dial, got: {logged}"
        );
    }

    /// The network modes a request's target can stand in.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum TargetMode {
        /// No ingress declaration, no gate, direct connections ungated.
        HostAddress,
        /// The name routes to the box's lease and the request's port is translated through the declaration's map.
        OwnAddressOnSwitch,
        /// The request's port is the published external one.
        OwnAddressNative,
    }

    #[derive(Clone, Copy, Debug)]
    enum CallerStance {
        NoDeclaration,
        AllowsTheTarget,
        DeniesTheTarget,
        AllowsNothing,
        DeclaresUdpOnly,
    }

    fn stance_egress(stance: CallerStance) -> EgressPolicy {
        let target = "127.0.0.1/32";
        match stance {
            CallerStance::NoDeclaration => EgressPolicy::default(),
            CallerStance::AllowsTheTarget => EgressPolicy {
                allow_subnets: Some(vec![target.to_string()]),
                ..EgressPolicy::default()
            },
            CallerStance::DeniesTheTarget => EgressPolicy {
                deny_subnets: Some(vec![target.to_string()]),
                ..EgressPolicy::default()
            },
            CallerStance::AllowsNothing => EgressPolicy {
                allow_subnets: Some(vec![]),
                ..EgressPolicy::default()
            },
            CallerStance::DeclaresUdpOnly => EgressPolicy {
                allow_protocols: Some(vec![IpProto::Udp]),
                ..EgressPolicy::default()
            },
        }
    }

    /// A minimal Ethernet II + IPv4 + TCP frame from `src` to `dst:port`, at the offsets `switch::tcp_frame_summary`
    /// writes and `egress::summarize` reads.
    fn tcp_frame_to(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Vec<u8> {
        let mut frame = [0u8; 14 + 20 + 4];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0] = 0x45;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&src.octets());
        ip[16..20].copy_from_slice(&dst.octets());
        ip[22..24].copy_from_slice(&port.to_be_bytes());
        frame.to_vec()
    }

    proptest! {
        #[test]
        fn proxy_parity_across_network_modes(
            mode in prop::sample::select(vec![
                TargetMode::HostAddress,
                TargetMode::OwnAddressOnSwitch,
                TargetMode::OwnAddressNative,
            ]),
            stance in prop::sample::select(vec![
                CallerStance::NoDeclaration,
                CallerStance::AllowsTheTarget,
                CallerStance::DeniesTheTarget,
                CallerStance::AllowsNothing,
                CallerStance::DeclaresUdpOnly,
            ]),
            // Bit i set publishes external port 1024+i forwarding to internal port 8000+i.
            published in 0u8..=15,
            // An `OwnIp` box may declare no ingress section. Every own-address path must carry that as the empty set,
            // never as "no gate", which is the host-address value.
            declares_ingress in prop::bool::ANY,
            from_a_box in prop::bool::ANY,
            // Bit 0 exposes port 3000 (`min net expose` decided `allow`), bit 1 publishes port 3001 for a listener.
            runtime in 0u8..=3,
            request_port in prop::sample::select(vec![
                1024u16, 1025, 1026, 1027, 8000, 8001, 8002, 8003, 3000, 3001, 9000,
            ]),
        ) {
            let subnet = SwitchSubnet::default();
            let mappings: Vec<PortMapping> = (0..4u8)
                .filter(|i| published & (1 << i) != 0)
                .map(|i| PortMapping {
                    external_port: 1024 + u16::from(i),
                    internal_port: 8000 + u16::from(i),
                    proto: IpProto::Tcp,
                })
                .collect();
            let target_policy = BoxPolicy {
                egress: None,
                ingress: (mode != TargetMode::HostAddress && declares_ingress).then(|| {
                    IngressPolicy {
                        port_mappings: mappings.clone(),
                        dynamic_allowed_range: None,
                        dynamic_ingress: None,
                    }
                }),
                credentialed_upstream: None,
                quic443: None,
            };
            // No other test registers a live gate under this lease, so the process-wide table holds only this one.
            let target_lease = Ipv4Addr::LOCALHOST;
            let gate = Arc::new(BoxGate::for_session(
                "web".to_string(),
                target_lease,
                &target_policy,
                subnet,
                None,
            ));
            if runtime & 1 != 0 {
                gate.admit_exposed(3000);
            }
            if runtime & 2 != 0 {
                gate.admit_published(3001);
            }
            crate::net::switch::register_live_gate_for_test(target_lease, &gate);
            let runtime_ports: BTreeSet<u16> = [(1u8, 3000u16), (2, 3001)]
                .into_iter()
                .filter(|(bit, _)| runtime & bit != 0)
                .map(|(_, port)| port)
                .collect();
            let applied: BTreeMap<u16, u16> = mappings
                .iter()
                .filter(|_| declares_ingress)
                .map(|m| (m.external_port, m.internal_port))
                .collect();
            let target = SessionId::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
            let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, mode == TargetMode::OwnAddressOnSwitch);
            match mode {
                TargetMode::HostAddress => {
                    reg.register_host_net(target, "web");
                }
                TargetMode::OwnAddressOnSwitch => {
                    reg.report_own_address(target, "web", target_lease, applied);
                }
                TargetMode::OwnAddressNative => {
                    reg.publish_own_address(
                        target,
                        "web",
                        target_lease,
                        declared_request_ports(Some(&target_policy)),
                    );
                    reg.report_own_address(target, "web", target_lease, applied);
                    reg.register_own_ip(
                        target,
                        "web",
                        declared_request_ports(Some(&target_policy)),
                    );
                }
            }
            let caller = from_a_box.then(|| {
                let client = SessionId::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
                reg.register_caller(
                    client,
                    "client",
                    &BoxPolicy {
                        egress: Some(stance_egress(stance)),
                        ingress: None,
                        credentialed_upstream: None,
                        quic443: None,
                    },
                    subnet,
                    None,
                );
                reg.report_own_address(client, "client", CALLER_LEASE, BTreeMap::new());
                reg.caller_at(CALLER_LEASE)
                    .expect("the reported lease names the registered caller")
            });

            let route = reg
                .resolve("web.min.internal")
                .expect("the target's name resolves");

            let mut expected = None;
            if let Some(caller) = &caller {
                let frame = tcp_frame_to(caller.lease(), route.address(), request_port);
                if let FrameVerdict::Drop(reason) =
                    egress::verdict(&egress::summarize(&frame), caller.egress())
                {
                    expected = Some(ProxiedRequest::Refused(Refusal {
                        rule: reason.rule(),
                        direction: Direction::Egress,
                        other: Some(SocketAddr::V4(SocketAddrV4::new(
                            route.address(),
                            request_port,
                        ))),
                    }));
                }
            }
            let expected = expected.unwrap_or_else(|| match route.upstream(request_port) {
                Some(upstream) => ProxiedRequest::Forward(upstream),
                None => ProxiedRequest::Refused(Refusal {
                    rule: NO_INGRESS_MAPPING_RULE,
                    direction: Direction::Ingress,
                    other: caller.as_ref().map(|caller| {
                        SocketAddr::V4(SocketAddrV4::new(caller.lease(), request_port))
                    }),
                }),
            });

            let observed = proxied_request_verdict(caller.as_ref(), &route, request_port);
            prop_assert_eq!(
                &observed, &expected,
                "the proxy's verdict must equal the direct connection's"
            );

            if mode != TargetMode::HostAddress
                && (3000..=3001).contains(&request_port)
                && !matches!(
                    &observed,
                    ProxiedRequest::Refused(Refusal { direction: Direction::Egress, .. })
                )
            {
                let reached = matches!(
                    &observed,
                    ProxiedRequest::Forward(SocketAddr::V4(up))
                        if *up == SocketAddrV4::new(target_lease, request_port)
                );
                prop_assert_eq!(
                    reached,
                    gate.admits_tcp(request_port),
                    "a runtime port is reached through the proxy exactly when \
                     the gate admits a direct connection to it"
                );
                prop_assert_eq!(reached, runtime_ports.contains(&request_port));
            }

            if let ProxiedRequest::Forward(upstream) = &observed
                && let SocketAddr::V4(up) = upstream
            {
                let terminated_on = match mode {
                    TargetMode::HostAddress => None,
                    TargetMode::OwnAddressOnSwitch => Some(up.port()),
                    TargetMode::OwnAddressNative => Some(
                        // The forwarder carries the published external port and the connection terminates on the internal one.
                        // A runtime port is the same number on both sides.
                        mappings
                            .iter()
                            .find(|m| m.external_port == up.port())
                            .map(|m| m.internal_port)
                            .or_else(|| runtime_ports.contains(&up.port()).then_some(up.port()))
                            .expect("a forwarded request names a published port"),
                    ),
                };
                if let Some(internal) = terminated_on {
                    prop_assert!(
                        gate.admits_tcp(internal),
                        "the proxy forwarded to port {internal}, which the target's gate refuses"
                    );
                }
            }
        }
    }

    /// A box that declares no ingress is deny-all on every host form, because `None` on a route is the
    /// host-address box's ungated route. Both registry paths that build the route must read the absent
    /// declaration as an empty set.
    #[test]
    fn own_ip_target_with_no_ingress_is_deny_all_on_every_host_form() {
        let policy = BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let gate = BoxGate::for_session(
            "web".to_string(),
            Ipv4Addr::LOCALHOST,
            &policy,
            SwitchSubnet::default(),
            None,
        );
        assert!(
            !gate.admits_direct_tcp(18080),
            "a box that declares no ingress admits no direct connection"
        );

        let target = SessionId::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
        let client = SessionId::parse_str("00000000-0000-0000-0000-000000000002").unwrap();
        for (on_switch, form) in [(true, "a VM host"), (false, "a native host")] {
            let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, on_switch);
            // The caller's egress admits the target, so only the ingress half can refuse.
            reg.register_caller(
                client,
                "client",
                &egress_allowing_the_target(),
                SwitchSubnet::default(),
                None,
            );
            reg.report_own_address(client, "client", CALLER_LEASE, BTreeMap::new());
            let caller = reg
                .caller_at(CALLER_LEASE)
                .expect("the reported lease names the registered caller");

            reg.publish_own_address(
                target,
                "web",
                Ipv4Addr::LOCALHOST,
                declared_request_ports(Some(&policy)),
            );
            reg.report_own_address(target, "web", Ipv4Addr::LOCALHOST, BTreeMap::new());
            reg.register_own_ip(target, "web", declared_request_ports(Some(&policy)));
            let route = reg
                .resolve("web.min.internal")
                .expect("an own-address box's name routes");

            assert_eq!(
                route.declared_ports(),
                Some(&BTreeSet::new()),
                "{form}: a box with no ingress declaration is deny-all, not ungated"
            );
            assert_eq!(
                route.upstream(18080),
                None,
                "{form}: no port routes to a box that publishes none"
            );

            for caller in [None, Some(caller)] {
                match proxied_request_verdict(caller.as_ref(), &route, 18080) {
                    ProxiedRequest::Forward(upstream) => panic!(
                        "{form}: the proxy forwarded to {upstream}, a port the \
                         target's own gate refuses"
                    ),
                    ProxiedRequest::Refused(refusal) => {
                        assert_eq!(
                            refusal.rule, NO_INGRESS_MAPPING_RULE,
                            "{form}: the refusal must name the ingress rule"
                        );
                        assert_eq!(
                            refusal.direction,
                            Direction::Ingress,
                            "{form}: the refusal must be the ingress half's"
                        );
                    }
                }
            }
        }
    }

    /// Two VMs on one host route their box names at the same time when no port is handed, so their publications contend
    /// for the documented port. A host client dialing each VM's published port reaches only that VM's boxes.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn two_vms_hostnames_route_concurrently() {
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use hickory_proto::op::ResponseCode;
        use tempfile::TempDir;

        use crate::server::{
            Config, HOST_PUBLISH_PORT_STRIDE, HostExpose, HostProxyStartup, ProxyPort,
            RetryBackoff, ServerStateHandle,
        };

        // Both host-side numbers stay bound until the forwards take them over, because a number probed free and bound
        // later races with sibling tests' port picks.
        let (guest_port, host_a_listener, host_b_listener) = loop {
            let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = probe.local_addr().unwrap().port();
            let Some(rung) = crate::server::next_host_publish_port(port) else {
                continue;
            };
            match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, rung)) {
                Ok(rung_probe) => break (port, probe, rung_probe),
                Err(_) => continue,
            }
        };
        let rung = guest_port + u16::try_from(HOST_PUBLISH_PORT_STRIDE).unwrap();

        let vm_host = |dir: &TempDir| Config {
            in_microvm: true,
            ..crate::server::test_config(dir.path())
        };
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let a = ServerStateHandle::new(vm_host(&dir_a), None).await.unwrap();
        let b = ServerStateHandle::new(vm_host(&dir_b), None).await.unwrap();

        let held = Arc::new(Mutex::new(HashSet::new()));

        let guest_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), guest_port);
        let guest_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), guest_port);
        crate::server::drive_proxy_until_serving(
            a.clone(),
            HostProxyStartup::Egress {
                bind_base: guest_a.ip(),
                port: ProxyPort::DefaultThenSelect {
                    default: guest_port,
                },
            },
            true,
            HostExpose::HeldPorts(Arc::clone(&held)),
            RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
        )
        .await;
        let port_a = wait_for_proxy_port(&a).await;
        assert_eq!(
            port_a, guest_port,
            "the first VM's publication must hold the documented default"
        );
        crate::server::drive_proxy_until_serving(
            b.clone(),
            HostProxyStartup::Egress {
                bind_base: guest_b.ip(),
                port: ProxyPort::DefaultThenSelect {
                    default: guest_port,
                },
            },
            true,
            HostExpose::HeldPorts(Arc::clone(&held)),
            RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
        )
        .await;
        let port_b = wait_for_proxy_port(&b).await;
        assert_eq!(
            port_b, rung,
            "the second VM's publication must take a host port of its own"
        );

        // The backend binds its own port, because a number probed free on one address and bound later on another
        // races with other tests' port picks (`AddrInUse`).
        let lease_a = Ipv4Addr::new(127, 0, 0, 4);
        let lease_b = Ipv4Addr::new(127, 0, 0, 5);
        let box_port_a = spawn_backend_on(lease_a, "vm-a-web").await;
        let box_port_b = spawn_backend_on(lease_b, "vm-b-api").await;
        a.sessions_manager()
            .await
            .hostnames()
            .write()
            .unwrap()
            .report_own_address(
                SessionId::nil(),
                "web",
                lease_a,
                BTreeMap::from([(80, box_port_a)]),
            );
        b.sessions_manager()
            .await
            .hostnames()
            .write()
            .unwrap()
            .report_own_address(
                SessionId::nil(),
                "api",
                lease_b,
                BTreeMap::from([(80, box_port_b)]),
            );

        let host_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a);
        let host_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);
        spawn_forward(host_a_listener, guest_a);
        spawn_forward(host_b_listener, guest_b);

        let (a_web, a_api, b_api, b_web) = tokio::join!(
            proxy_get(host_a, "web.min.internal"),
            proxy_get(host_a, "api.min.internal"),
            proxy_get(host_b, "api.min.internal"),
            proxy_get(host_b, "web.min.internal"),
        );
        assert!(a_web.contains("vm-a-web"), "got: {a_web}");
        assert!(
            a_api.contains("502"),
            "VM A's proxy must refuse VM B's box, got: {a_api}"
        );
        assert!(b_api.contains("vm-b-api"), "got: {b_api}");
        assert!(
            b_web.contains("502"),
            "VM B's proxy must refuse VM A's box, got: {b_web}"
        );

        let (a_direct, b_direct) = tokio::join!(
            proxy_get(guest_a, "web.min.internal"),
            proxy_get(guest_b, "api.min.internal"),
        );
        assert!(
            a_direct.contains("vm-a-web"),
            "VM A's listener must keep the documented default, got: {a_direct}"
        );
        assert!(
            b_direct.contains("vm-b-api"),
            "VM B's listener must keep the documented default, got: {b_direct}"
        );

        let (zone_port, zone_a_socket, zone_b_socket) = loop {
            let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = probe.local_addr().unwrap().port();
            let Some(zone_rung) = crate::server::next_host_publish_port(port) else {
                continue;
            };
            if [guest_port, rung].contains(&port) || [guest_port, rung].contains(&zone_rung) {
                continue;
            }
            match std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, zone_rung)) {
                Ok(rung_probe) => break (port, probe, rung_probe),
                Err(_) => continue,
            }
        };
        let zone_rung = zone_port + u16::try_from(HOST_PUBLISH_PORT_STRIDE).unwrap();

        let zone_scope = crate::net::answerer::AnswerScope::Microvm {
            subnet: crate::net::DEFAULT_SUBNET,
        };
        crate::server::drive_answerer_until_serving(
            a.clone(),
            crate::net::answerer::ZoneAnswerer::new(
                a.sessions_manager().await.hostnames(),
                zone_scope.clone(),
            ),
            guest_a.ip(),
            ProxyPort::DefaultThenSelect { default: zone_port },
            true,
            HostExpose::HeldPorts(Arc::clone(&held)),
            RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
        )
        .await;
        let zone_port_a = wait_for_zone_port(&a).await;
        assert_eq!(
            zone_port_a, zone_port,
            "the first VM's answerer publication must hold its default's number"
        );
        crate::server::drive_answerer_until_serving(
            b.clone(),
            crate::net::answerer::ZoneAnswerer::new(
                b.sessions_manager().await.hostnames(),
                zone_scope,
            ),
            guest_b.ip(),
            ProxyPort::DefaultThenSelect { default: zone_port },
            true,
            HostExpose::HeldPorts(Arc::clone(&held)),
            RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
        )
        .await;
        let zone_port_b = wait_for_zone_port(&b).await;
        assert_eq!(
            zone_port_b, zone_rung,
            "the second VM's answerer publication must take a host port of its own"
        );

        let zone_host_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), zone_port_a);
        let zone_host_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), zone_port_b);
        let zone_guest_a = SocketAddr::new(guest_a.ip(), zone_port);
        let zone_guest_b = SocketAddr::new(guest_b.ip(), zone_port);
        spawn_udp_forward(zone_a_socket, zone_guest_a);
        spawn_udp_forward(zone_b_socket, zone_guest_b);

        let (a_web, a_api, b_api, b_web) = tokio::join!(
            zone_lookup(zone_host_a, "web.min.internal"),
            zone_lookup(zone_host_a, "api.min.internal"),
            zone_lookup(zone_host_b, "api.min.internal"),
            zone_lookup(zone_host_b, "web.min.internal"),
        );
        assert_eq!(
            a_web.metadata.response_code,
            ResponseCode::NoError,
            "VM A's zone must hold its own box"
        );
        assert_eq!(
            a_api.metadata.response_code,
            ResponseCode::NXDomain,
            "VM A's zone must not hold VM B's box"
        );
        assert_eq!(
            b_api.metadata.response_code,
            ResponseCode::NoError,
            "VM B's zone must hold its own box"
        );
        assert_eq!(
            b_web.metadata.response_code,
            ResponseCode::NXDomain,
            "VM B's zone must not hold VM A's box"
        );

        let (a_zone_direct, b_zone_direct) = tokio::join!(
            zone_lookup(zone_guest_a, "web.min.internal"),
            zone_lookup(zone_guest_b, "api.min.internal"),
        );
        assert_eq!(
            a_zone_direct.metadata.response_code,
            ResponseCode::NoError,
            "VM A's answerer must keep the documented default"
        );
        assert_eq!(
            b_zone_direct.metadata.response_code,
            ResponseCode::NoError,
            "VM B's answerer must keep the documented default"
        );
    }

    /// Two VMs on one host route their box names at the same time when each is handed its own pinned ports. The walk never runs.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn two_vms_pinned_ports_route_concurrently() {
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use hickory_proto::op::ResponseCode;
        use tempfile::TempDir;

        use crate::server::{
            Config, HostExpose, HostProxyStartup, ProxyPort, RetryBackoff, ServerStateHandle,
        };

        // Each pick keeps its socket bound until the forward takes it over, because a number probed free and bound
        // later races with sibling tests' port picks.
        let free_tcp = |taken: &mut HashSet<u16>| -> (u16, std::net::TcpListener) {
            loop {
                let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let port = probe.local_addr().unwrap().port();
                if taken.insert(port) {
                    break (port, probe);
                }
            }
        };
        let free_udp = |taken: &mut HashSet<u16>| -> (u16, std::net::UdpSocket) {
            loop {
                let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                let port = probe.local_addr().unwrap().port();
                if taken.insert(port) {
                    break (port, probe);
                }
            }
        };
        let mut handed = HashSet::new();
        let (proxy_a_port, host_a_listener) = free_tcp(&mut handed);
        let (answerer_a_port, zone_a_socket) = free_udp(&mut handed);
        let (proxy_b_port, host_b_listener) = free_tcp(&mut handed);
        let (answerer_b_port, zone_b_socket) = free_udp(&mut handed);

        let vm_host = |dir: &TempDir| Config {
            in_microvm: true,
            ..crate::server::test_config(dir.path())
        };
        let dir_a = TempDir::new().unwrap();
        let dir_b = TempDir::new().unwrap();
        let a = ServerStateHandle::new(vm_host(&dir_a), None).await.unwrap();
        let b = ServerStateHandle::new(vm_host(&dir_b), None).await.unwrap();

        let held = Arc::new(Mutex::new(HashSet::new()));

        let (buf, guard) = capture_logs();

        let guest_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), proxy_a_port);
        let guest_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), proxy_b_port);
        crate::server::drive_proxy_until_serving(
            a.clone(),
            HostProxyStartup::Egress {
                bind_base: guest_a.ip(),
                port: ProxyPort::Pinned(proxy_a_port),
            },
            true,
            HostExpose::HeldPorts(Arc::clone(&held)),
            RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
        )
        .await;
        let port_a = wait_for_proxy_port(&a).await;
        assert_eq!(
            port_a, proxy_a_port,
            "VM A's proxy must publish at exactly the number it was handed"
        );
        crate::server::drive_proxy_until_serving(
            b.clone(),
            HostProxyStartup::Egress {
                bind_base: guest_b.ip(),
                port: ProxyPort::Pinned(proxy_b_port),
            },
            true,
            HostExpose::HeldPorts(Arc::clone(&held)),
            RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
        )
        .await;
        let port_b = wait_for_proxy_port(&b).await;
        assert_eq!(
            port_b, proxy_b_port,
            "VM B's proxy must publish at exactly the number it was handed"
        );

        // The backend binds its own port, because a number probed free on one address and bound later on another
        // races with other tests' port picks (`AddrInUse`).
        let lease_a = Ipv4Addr::new(127, 0, 0, 4);
        let lease_b = Ipv4Addr::new(127, 0, 0, 5);
        let box_port_a = spawn_backend_on(lease_a, "vm-a-web").await;
        let box_port_b = spawn_backend_on(lease_b, "vm-b-api").await;
        a.sessions_manager()
            .await
            .hostnames()
            .write()
            .unwrap()
            .report_own_address(
                SessionId::nil(),
                "web",
                lease_a,
                BTreeMap::from([(80, box_port_a)]),
            );
        b.sessions_manager()
            .await
            .hostnames()
            .write()
            .unwrap()
            .report_own_address(
                SessionId::nil(),
                "api",
                lease_b,
                BTreeMap::from([(80, box_port_b)]),
            );

        let host_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a);
        let host_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b);
        spawn_forward(host_a_listener, guest_a);
        spawn_forward(host_b_listener, guest_b);

        let (a_web, a_api, b_api, b_web) = tokio::join!(
            proxy_get(host_a, "web.min.internal"),
            proxy_get(host_a, "api.min.internal"),
            proxy_get(host_b, "api.min.internal"),
            proxy_get(host_b, "web.min.internal"),
        );
        assert!(a_web.contains("vm-a-web"), "got: {a_web}");
        assert!(
            a_api.contains("502"),
            "VM A's proxy must refuse VM B's box, got: {a_api}"
        );
        assert!(b_api.contains("vm-b-api"), "got: {b_api}");
        assert!(
            b_web.contains("502"),
            "VM B's proxy must refuse VM A's box, got: {b_web}"
        );

        let zone_scope = crate::net::answerer::AnswerScope::Microvm {
            subnet: crate::net::DEFAULT_SUBNET,
        };
        crate::server::drive_answerer_until_serving(
            a.clone(),
            crate::net::answerer::ZoneAnswerer::new(
                a.sessions_manager().await.hostnames(),
                zone_scope.clone(),
            ),
            guest_a.ip(),
            ProxyPort::Pinned(answerer_a_port),
            true,
            HostExpose::HeldPorts(Arc::clone(&held)),
            RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
        )
        .await;
        let zone_port_a = wait_for_zone_port(&a).await;
        assert_eq!(
            zone_port_a, answerer_a_port,
            "VM A's answerer must publish at exactly the number it was handed"
        );
        crate::server::drive_answerer_until_serving(
            b.clone(),
            crate::net::answerer::ZoneAnswerer::new(
                b.sessions_manager().await.hostnames(),
                zone_scope,
            ),
            guest_b.ip(),
            ProxyPort::Pinned(answerer_b_port),
            true,
            HostExpose::HeldPorts(Arc::clone(&held)),
            RetryBackoff::new(Duration::from_millis(5), Duration::from_millis(20)),
        )
        .await;
        let zone_port_b = wait_for_zone_port(&b).await;
        assert_eq!(
            zone_port_b, answerer_b_port,
            "VM B's answerer must publish at exactly the number it was handed"
        );

        let zone_host_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), zone_port_a);
        let zone_host_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), zone_port_b);
        let zone_guest_a = SocketAddr::new(guest_a.ip(), answerer_a_port);
        let zone_guest_b = SocketAddr::new(guest_b.ip(), answerer_b_port);
        spawn_udp_forward(zone_a_socket, zone_guest_a);
        spawn_udp_forward(zone_b_socket, zone_guest_b);

        let (a_web, a_api, b_api, b_web) = tokio::join!(
            zone_lookup(zone_host_a, "web.min.internal"),
            zone_lookup(zone_host_a, "api.min.internal"),
            zone_lookup(zone_host_b, "api.min.internal"),
            zone_lookup(zone_host_b, "web.min.internal"),
        );
        assert_eq!(
            a_web.metadata.response_code,
            ResponseCode::NoError,
            "VM A's zone must hold its own box"
        );
        assert_eq!(
            a_api.metadata.response_code,
            ResponseCode::NXDomain,
            "VM A's zone must not hold VM B's box"
        );
        assert_eq!(
            b_api.metadata.response_code,
            ResponseCode::NoError,
            "VM B's zone must hold its own box"
        );
        assert_eq!(
            b_web.metadata.response_code,
            ResponseCode::NXDomain,
            "VM B's zone must not hold VM A's box"
        );

        // No `relocated` line may appear, because the walk never runs for handed ports.
        drop(guard);
        let logged = buf.contents();
        assert!(
            !logged.contains("relocated"),
            "a handed, pinned publication never walks to a rung, so the \
             walk's line must not appear in either VM's startup: {logged}"
        );
    }

    /// Returns the buffer the log lines land in. Drop the guard before reading it.
    fn capture_logs() -> (CaptureWriter, tracing::subscriber::DefaultGuard) {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        (buf, guard)
    }

    async fn spawn_recording_backend() -> (u16, Arc<Mutex<Vec<u8>>>) {
        let backend = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&received);
        crate::traced::spawn(async move {
            while let Ok((mut sock, _)) = backend.accept().await {
                let sink = Arc::clone(&sink);
                crate::traced::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    sink.lock().unwrap().extend_from_slice(&buf[..n]);
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the answer's fate is not what this backend records"
                    )]
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        (port, received)
    }

    /// The connection binds to `from`, so the proxy sees that address as the request's caller.
    async fn proxy_get_from(proxy_addr: SocketAddr, from: Ipv4Addr, authority: &str) -> String {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(SocketAddr::new(IpAddr::V4(from), 0)).unwrap();
        let mut client = socket.connect(proxy_addr).await.unwrap();
        let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    #[cfg(target_os = "linux")]
    async fn spawn_backend_on(lease: Ipv4Addr, body: &'static str) -> u16 {
        let backend = TcpListener::bind((lease, 0)).await.unwrap();
        let port = backend.local_addr().unwrap().port();
        crate::traced::spawn(async move {
            while let Ok((mut sock, _)) = backend.accept().await {
                crate::traced::spawn(async move {
                    let mut scratch = [0u8; 1024];
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the request is only read to be drained"
                    )]
                    let _ = sock.read(&mut scratch).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the answer's fate is not what this backend records"
                    )]
                    let _ = sock.write_all(response.as_bytes()).await;
                });
            }
        });
        port
    }

    /// Relays every connection on `held` to `remote`, standing in for the gvproxy forwarder.
    #[cfg(target_os = "linux")]
    fn spawn_forward(held: std::net::TcpListener, remote: SocketAddr) {
        held.set_nonblocking(true).unwrap();
        let listener = TcpListener::from_std(held).unwrap();
        crate::traced::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                crate::traced::spawn(async move {
                    let Ok(mut upstream) = TcpStream::connect(remote).await else {
                        return;
                    };
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "a closed relay is its outcome, not its failure"
                    )]
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
                });
            }
        });
    }

    #[cfg(target_os = "linux")]
    async fn wait_for_proxy_port(state: &crate::server::ServerStateHandle) -> u16 {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(port) = state.hostname_proxy_port().await {
                    return port;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the hostname proxy must publish and report its port")
    }

    #[cfg(target_os = "linux")]
    async fn wait_for_zone_port(state: &crate::server::ServerStateHandle) -> u16 {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(port) = state.zone_answerer_port().await {
                    return port;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the zone answerer must publish and report its port")
    }

    #[cfg(target_os = "linux")]
    async fn zone_lookup(addr: SocketAddr, name: &str) -> hickory_proto::op::Message {
        use hickory_proto::op::Message;
        use hickory_proto::rr::RecordType;

        use crate::net::answerer::encode_query;

        let client = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let query = encode_query(name, RecordType::A);
        client.send_to(&query, addr).await.unwrap();
        let mut scratch = [0u8; 512];
        let (len, _) =
            tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut scratch))
                .await
                .expect("the answerer must answer its published host port")
                .expect("a datagram, not a timeout");
        Message::from_vec(&scratch[..len]).expect("the answerer's reply decodes")
    }

    /// Relays each datagram on `held` to `remote`, standing in for the gvproxy forwarder.
    #[cfg(target_os = "linux")]
    fn spawn_udp_forward(held: std::net::UdpSocket, remote: SocketAddr) {
        held.set_nonblocking(true).unwrap();
        let listener = tokio::net::UdpSocket::from_std(held).unwrap();
        crate::traced::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((len, reply_to)) = listener.recv_from(&mut buf).await else {
                    return;
                };
                let Ok(upstream) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await
                else {
                    return;
                };
                let Ok(()) = upstream.connect(remote).await else {
                    return;
                };
                if upstream.send(&buf[..len]).await.is_err() {
                    return;
                }
                let mut scratch = [0u8; 512];
                if let Ok(Ok((n, _))) = tokio::time::timeout(
                    Duration::from_millis(500),
                    upstream.recv_from(&mut scratch),
                )
                .await
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the reply's fate is the test's to read from what came back"
                    )]
                    let _ = listener.send_to(&scratch[..n], reply_to).await;
                }
            }
        });
    }

    fn egress_denying_the_target() -> BoxPolicy {
        BoxPolicy {
            egress: Some(EgressPolicy {
                deny_subnets: Some(vec!["127.0.0.1/32".to_string()]),
                ..EgressPolicy::default()
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    fn egress_allowing_the_target() -> BoxPolicy {
        BoxPolicy {
            egress: Some(EgressPolicy {
                allow_subnets: Some(vec!["127.0.0.1/32".to_string()]),
                ..EgressPolicy::default()
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }
}
