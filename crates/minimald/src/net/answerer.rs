//! The box-zone answerer: a loopback DNS server that answers `*.min.internal` for the host OS.
//!
//! This module owns the DNS wire (decoding a query, encoding the reply that the shared decision in
//! [`boxes::core::zone_answer`] names, and the SOA its negatives cite) and the acquisition that
//! publishes zone rows over the machine-global channel or hosts the answerer itself.
//!
//! Every in-zone negative carries the zone's SOA with a 15 s `minimum` (RFC 2308) so the host
//! resolver can cache it. An uncacheable negative stalls every lookup on a macOS host. Every
//! record the answerer emits has a TTL of at most 15 s. An out-of-zone NXDOMAIN cites the
//! root-owned SOA ([`super::dns_gate::out_of_zone_soa_record`]) instead.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, Metadata, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use boxes::core::zone_answer;

use super::SwitchSubnet;
use super::dns::{HOSTNAME_SUFFIX, HostnameRegistry, ZoneEntry};
use super::proxy::BindFailure;

/// Port the box-zone answerer listens on. It is unprivileged, so a non-root daemon can bind it.
pub const ANSWERER_PORT: u16 = 7656;

pub(crate) const COMPONENT: &str = "zone-answerer";

/// Receive buffer size. A DNS query is tens of bytes.
const MAX_DATAGRAM: usize = 4096;

/// The box-zone lookup the answerer performs for each in-zone query.
pub trait Zone: Send + Sync + 'static {
    /// What the zone holds for a full `<name>.min.internal` name.
    fn zone_entry(&self, host: &str, node: &[Ipv4Addr]) -> ZoneEntry;
}

impl Zone for HostnameRegistry {
    fn zone_entry(&self, host: &str, node: &[Ipv4Addr]) -> ZoneEntry {
        HostnameRegistry::zone_entry(self, host, node)
    }
}

// Poison recovery matches the routing proxies' read of the same lock. The registry has no
// cross-field invariant a panicked writer could half-break, and answering `Absent` would
// NXDOMAIN every live box name.
impl Zone for std::sync::RwLock<HostnameRegistry> {
    fn zone_entry(&self, host: &str, node: &[Ipv4Addr]) -> ZoneEntry {
        match self.read() {
            Ok(guard) => guard.zone_entry(host, node),
            Err(poisoned) => poisoned.into_inner().zone_entry(host, node),
        }
    }
}

/// Which datagram sources the answerer serves. An off-machine source gets no reply, not even a
/// refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerScope {
    /// Only loopback. The source is checked per datagram, so a misbound socket never serves the
    /// zone to the network.
    Native,
    /// Loopback and the switch's own subnet are on-machine.
    Microvm { subnet: SwitchSubnet },
}

impl AnswerScope {
    fn allows(&self, peer: SocketAddr) -> bool {
        match peer.ip() {
            IpAddr::V4(ip) if ip.is_loopback() => true,
            IpAddr::V4(ip) => match self {
                Self::Native => false,
                Self::Microvm { subnet } => (u32::from(subnet.network())
                    ..=u32::from(subnet.broadcast()))
                    .contains(&u32::from(ip)),
            },
            IpAddr::V6(ip) => ip.is_loopback(),
        }
    }

    fn origin_for(&self, peer: SocketAddr) -> zone_answer::Origin {
        if self.allows(peer) {
            zone_answer::Origin::OnMachine
        } else {
            zone_answer::Origin::OffMachine
        }
    }
}

/// The box-zone answerer over one [`Zone`] table.
pub struct ZoneAnswerer<T: Zone = HostnameRegistry> {
    zone: Arc<T>,
    scope: AnswerScope,
    soa: Record,
}

impl<T: Zone> Clone for ZoneAnswerer<T> {
    fn clone(&self) -> Self {
        Self {
            zone: Arc::clone(&self.zone),
            scope: self.scope.clone(),
            soa: self.soa.clone(),
        }
    }
}

impl<T: Zone> ZoneAnswerer<T> {
    /// Builds an answerer over `zone` that serves the sources `scope` allows.
    #[must_use]
    pub fn new(zone: Arc<T>, scope: AnswerScope) -> Self {
        Self {
            zone,
            scope,
            soa: zone_soa(),
        }
    }

    /// The reply bytes for one datagram, or `None` to send nothing.
    ///
    /// `None` covers an off-machine source and a datagram that is not a query. Answering a
    /// response would start a reflection loop.
    #[must_use]
    pub fn respond(&self, peer: SocketAddr, datagram: &[u8]) -> Option<Vec<u8>> {
        let request = match Message::from_vec(datagram) {
            Ok(request) => request,
            Err(error) => {
                tracing::debug!(
                    component = COMPONENT,
                    %peer,
                    %error,
                    "dropping an unparseable box-zone datagram"
                );
                return None;
            }
        };
        if request.metadata.message_type != MessageType::Query {
            return None;
        }
        let query = request.queries.first().cloned()?;
        let qname = query.name().clone();
        let qtype = query.query_type();
        let asked = qname.to_lowercase().to_string();
        let asked = asked.strip_suffix('.').unwrap_or(&asked);

        let lookup = zone_answer::Lookup {
            name: asked.to_string(),
            record: if qtype == RecordType::A {
                zone_answer::RecordType::A
            } else {
                zone_answer::RecordType::Other
            },
            origin: self.scope.origin_for(peer),
        };
        let view = self.zone_view(asked);
        match zone_answer::decide(&lookup, &view) {
            zone_answer::Verdict::Silent => {
                tracing::warn!(
                    component = COMPONENT,
                    %peer,
                    name = asked,
                    query_type = ?qtype,
                    "refused an off-host box-zone lookup; the zone answers only this machine"
                );
                None
            }
            // `Silent` is matched first, so an off-host datagram never gets NotImp.
            _ if request.metadata.op_code != OpCode::Query => {
                let reply = Message::error_msg(
                    request.metadata.id,
                    request.metadata.op_code,
                    ResponseCode::NotImp,
                );
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "notimp",
                    "answered a box-zone lookup"
                );
                reply.to_vec().ok()
            }
            // Out of zone: NXDOMAIN citing the root-owned SOA. Not REFUSED, which glibc treats as
            // a temporary failure and retries. Not the zone's SOA, which certifies only the zone's
            // own negatives.
            zone_answer::Verdict::Refused => {
                let reply = self.reply(
                    &request,
                    query,
                    ResponseCode::NXDomain,
                    None,
                    false,
                    Some(super::dns_gate::out_of_zone_soa_record()),
                );
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "nxdomain-out-of-zone",
                    "answered an out-of-zone lookup"
                );
                reply
            }
            zone_answer::Verdict::Nodata => {
                let reply = self.reply(
                    &request,
                    query,
                    ResponseCode::NoError,
                    None,
                    true,
                    Some(self.soa.clone()),
                );
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "nodata",
                    "answered a box-zone lookup"
                );
                reply
            }
            zone_answer::Verdict::Nxdomain => {
                let reply = self.reply(
                    &request,
                    query,
                    ResponseCode::NXDomain,
                    None,
                    true,
                    Some(self.soa.clone()),
                );
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "nxdomain",
                    "answered a box-zone lookup"
                );
                reply
            }
            zone_answer::Verdict::Address(address) => {
                let record =
                    Record::from_rdata(qname, zone_answer::ANSWER_TTL_SECS, RData::A(A(address)));
                let reply = self.reply(
                    &request,
                    query,
                    ResponseCode::NoError,
                    Some(record),
                    true,
                    None,
                );
                tracing::debug!(
                    component = COMPONENT,
                    name = asked,
                    query_type = ?qtype,
                    answer = "a",
                    "answered a box-zone lookup"
                );
                reply
            }
        }
    }

    /// The registry's row for `asked`. `host.min.internal` is answered here at host loopback
    /// without asking the registry, so a box named `host` cannot take the host's name.
    fn zone_view(&self, asked: &str) -> zone_answer::ZoneView {
        let mut view = zone_answer::ZoneView::new();
        if asked.eq_ignore_ascii_case(zone_answer::HOST_ROW_NAME) {
            view.hold(
                zone_answer::HOST_ROW_NAME,
                zone_answer::ZoneRow {
                    address: Some(Ipv4Addr::LOCALHOST),
                    live: true,
                },
            );
            return view;
        }
        if let ZoneEntry::Held { address, .. } = self
            .zone
            // No node addresses are passed (see [`super::dns::is_host_answerable`]).
            .zone_entry(asked, &[])
        {
            view.hold(
                asked.to_string(),
                zone_answer::ZoneRow {
                    address,
                    live: true,
                },
            );
        }
        view
    }

    /// `soa` goes in the authority section. The out-of-zone NXDOMAIN passes the root-owned SOA
    /// so the zone's SOA never certifies another namespace.
    fn reply(
        &self,
        request: &Message,
        query: hickory_proto::op::Query,
        rcode: ResponseCode,
        answer: Option<Record>,
        authoritative: bool,
        soa: Option<Record>,
    ) -> Option<Vec<u8>> {
        let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
        reply.metadata = Metadata::response_from_request(&request.metadata);
        reply.metadata.authoritative = authoritative;
        reply.metadata.response_code = rcode;
        reply.add_query(query);
        if let Some(record) = answer {
            reply.add_answer(record);
        }
        if let Some(soa) = soa {
            reply.add_authority(soa);
        }
        reply.to_vec().ok()
    }
}

#[cfg(test)]
pub(crate) fn encode_query(name: &str, rtype: RecordType) -> Vec<u8> {
    use hickory_proto::op::Query;

    let qname = Name::from_utf8(name).expect("query name parses");
    let mut msg = Message::query();
    msg.add_query(Query::query(qname, rtype));
    msg.to_vec().expect("query encodes")
}

/// The zone's SOA. The zone has no secondaries, so every field but `minimum` is inert. All
/// fields carry the shared TTL ceiling.
fn zone_soa() -> Record {
    let apex = Name::from_utf8(format!("{HOSTNAME_SUFFIX}.")).expect("the zone apex parses");
    let mname = Name::from_utf8(format!("ns.{HOSTNAME_SUFFIX}.")).expect("the SOA mname parses");
    let rname =
        Name::from_utf8(format!("hostmaster.{HOSTNAME_SUFFIX}.")).expect("the SOA rname parses");
    // `SOA` is `#[non_exhaustive]`, so the constructor is the only way in.
    let soa = SOA::new(
        mname,
        rname,
        1,
        zone_answer::ANSWER_TTL_SECS as i32,
        zone_answer::ANSWER_TTL_SECS as i32,
        zone_answer::ANSWER_TTL_SECS as i32,
        zone_answer::ANSWER_TTL_SECS,
    );
    Record::from_rdata(apex, zone_answer::ANSWER_TTL_SECS, RData::SOA(soa))
}

/// Binds the answerer's UDP socket at `addr`. It logs nothing on failure, because the caller's
/// log line reports the retry schedule.
///
/// # Errors
///
/// Returns a [`BindFailure`] when the address cannot be bound.
pub async fn bind_answerer(addr: SocketAddr) -> Result<UdpSocket, BindFailure> {
    match UdpSocket::bind(addr).await {
        Ok(socket) => {
            tracing::info!(
                component = COMPONENT,
                %addr,
                status = "reachable",
                "box-zone answerer listen address is bindable"
            );
            Ok(socket)
        }
        Err(error) => Err(BindFailure {
            reason: format!("the daemon could not bind {addr}: {error}"),
            remedy: format!(
                "free the listen address; `lsof -nP -iUDP:{}` names the holder",
                addr.port()
            ),
            kind: error.kind(),
        }),
    }
}

/// Serves the zone on a bound socket. A reply that cannot be sent is logged and skipped.
///
/// # Errors
///
/// Returns the socket's error when the receive loop fails.
pub async fn serve<T: Zone>(socket: UdpSocket, answerer: ZoneAnswerer<T>) -> io::Result<()> {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        if let Some(reply) = answerer.respond(peer, &buf[..len])
            && let Err(error) = socket.send_to(&reply, peer).await
        {
            tracing::debug!(
                component = COMPONENT,
                %peer,
                %error,
                "could not send a box-zone reply"
            );
        }
    }
}

// Publish when the channel answers. Host only when the channel path is absent and the hook port
// is free. A channel that is present but refuses or times out is an error, never a reason to
// host. The wire is `minvmd`'s channel protocol, and the node-side copy must stay
// serde-compatible with it. The serving side gates on the hello's version.

/// One version for the whole wire: hello, publish and reply.
const CHANNEL_PROTOCOL_VERSION: u32 = zone_answer::CHANNEL_PROTOCOL_VERSION;

/// The machine-global channel socket, one per host whatever this daemon's state dir. `minvmd`
/// resolves the same path, so a native daemon and a VM host daemon are clients of one answerer.
pub const GLOBAL_CHANNEL_SOCK: &str = "/run/minimal/answerer.sock";

/// Only this file's presence says the answerer service is installed. A stale socket file
/// without it is a leftover.
pub const INSTALL_MARKER: &str = "/etc/systemd/system/minzoned.socket";

/// Overrides [`GLOBAL_CHANNEL_SOCK`]. Read only by test and debug builds, so no release build can
/// be pointed at another channel.
pub const CHANNEL_SOCK_ENV: &str = "MINIMAL_ANSWERER_CHANNEL_SOCK";

/// The variable that overrides [`INSTALL_MARKER`], under the same rule as
/// [`CHANNEL_SOCK_ENV`].
pub const INSTALL_MARKER_ENV: &str = "MINIMAL_ANSWERER_INSTALL_MARKER";

/// The largest line either side of the channel reads.
const MAX_REQUEST_LINE: usize = 64 * 1024;

/// Wake slice while a publish is held: the table-diff poll, the channel-death peek and the
/// release window poll.
const CONNECTION_POLL: Duration = Duration::from_millis(250);

/// How long before re-deciding the answerer when nothing woke the acquisition.
const PORT_RECHECK: Duration = Duration::from_secs(30);

/// First backoff after a present channel did not answer. Doubles per retry, capped at
/// [`PORT_RECHECK`].
const CHANNEL_RETRY: Duration = Duration::from_millis(250);

/// How long a released interim waits for the service's channel before it re-binds. The
/// installer's `systemctl start` after a release must fit inside it.
const RELEASE_WINDOW: Duration = Duration::from_secs(15);

const RELEASE_POLL: Duration = CONNECTION_POLL;

/// Delay before re-binding the hook port after the serve loop exited, so an instantly failing
/// serve does not loop hot.
const REBIND_BACKOFF: Duration = Duration::from_millis(250);

/// How long a hello's reply or a publish's ack may take before it counts as a refusal.
const CHANNEL_REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// The hello reply's `holder` for the installed service.
const SERVICE_HOLDER: &str = "service";

/// The `holder` for a daemon hosting the interim.
const DAEMON_HOLDER: &str = "daemon";

/// A path override from `var`, honoured only in test and debug builds.
fn debug_path_override(var: &str) -> Option<PathBuf> {
    #[cfg(any(test, debug_assertions))]
    {
        std::env::var_os(var)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(any(test, debug_assertions)))]
    {
        let _ = var;
        None
    }
}

/// The machine-global answerer channel's path.
#[must_use]
pub fn resolve_channel_sock() -> PathBuf {
    debug_path_override(CHANNEL_SOCK_ENV).unwrap_or_else(|| PathBuf::from(GLOBAL_CHANNEL_SOCK))
}

/// The installed service's marker path.
#[must_use]
pub fn resolve_install_marker() -> PathBuf {
    debug_path_override(INSTALL_MARKER_ENV).unwrap_or_else(|| PathBuf::from(INSTALL_MARKER))
}

/// One running box, as the carve-out re-check reads it.
#[derive(Debug, Clone)]
pub(crate) struct RunningBox {
    /// The box's name, or its id when it has none.
    pub(crate) name: String,
    /// Whether its launch placed it in a classifier leaf that decides its egress per box.
    pub(crate) placed_per_box: bool,
    /// Its network mode.
    pub(crate) network: boxes::NetworkMode,
    /// Its declared egress rules.
    pub(crate) egress: Option<boxes::EgressPolicy>,
}

/// What the answerer's acquisition reads from the daemon and reports to it.
pub(crate) trait AnswererDaemon: Send + Sync + 'static {
    /// The boxes the daemon runs now. The error is a message for the log.
    fn running_boxes(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<RunningBox>, String>> + Send;

    /// Whether the host decides a host-address box's egress verdict per box, as it stands now.
    fn can_decide_per_box(&self) -> bool;

    /// Records `port` as the port the answerer serves this daemon's names on.
    fn set_answerer_port(&self, port: u16) -> impl std::future::Future<Output = ()> + Send;

    /// Records that the answerer serves this daemon's names on no port.
    fn clear_answerer_port(&self) -> impl std::future::Future<Output = ()> + Send;

    /// The port the hostname proxy serves on, once it has recorded one.
    fn hostname_proxy_port(&self) -> impl std::future::Future<Output = Option<u16>> + Send;
}

/// What the daemon gives the answerer's acquisition when it starts it.
pub(crate) struct AnswererInputs<D> {
    /// The daemon's side: its running boxes, the host's ability and the port record.
    pub(crate) daemon: D,
    /// The box names the answerer publishes and serves.
    pub(crate) registry: Arc<std::sync::RwLock<HostnameRegistry>>,
    /// The directory that holds this daemon's node id.
    pub(crate) identity_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub(crate) struct AnswererPaths {
    channel: PathBuf,
    marker: PathBuf,
    release_window: Duration,
}

/// The `ListenDatagram=` bind the installed socket unit names, read from the unit file that is
/// also the install marker. `None` when the unit is unreadable or names no IPv4 bind, because
/// the documented default would be a guess.
fn recorded_service_bind(marker: &std::path::Path) -> Option<SocketAddr> {
    std::fs::read_to_string(marker).ok().and_then(|unit| {
        unit.lines().find_map(|line| {
            line.trim()
                .strip_prefix("ListenDatagram=")
                .and_then(|value| value.trim().parse::<SocketAddrV4>().ok())
                .map(SocketAddr::V4)
        })
    })
}

/// Records the service's bind as the serving answerer: the status, the reported port and the
/// live-answerer cell. A unit whose bind cannot be read clears all three, so the plan-time check
/// refuses new native deny-all launches as stale, and warns once until a bind is read again.
async fn adopt_service_bind(
    daemon: &impl AnswererDaemon,
    status: &AnswererStatus,
    holder: &str,
    marker: &std::path::Path,
    unit_warned: &mut bool,
) -> Option<SocketAddr> {
    if let Some(bind) = recorded_service_bind(marker) {
        *unit_warned = false;
        status.set(registered_status(holder, bind.port()));
        daemon.set_answerer_port(bind.port()).await;
        crate::net::classifier::set_live_answerer(bind);
        return Some(bind);
    }
    if !*unit_warned {
        *unit_warned = true;
        tracing::warn!(
            component = COMPONENT,
            unit = %marker.display(),
            "the installed answerer service's unit {} names no readable ListenDatagram= \
             bind; this daemon publishes to the service but claims no answerer bind, so \
             the live-answerer cell stays unset and new deny-all boxes are refused as \
             stale until the unit is reinstalled",
            marker.display()
        );
    }
    status.set(minimald_rpc::ZoneAnswererStatus::Starting);
    daemon.clear_answerer_port().await;
    crate::net::classifier::clear_live_answerer();
    None
}

/// The answerers that may hold a stale carve-out's target, each only while live. An address match
/// alone labels nothing, because a port held at a dead answerer's bind is someone else's.
#[derive(Debug, Clone, Copy, Default)]
struct HolderFacts {
    interim: Option<SocketAddr>,
    service: Option<SocketAddr>,
}

impl HolderFacts {
    async fn of(
        paths: &AnswererPaths,
        status: &AnswererStatus,
        interim_bind: Option<SocketAddr>,
    ) -> Self {
        let service = match recorded_service_bind(&paths.marker) {
            Some(bind)
                if tokio::net::UnixStream::connect(&paths.channel)
                    .await
                    .is_ok() =>
            {
                Some(bind)
            }
            _ => None,
        };
        Self {
            interim: interim_bind.filter(|_| status.hosting()),
            service,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CarveOutHolder {
    ManagerHeld,
    Interim,
    Free,
    NonMinimal,
}

/// Probes `target` and classifies its holder against `facts`. A bind that fails for another
/// reason (the address is not on this host) has nothing behind it, so it reads free.
fn classify_carve_out_target(target: SocketAddrV4, facts: &HolderFacts) -> CarveOutHolder {
    // std's `UdpSocket::bind` sets neither SO_REUSEADDR nor SO_REUSEPORT, so a holder that bound
    // with either flag still refuses this probe with AddrInUse. A held target never reads free.
    match std::net::UdpSocket::bind(target) {
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            let target = SocketAddr::V4(target);
            if facts.interim == Some(target) {
                CarveOutHolder::Interim
            } else if facts.service == Some(target) {
                CarveOutHolder::ManagerHeld
            } else {
                CarveOutHolder::NonMinimal
            }
        }
        Ok(_) | Err(_) => CarveOutHolder::Free,
    }
}

/// One zone row on the wire. The holder re-applies the address gate as it folds the row in, so no
/// registration can put an address in the zone that the host may not be told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RegisteredRow {
    name: String,
    address: Option<Ipv4Addr>,
    /// A live row with no address is a held name with nothing to tell (NODATA), not a dead one.
    live: bool,
}

/// The first line a node sends on the channel. A version mismatch is the one reason a healthy
/// channel refuses a node outright.
#[derive(Debug, Serialize, Deserialize)]
struct Hello {
    node: String,
    version: u32,
}

/// One publish message: a whole table's zone rows, on one line.
#[derive(Debug, Serialize, Deserialize)]
struct PublishRequest {
    rows: Vec<RegisteredRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RefusedRow {
    name: String,
    reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct RegistrationReply {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    refused: Vec<RefusedRow>,
    /// `service` or `daemon`. Absent on a publish's reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    holder: Option<String>,
}

/// Every message on the channel is a single line.
async fn write_line<T: ?Sized + Serialize>(
    stream: &mut tokio::net::UnixStream,
    message: &T,
) -> io::Result<()> {
    let mut line = serde_json_lenient::to_string(message).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("channel line did not serialize: {error}"),
        )
    })?;
    line.push('\n');
    use tokio::io::AsyncWriteExt as _;
    stream.write_all(line.as_bytes()).await?;
    stream.flush().await
}

/// Reads one reply line. Callers bound it with [`CHANNEL_REPLY_TIMEOUT`].
async fn read_reply_line(stream: &mut tokio::net::UnixStream) -> io::Result<Option<String>> {
    use tokio::io::AsyncReadExt as _;

    let mut line = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let read = stream.read(&mut buf).await?;
        if read == 0 {
            return if line.is_empty() {
                Ok(None)
            } else {
                Ok(Some(String::from_utf8_lossy(&line).into_owned()))
            };
        }
        if let Some(newline) = buf[..read].iter().position(|byte| *byte == b'\n') {
            line.extend_from_slice(&buf[..newline]);
            return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
        }
        line.extend_from_slice(&buf[..read]);
        if line.len() > MAX_REQUEST_LINE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("channel line exceeded {MAX_REQUEST_LINE} bytes without a newline"),
            ));
        }
    }
}

/// This daemon's publish, held by the connection it arrived on. Dropping it retires the rows, so
/// a daemon that exits never leaves names answering. Re-publishing over the same connection is
/// idempotent.
struct Registration {
    stream: tokio::net::UnixStream,
}

impl Registration {
    /// Re-publishes `rows` and waits for the ack. An error means the publish did not land and the
    /// caller must connect again. Refused rows come back with the ack.
    async fn send(&mut self, rows: Vec<RegisteredRow>) -> io::Result<Vec<RefusedRow>> {
        write_line(&mut self.stream, &PublishRequest { rows }).await?;
        let reply_line =
            tokio::time::timeout(CHANNEL_REPLY_TIMEOUT, read_reply_line(&mut self.stream))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the answerer did not acknowledge the publish in time",
                    )
                })??;
        let Some(reply_line) = reply_line else {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "the answerer's end of the channel closed before it acknowledged the publish",
            ));
        };
        let reply: RegistrationReply =
            serde_json_lenient::from_str(&reply_line).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the answerer's reply did not parse: {error}"),
                )
            })?;
        if !reply.ok {
            return Err(io::Error::new(
                // PermissionDenied, not ConnectionRefused: ConnectionRefused marks a channel
                // socket file with no listener, and here the answerer answered no.
                io::ErrorKind::PermissionDenied,
                reply
                    .error
                    .unwrap_or_else(|| "the answerer refused the publish".to_string()),
            ));
        }
        Ok(reply.refused)
    }

    /// Whether the answerer's end of the held connection is still there. One byte is peeked and
    /// never consumed, so the next publish's reply stays unread. `Ok(false)` means the end closed
    /// (a service restart) and the rows are gone. `Err` is read as the same loss.
    fn answerer_alive(&self) -> io::Result<bool> {
        use std::os::fd::AsRawFd as _;

        let mut probe = 0u8;
        // SAFETY: recv writes at most one byte into `probe`, whose length is
        // passed alongside it; the fd is the stream's own and stays valid
        // for the borrow's life. MSG_PEEK never consumes, MSG_DONTWAIT
        // never blocks.
        let seen = unsafe {
            libc::recv(
                self.stream.as_raw_fd(),
                std::ptr::addr_of_mut!(probe).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if seen < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock || error.kind() == io::ErrorKind::TimedOut
            {
                // Nothing waiting: a live answerer with nothing to say.
                return Ok(true);
            }
            return Err(error);
        }
        Ok(seen != 0)
    }
}

struct Published {
    registration: Registration,
    holder: String,
    refused: Vec<RefusedRow>,
    /// The rows the publish carried: the held publish's diff baseline.
    carried: Vec<RegisteredRow>,
    /// The registry generation the carried rows stood at, 0 when the rows were not read from a
    /// registry.
    generation: u64,
}

/// The socket is owner-only, so a connect refused by its mode means the DNS service is another
/// account's.
const FOREIGN_CHANNEL_CONNECT: &str = "the host's DNS service belongs to another account; \
     hosts with more than one operator are not supported";

/// Says a refusal by the socket's mode as [`FOREIGN_CHANNEL_CONNECT`]. The kind stays
/// `PermissionDenied`, as the gate's refusal carries.
fn foreign_channel_connect(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        io::Error::new(io::ErrorKind::PermissionDenied, FOREIGN_CHANNEL_CONNECT)
    } else {
        error
    }
}

/// Connects to the channel and publishes `rows`. The error kinds the acquisition decides over are
/// `NotFound` (no channel at the path), `ConnectionRefused` (a socket file with no listener) and
/// every other failure (a present channel that did not answer).
async fn connect_and_publish(
    channel: &std::path::Path,
    node: &str,
    rows: Vec<RegisteredRow>,
) -> io::Result<Published> {
    let mut stream = tokio::net::UnixStream::connect(channel)
        .await
        .map_err(foreign_channel_connect)?;
    write_line(
        &mut stream,
        &Hello {
            node: node.to_string(),
            version: CHANNEL_PROTOCOL_VERSION,
        },
    )
    .await?;
    let reply_line = tokio::time::timeout(CHANNEL_REPLY_TIMEOUT, read_reply_line(&mut stream))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "the answerer service did not answer the hello in time",
            )
        })??;
    let Some(reply_line) = reply_line else {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "the answerer's end of the channel closed before its hello reply",
        ));
    };
    let reply: RegistrationReply = serde_json_lenient::from_str(&reply_line).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the answerer's hello reply did not parse: {error}"),
        )
    })?;
    if !reply.ok {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            reply
                .error
                .unwrap_or_else(|| "the answerer refused this node's hello".to_string()),
        ));
    }
    let holder = reply.holder.unwrap_or(DAEMON_HOLDER.to_string());
    let mut registration = Registration { stream };
    let refused = registration.send(rows.clone()).await?;
    Ok(Published {
        registration,
        holder,
        refused,
        carried: rows,
        generation: 0,
    })
}

/// [`connect_and_publish`] with the registry's table, recording its generation as the installed
/// answerer's.
async fn connect_and_publish_observed(
    channel: &std::path::Path,
    node: &str,
    registry: &Arc<std::sync::RwLock<HostnameRegistry>>,
) -> io::Result<Published> {
    let (generation, rows) = observed_rows_of(registry);
    let started = tokio::time::Instant::now();
    let mut published = connect_and_publish(channel, node, rows).await?;
    published.generation = generation;
    acknowledged_publish(
        registry,
        generation,
        published.carried.len(),
        started.elapsed(),
    );
    Ok(published)
}

/// The registry's zone table as channel rows, with its generation. Takes the write lock for the
/// comparison. Poison recovery matches the serving side: a panicked writer's half-state is
/// answered as it stands.
fn observed_rows_of(
    registry: &Arc<std::sync::RwLock<HostnameRegistry>>,
) -> (u64, Vec<RegisteredRow>) {
    let (generation, rows) = match registry.write() {
        Ok(mut guard) => guard.observe_zone(),
        Err(poisoned) => poisoned.into_inner().observe_zone(),
    };
    let rows = rows
        .into_iter()
        .map(|row| RegisteredRow {
            name: row.name,
            address: row.address,
            live: true,
        })
        .collect();
    (generation, rows)
}

fn publish_track_of(
    registry: &Arc<std::sync::RwLock<HostnameRegistry>>,
) -> crate::net::dns::ZonePublishTrack {
    match registry.read() {
        Ok(guard) => guard.zone_publish_track(),
        Err(poisoned) => poisoned.into_inner().zone_publish_track(),
    }
}

fn acknowledged_publish(
    registry: &Arc<std::sync::RwLock<HostnameRegistry>>,
    generation: u64,
    rows: usize,
    took: Duration,
) {
    publish_track_of(registry).acknowledge(generation);
    tracing::debug!(
        component = COMPONENT,
        generation,
        rows,
        acknowledged_ms = took.as_millis(),
        "the answerer acknowledged a publish of the zone table"
    );
}

/// The canonical identity dir plus a `#native` tail, so the id is stable across restarts and
/// symlinked spellings, and no two daemons on one machine share one.
fn node_id(identity_dir: &std::path::Path) -> String {
    let canonical =
        std::fs::canonicalize(identity_dir).unwrap_or_else(|_| identity_dir.to_path_buf());
    format!("{}#native", canonical.display())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleaseReply {
    pub acted: bool,
    pub detail: String,
}

impl ReleaseReply {
    fn acted(detail: impl Into<String>) -> Self {
        Self {
            acted: true,
            detail: detail.into(),
        }
    }

    fn no_op(detail: impl Into<String>) -> Self {
        Self {
            acted: false,
            detail: detail.into(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum HandoverCommand {
    /// Stop the interim, free the port and wait for the service's channel.
    Release(oneshot::Sender<ReleaseReply>),
    /// Re-bind the interim at once.
    Cancel(oneshot::Sender<ReleaseReply>),
}

#[derive(Debug)]
struct AnswererShared {
    status: std::sync::Mutex<minimald_rpc::ZoneAnswererStatus>,
    hosting: std::sync::atomic::AtomicBool,
    commands: std::sync::Mutex<Option<mpsc::Sender<HandoverCommand>>>,
}

/// A cloneable cell the acquisition writes from its own task and the control socket reads.
#[derive(Debug, Clone)]
pub(crate) struct AnswererStatus(Arc<AnswererShared>);

impl AnswererStatus {
    #[must_use]
    pub(crate) fn starting() -> Self {
        Self(Arc::new(AnswererShared {
            status: std::sync::Mutex::new(minimald_rpc::ZoneAnswererStatus::Starting),
            hosting: std::sync::atomic::AtomicBool::new(false),
            commands: std::sync::Mutex::new(None),
        }))
    }

    #[must_use]
    pub(crate) fn get(&self) -> minimald_rpc::ZoneAnswererStatus {
        self.0
            .status
            .lock()
            .expect("the answerer status lock is never held across a panic")
            .clone()
    }

    pub(crate) fn set(&self, status: minimald_rpc::ZoneAnswererStatus) {
        *self
            .0
            .status
            .lock()
            .expect("the answerer status lock is never held across a panic") = status;
    }

    /// Marks whether this daemon hosts the interim (or is inside a release
    /// window it may re-bind from).
    pub(crate) fn set_hosting(&self, hosting: bool) {
        self.0
            .hosting
            .store(hosting, std::sync::atomic::Ordering::SeqCst);
    }

    #[must_use]
    pub(crate) fn hosting(&self) -> bool {
        self.0.hosting.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn attach_commands(&self) -> mpsc::Receiver<HandoverCommand> {
        let (sender, receiver) = mpsc::channel(8);
        *self
            .0
            .commands
            .lock()
            .expect("the answerer command lock is never held across a panic") = Some(sender);
        receiver
    }

    /// Asks the acquisition to release its interim answerer. Answered once the port is free, or as
    /// a no-op by a daemon that hosts no interim.
    #[must_use]
    pub(crate) async fn release(&self) -> ReleaseReply {
        self.ask(HandoverCommand::Release, "nothing to release")
            .await
    }

    /// Cancels a pending release and re-binds the interim at once.
    #[must_use]
    pub(crate) async fn release_cancel(&self) -> ReleaseReply {
        self.ask(HandoverCommand::Cancel, "nothing to re-bind")
            .await
    }

    async fn ask(
        &self,
        command: fn(oneshot::Sender<ReleaseReply>) -> HandoverCommand,
        nothing: &str,
    ) -> ReleaseReply {
        if !self.hosting() {
            return ReleaseReply::no_op(format!(
                "this native daemon hosts no interim answerer; {nothing}"
            ));
        }
        let Some(sender) = self.sender() else {
            return ReleaseReply::no_op(format!(
                "this native daemon hosts no interim answerer; {nothing}"
            ));
        };
        let (reply_to, reply) = oneshot::channel();
        if sender.send(command(reply_to)).await.is_err() {
            return ReleaseReply::no_op(format!(
                "this native daemon hosts no interim answerer; {nothing}"
            ));
        }
        match tokio::time::timeout(CHANNEL_REPLY_TIMEOUT + RELEASE_WINDOW, reply).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) | Err(_) => ReleaseReply::no_op("the acquisition did not answer in time"),
        }
    }

    fn sender(&self) -> Option<mpsc::Sender<HandoverCommand>> {
        self.0
            .commands
            .lock()
            .expect("the answerer command lock is never held across a panic")
            .clone()
    }
}

fn refuse_command(command: HandoverCommand) {
    match command {
        HandoverCommand::Release(reply) | HandoverCommand::Cancel(reply) => {
            let _ = reply.send(ReleaseReply::no_op(
                "this native daemon hosts no interim answerer",
            ));
        }
    }
}

/// The port is the serving answerer's bind ([`recorded_service_bind`]), which is not this
/// daemon's hook port when the machine pins that elsewhere.
fn registered_status(holder: &str, port: u16) -> minimald_rpc::ZoneAnswererStatus {
    if holder == SERVICE_HOLDER {
        minimald_rpc::ZoneAnswererStatus::ManagerHeld { port }
    } else {
        minimald_rpc::ZoneAnswererStatus::Registered { port }
    }
}

fn announce_publish(holder: &str, port: u16, channel: &std::path::Path, node: &str) {
    let whose = match holder {
        SERVICE_HOLDER => "the manager-held answerer service",
        _ => "another daemon holding the port (the single-operator interim)",
    };
    tracing::info!(
        component = COMPONENT,
        holder = %holder,
        port,
        node = %node,
        channel = %channel.display(),
        "the zone answerer is held by {whose}; registered this table's zone rows with it \
         over the machine-global channel at {} and hosts nothing here",
        channel.display()
    );
}

fn warn_refused(node: &str, refused: &[RefusedRow]) {
    for row in refused {
        tracing::warn!(
            component = COMPONENT,
            node = %node,
            name = %row.name,
            reason = %row.reason,
            "the answerer refused to hold a zone row; the name does not answer through it"
        );
    }
}

/// A publish whose channel closed. This daemon holds no socket at the hook port while it
/// publishes, so this is not [`surface_error`]'s port held with no channel. The status reads
/// `Starting` until the acquisition reconnects or hosts, and the warn names the loss once per
/// streak.
fn surface_channel_lost(status: &AnswererStatus, erroring: &mut bool, why: &str) {
    if !*erroring {
        *erroring = true;
        tracing::warn!(
            component = COMPONENT,
            why,
            "the zone answerer's channel closed under this daemon's publish; reconnecting"
        );
    }
    status.set(minimald_rpc::ZoneAnswererStatus::Starting);
}

/// Surfaces a channel that is present but did not answer, or a hook port another process holds:
/// `PortHeldNoChannel` plus one warn on first entry. This daemon neither hosts nor publishes
/// here, so its reported `zone_answerer_port` is cleared and no stale port says the lost one is
/// its own.
async fn surface_error(
    daemon: &impl AnswererDaemon,
    status: &AnswererStatus,
    port: u16,
    erroring: &mut bool,
    why: &str,
) {
    daemon.clear_answerer_port().await;
    if !*erroring {
        *erroring = true;
        tracing::warn!(
            component = COMPONENT,
            port,
            why,
            "the zone answerer is not serving this daemon's names; retrying"
        );
    }
    status.set(minimald_rpc::ZoneAnswererStatus::PortHeldNoChannel { port });
}

/// Names every live deny-all box whose resolver carve-out no longer matches the live answerer
/// bind, with the remedy the launch refusal names. The table is root's and not this daemon's to
/// move.
///
/// `live` is the bind just written to the live-answerer cell, or `None` after a clear. `said` is
/// the last refusal logged, so the same stale state is named once and the return to a matching
/// bind logs one info line.
async fn recheck_live_carve_outs(
    daemon: &impl AnswererDaemon,
    live: Option<SocketAddr>,
    facts: &HolderFacts,
    said: &mut Option<String>,
) {
    // Test stand-in for the table probe's duration.
    #[cfg(test)]
    {
        let stall = RECHECK_STALL.with(std::cell::Cell::get);
        if !stall.is_zero() {
            tokio::time::sleep(stall).await;
        }
    }
    // Only a host that decides per box has carve-outs the table enforces.
    if !daemon.can_decide_per_box() {
        return;
    }
    // Re-read the recorded carve-out, because the table's target cannot have moved with the bind.
    // The probe spawns a child under the process-wide probe lock, so it runs on the blocking
    // pool and this task keeps answering the control socket.
    let recorded = crate::traced::spawn_blocking(|| {
        crate::net::classifier::decide_now(
            std::path::Path::new(sandbox::classifier::TREE_ROOT),
            sandbox::classifier::own_mountinfo().as_deref(),
            false,
        )
        .carve_out()
    })
    .await
    .unwrap_or_default();
    recheck_live_carve_outs_against(daemon, recorded, live, facts, said).await;
}

#[cfg(test)]
thread_local! {
    /// Stall before the re-check runs on this thread, zero unless a test sets it.
    static RECHECK_STALL: std::cell::Cell<Duration> =
        const { std::cell::Cell::new(Duration::ZERO) };
}

/// [`recheck_live_carve_outs`] over a caller-named recorded half, so tests reach every arm.
async fn recheck_live_carve_outs_against(
    daemon: &impl AnswererDaemon,
    recorded: Option<SocketAddrV4>,
    live: Option<SocketAddr>,
    facts: &HolderFacts,
    said: &mut Option<String>,
) {
    let refusal = crate::net::classifier::stale_carve_out_refusal(recorded, live);
    match refusal {
        Some(why) => {
            let holder = recorded.map(|target| (target, classify_carve_out_target(target, facts)));
            let key = format!("{why} [holder: {:?}]", holder.map(|(_, class)| class));
            // Name the same stale state once, or the acquisition's polling re-logs every box each
            // wake slice. A changed holder is a new state.
            if said.as_deref() == Some(&key) {
                return;
            }
            // Live deny-all boxes placed per box over host addresses.
            let running = match daemon.running_boxes().await {
                Ok(running) => running,
                Err(error) => {
                    tracing::warn!(
                        component = COMPONENT,
                        %error,
                        "could not enumerate the sessions for a carve-out re-check"
                    );
                    return;
                }
            };
            for running_box in running {
                if !running_box.placed_per_box
                    || running_box.network != boxes::NetworkMode::HostNet
                    || crate::net::classifier::verdict_of(running_box.egress.as_ref())
                        != sandbox::config::Verdict::Deny
                {
                    continue;
                }
                let name = running_box.name;
                if let Some((target, CarveOutHolder::NonMinimal)) = holder {
                    tracing::error!(
                        component = COMPONENT,
                        session = %name,
                        target = %target,
                        holder = "non-Minimal",
                        live_bind = ?live,
                        refusal = %why,
                        "box {name}'s resolver carve-out reaches a non-Minimal listener at \
                         {target}; stop the box with `min box rm --force {name}` until the \
                         table is reinstalled at the live answerer"
                    );
                    continue;
                }
                tracing::error!(
                    component = COMPONENT,
                    session = %name,
                    holder = ?holder.map(|(_, class)| class),
                    live_bind = ?live,
                    refusal = %why,
                    "a live deny-all box's resolver carve-out no longer names the answerer \
                     actually serving; its lookups reach the recorded bind until the table \
                     is reinstalled at the live one"
                );
            }
            *said = Some(key);
        }
        None => {
            if said.is_some() {
                *said = None;
                tracing::info!(
                    component = COMPONENT,
                    live_bind = ?live,
                    "the live answerer bind matches the table's recorded carve-out again; \
                     a deny-all box's lookups reach the answerer actually serving"
                );
            }
        }
    }
}

/// How long [`log_live_name_surface`] waits for the hostname proxy to record its port. The two
/// listeners start together and normally land milliseconds apart. A proxy still unrecorded after
/// this is retrying a held port, and its own startup line records it when it lands.
const PROXY_PORT_SETTLE: Duration = Duration::from_secs(2);

/// Logs that this daemon's answerer is bound on `zone_answerer_port`, and whether the hostname
/// proxy serves beside it, at the moment the bind succeeds.
///
/// The line claims only the daemon's half: the answerer is bound. Native DNS is the live name
/// surface only once the host's resolver routes the zone to it, which this daemon cannot read, so
/// the line points at `min ls`. The proxy's port is read after [`PROXY_PORT_SETTLE`], because the
/// two listeners start on separate drivers and neither waits for the other.
pub(crate) async fn log_live_name_surface(daemon: &impl AnswererDaemon, zone_answerer_port: u16) {
    let hostname_proxy_port = settled_proxy_port(daemon).await;
    let proxy_half = match hostname_proxy_port {
        Some(port) => format!("the hostname proxy keeps serving on 127.0.0.1:{port}"),
        None => "the hostname proxy is not serving (yet)".to_string(),
    };
    tracing::info!(
        answerer_bound = true,
        zone_answerer_port,
        proxy_serves = hostname_proxy_port.is_some(),
        hostname_proxy_port = ?hostname_proxy_port,
        "this daemon's box-zone answerer is bound on 127.0.0.1:{zone_answerer_port}; \
         native DNS is the live name surface on the host once its resolver routes \
         the zone to it; `min ls` reports the host's surface; {proxy_half}"
    );
}

/// The hostname proxy's recorded port, polled until it lands or [`PROXY_PORT_SETTLE`] runs out.
async fn settled_proxy_port(daemon: &impl AnswererDaemon) -> Option<u16> {
    const POLL: Duration = Duration::from_millis(25);
    let deadline = tokio::time::Instant::now() + PROXY_PORT_SETTLE;
    loop {
        if let Some(port) = daemon.hostname_proxy_port().await {
            return Some(port);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Drives the publish-or-host acquisition until `shutdown` ends it.
pub(crate) async fn acquire(
    inputs: AnswererInputs<impl AnswererDaemon>,
    hook_port: u16,
    status: AnswererStatus,
    shutdown: CancellationToken,
) {
    acquire_at(
        inputs,
        hook_port,
        status,
        AnswererPaths {
            channel: resolve_channel_sock(),
            marker: resolve_install_marker(),
            release_window: RELEASE_WINDOW,
        },
        shutdown,
    )
    .await;
}

/// [`acquire`] over caller-named paths.
async fn acquire_at(
    inputs: AnswererInputs<impl AnswererDaemon>,
    hook_port: u16,
    status: AnswererStatus,
    paths: AnswererPaths,
    shutdown: CancellationToken,
) {
    let AnswererInputs {
        daemon,
        registry,
        identity_dir,
    } = inputs;
    let track = publish_track_of(&registry);
    track.set_publishing(paths.marker.exists());
    let node = node_id(&identity_dir);
    let mut commands = status.attach_commands();
    let mut retry = CHANNEL_RETRY;
    let mut erroring = false;
    let mut published_once = false;
    let mut stale_global_once = false;
    let mut stale_once = false;
    let mut carve_out_said: Option<String> = None;
    let mut unit_warned = false;

    loop {
        if shutdown.is_cancelled() {
            track.set_publishing(false);
            return;
        }
        // The installed service first, decided by its marker: its channel or nothing.
        let installed = paths.marker.exists();
        // A name change waits for the installed answerer's ack only while there is one.
        track.set_publishing(installed);
        let channel = &paths.channel;
        // A socket at the channel path with no install marker is a leftover or a foreign
        // program's, so the path counts as absent and the host arm decides. Never publish into a
        // channel nobody installed.
        let stale_global_socket = !installed && std::fs::symlink_metadata(channel).is_ok();
        if stale_global_socket && !stale_global_once {
            stale_global_once = true;
            tracing::info!(
                component = COMPONENT,
                channel = %channel.display(),
                marker = %paths.marker.display(),
                "a socket sits at the machine-global answerer channel path but no answerer \
                 service is installed (no install marker); treating the path as absent"
            );
        }
        let attempt = if stale_global_socket {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no install marker beside the channel path",
            ))
        } else {
            connect_and_publish_observed(channel, &node, &registry).await
        };
        match attempt {
            Ok(published) => {
                retry = CHANNEL_RETRY;
                erroring = false;
                warn_refused(&node, &published.refused);
                if !published_once {
                    published_once = true;
                    announce_publish(&published.holder, hook_port, channel, &node);
                }
                // The live bind a deny-all box's carve-out must name is the service's recorded one.
                // The status and box replies name it too, because this daemon's hook port can
                // be pinned elsewhere than where the service serves.
                let service_bind = adopt_service_bind(
                    &daemon,
                    &status,
                    &published.holder,
                    &paths.marker,
                    &mut unit_warned,
                )
                .await;
                // The service is live, so its bind is its own. The re-check runs beside the held
                // publish, never before it. On a host that decides per box it probes the table for
                // seconds, and a name change registered during the first publish waits for the held
                // publish's ack. Run first, the probe outlasted that wait's bound and an activate
                // right after a daemon start returned before its name answered.
                let holder_facts = HolderFacts {
                    interim: None,
                    service: service_bind,
                };
                let (held, ()) = tokio::join!(
                    hold_the_publish(
                        &registry,
                        &mut commands,
                        published.registration,
                        published.carried,
                        published.generation,
                        &status,
                        &node,
                        &mut erroring,
                        &shutdown,
                    ),
                    recheck_live_carve_outs(
                        &daemon,
                        service_bind,
                        &holder_facts,
                        &mut carve_out_said,
                    ),
                );
                if !held {
                    // The connection's end withdraws the rows, so the cell clears with it.
                    crate::net::classifier::clear_live_answerer();
                    recheck_live_carve_outs(
                        &daemon,
                        None,
                        &HolderFacts::of(&paths, &status, None).await,
                        &mut carve_out_said,
                    )
                    .await;
                }
                continue;
            }
            // An installed service whose channel did not answer is an error, never a reason to host.
            Err(error) if installed => {
                surface_error(
                    &daemon,
                    &status,
                    hook_port,
                    &mut erroring,
                    &format!(
                        "the answerer service is installed ({}) but its channel {} did not \
                         answer: {error}",
                        paths.marker.display(),
                        channel.display()
                    ),
                )
                .await;
                wait_out_commands(&mut commands, retry, &shutdown).await;
                retry = (retry * 2).min(PORT_RECHECK);
                continue;
            }
            // No channel at the path: the host arm decides.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            // A refused connect is a socket file with no listener, the leftover of a dead service.
            // Without a marker this is caught before the connect, so reaching here is a race
            // between the two reads. The host arm takes the answerer either way. The socket file
            // is the service manager's to remove.
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                if !stale_once {
                    stale_once = true;
                    tracing::info!(
                        component = COMPONENT,
                        channel = %channel.display(),
                        "the answerer channel socket file is a dead holder's leftover: nothing \
                         listens behind it, so this daemon takes the zone answerer from here"
                    );
                }
            }
            // A live channel that refuses or times out is an error, never a reason to host.
            Err(error) => {
                surface_error(
                    &daemon,
                    &status,
                    hook_port,
                    &mut erroring,
                    &format!("the answerer channel is present but did not answer: {error}"),
                )
                .await;
                wait_out_commands(&mut commands, retry, &shutdown).await;
                retry = (retry * 2).min(PORT_RECHECK);
                continue;
            }
        }
        // Host arm: no service and no channel, so host the answerer when the hook port is free.
        match tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, hook_port)).await {
            Ok(socket) => {
                host_the_interim(
                    &daemon,
                    &registry,
                    &mut commands,
                    socket,
                    hook_port,
                    &paths,
                    &node,
                    &status,
                    &mut erroring,
                    &mut carve_out_said,
                    &mut unit_warned,
                    &shutdown,
                )
                .await;
            }
            // The hook port is held by a process that is no client of the channel (a native
            // minimald publishes instead of holding the port while a channel answers), so the
            // holder is foreign or another operator's daemon. Surface an error and retry on the
            // recheck cadence.
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                let why = channelless_holder_error(hook_port, hook_port_holder(hook_port));
                surface_error(&daemon, &status, hook_port, &mut erroring, &why).await;
                wait_out_commands(&mut commands, PORT_RECHECK, &shutdown).await;
            }
            Err(error) => {
                let why = format!(
                    "could not bind the zone answerer's hook port 127.0.0.1:{hook_port}: \
                     {error}; free port {hook_port} or set the answerer's port"
                );
                surface_error(&daemon, &status, hook_port, &mut erroring, &why).await;
                wait_out_commands(&mut commands, PORT_RECHECK, &shutdown).await;
            }
        }
    }
}

/// Waits out a backoff slice, answering every handover command now with a no-op instead of
/// queuing it.
async fn wait_out_commands(
    commands: &mut mpsc::Receiver<HandoverCommand>,
    bound: Duration,
    shutdown: &CancellationToken,
) {
    let deadline = tokio::time::Instant::now() + bound;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() || shutdown.is_cancelled() {
            return;
        }
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else { return };
                refuse_command(command);
            }
            _ = tokio::time::sleep(remaining) => return,
            // A shutdown ends the wait now, not at the end of the slice: a foreign process
            // holding the hook port keeps this wait running for the whole recheck cadence.
            () = shutdown.cancelled() => return,
        }
    }
}

/// Keeps one publish held until the connection closes, shutdown, or a handover command (a
/// no-op, because there is no interim to release). Returns whether the connection is still held.
/// `false` is the withdrawal, and the registration drops with the return.
///
/// A table change wakes it by ping when a name change waits for its ack, and by a diff poll on
/// [`CONNECTION_POLL`] otherwise. [`PORT_RECHECK`] forces a full re-publish.
///
/// The diff baseline is `carried`, never a fresh read: a row registered while the first publish
/// was in flight differs from it, so it goes out at the next wake rather than at the recheck.
#[expect(clippy::too_many_arguments, reason = "the loop's own state, threaded")]
async fn hold_the_publish(
    registry: &Arc<std::sync::RwLock<HostnameRegistry>>,
    commands: &mut mpsc::Receiver<HandoverCommand>,
    mut registration: Registration,
    carried: Vec<RegisteredRow>,
    carried_generation: u64,
    status: &AnswererStatus,
    node: &str,
    erroring: &mut bool,
    shutdown: &CancellationToken,
) -> bool {
    let track = publish_track_of(registry);
    track.acknowledge(carried_generation);
    let mut last = carried;
    let mut recheck_at = tokio::time::Instant::now() + PORT_RECHECK;
    loop {
        let sent = tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                return false;
            }
            command = commands.recv() => {
                let Some(command) = command else {
                    return false;
                };
                refuse_command(command);
                continue;
            }
            _ = tokio::time::sleep_until(recheck_at) => {
                recheck_at = tokio::time::Instant::now() + PORT_RECHECK;
                send_observed(registry, &mut registration, node, &mut last, true).await
            }
            () = track.changed() => {
                send_observed(registry, &mut registration, node, &mut last, false).await
            }
            _ = tokio::time::sleep(CONNECTION_POLL) => {
                // One peeked byte per slice, so a service restart is noticed at the slice and stays
                // a short absence. Anything the peek could not say reads as the same loss.
                if !registration.answerer_alive().unwrap_or(false) {
                    surface_channel_lost(
                        status,
                        erroring,
                        "the answerer's end of the channel closed (a service restart)",
                    );
                    return false;
                }
                send_observed(registry, &mut registration, node, &mut last, false).await
            }
        };
        if let Err(error) = sent {
            surface_channel_lost(
                status,
                erroring,
                &format!(
                    "the answerer's end of the channel closed while holding the \
                     publish (a service restart): {error}"
                ),
            );
            return false;
        }
    }
}

/// Sends the table when it differs from `last`, or always with `force`, and records the
/// acknowledged generation. A table equal to `last` counts as acknowledged without a send.
async fn send_observed(
    registry: &Arc<std::sync::RwLock<HostnameRegistry>>,
    registration: &mut Registration,
    node: &str,
    last: &mut Vec<RegisteredRow>,
    force: bool,
) -> io::Result<()> {
    let (generation, rows) = observed_rows_of(registry);
    if !force && rows == *last {
        publish_track_of(registry).acknowledge(generation);
        return Ok(());
    }
    let started = tokio::time::Instant::now();
    let refused = registration.send(rows.clone()).await?;
    warn_refused(node, &refused);
    acknowledged_publish(registry, generation, rows.len(), started.elapsed());
    *last = rows;
    Ok(())
}

enum WindowEnd {
    Switched(Published),
    /// A cancel arrived: re-bind now, answering it once bound.
    Cancelled(oneshot::Sender<ReleaseReply>),
    TimedOut,
}

/// Hosts the interim answerer on `socket`. Returns on shutdown, after a switch to the installed
/// service's channel, or when a re-bind fails, which the caller's next pass surfaces.
#[expect(clippy::too_many_arguments, reason = "the loop's own state, threaded")]
async fn host_the_interim(
    daemon: &impl AnswererDaemon,
    registry: &Arc<std::sync::RwLock<HostnameRegistry>>,
    commands: &mut mpsc::Receiver<HandoverCommand>,
    socket: tokio::net::UdpSocket,
    hook_port: u16,
    paths: &AnswererPaths,
    node: &str,
    status: &AnswererStatus,
    erroring: &mut bool,
    carve_out_said: &mut Option<String>,
    unit_warned: &mut bool,
    shutdown: &CancellationToken,
) {
    let mut socket = Some(socket);
    let mut rebound: Option<oneshot::Sender<ReleaseReply>> = None;
    let mut serve_stop;
    let mut serve_task: Option<tokio::task::JoinHandle<()>>;
    loop {
        let addr = socket
            .as_ref()
            .and_then(|socket| socket.local_addr().ok())
            .map_or_else(|| format!("127.0.0.1:{hook_port}"), |addr| addr.to_string());
        status.set(minimald_rpc::ZoneAnswererStatus::Holder { port: hook_port });
        status.set_hosting(true);
        tracing::info!(
            component = COMPONENT,
            listener = %addr,
            port = hook_port,
            channel = %paths.channel.display(),
            status = "serving",
            host_row = %format_args!("{}={}", zone_answer::HOST_ROW_NAME, Ipv4Addr::LOCALHOST),
            rows = "the host row, then the box registry's rows",
            "no answerer service is installed and the machine-global channel is absent; this \
             native daemon holds the host loopback answerer port itself as the \
             single-operator interim: the box zone answers here, from this \
             host-authored table, until the service's install releases it"
        );
        // The interim serves the daemon's own registry, stopped by its token when a release
        // frees the port. Its exit is reported through `serve_done`, so the wait below hears a
        // serve loop that ends on its own as readily as one a release stopped.
        let answerer = ZoneAnswerer::new(Arc::clone(registry), AnswerScope::Native);
        serve_stop = CancellationToken::new();
        let stop = serve_stop.clone();
        let serve_done = Arc::new(Notify::new());
        let done = Arc::clone(&serve_done);
        let serve_socket = socket
            .take()
            .expect("every pass enters with a bound socket");
        let task = crate::traced::spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => {}
                served = serve(serve_socket, answerer) => {
                    if let Err(error) = served {
                        tracing::error!(
                            component = COMPONENT,
                            %error,
                            "box-zone answerer receive loop exited"
                        );
                    }
                }
            }
            // The answerer no longer serves, so a carve-out that named its bind names nothing.
            crate::net::classifier::clear_live_answerer();
            // Wakes the inner loop whichever arm ended the serve. The arm that stopped it consumes
            // this exit.
            done.notify_one();
        });
        serve_task = Some(task);
        let bound = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hook_port);
        daemon.set_answerer_port(hook_port).await;
        crate::net::classifier::set_live_answerer(bound);
        recheck_live_carve_outs(
            daemon,
            Some(bound),
            &HolderFacts::of(paths, status, Some(bound)).await,
            carve_out_said,
        )
        .await;
        log_live_name_surface(daemon, hook_port).await;
        if let Some(reply_to) = rebound.take() {
            let _ = reply_to.send(ReleaseReply::acted(format!(
                "re-bound the interim answerer at 127.0.0.1:{hook_port}"
            )));
        }
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    serve_stop.cancel();
                    if let Some(task) = serve_task.take() {
                        let _ = task.await;
                    }
                    status.set_hosting(false);
                    return;
                }
                _ = serve_done.notified() => {
                    // The serve loop exited on its own, so its receive errored and the port is gone.
                    // The cleared cell is the honest one, the re-check names the boxes that leaves
                    // behind, and the interim re-binds as a cancelled window does.
                    if let Some(task) = serve_task.take() {
                        let _ = task.await;
                    }
                    status.set(minimald_rpc::ZoneAnswererStatus::Starting);
                    status.set_hosting(false);
                    let lost = HolderFacts::of(paths, status, None).await;
                    recheck_live_carve_outs(daemon, None, &lost, carve_out_said).await;
                    // A serve that fails at once would re-bind in a hot loop, so wait first.
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(REBIND_BACKOFF) => {}
                    }
                    // Another process can take the freed port during the backoff. Classify the target
                    // again so a deny-all box whose lookups now reach a foreign listener is named
                    // before the re-bind.
                    let lost = HolderFacts::of(paths, status, None).await;
                    recheck_live_carve_outs(daemon, None, &lost, carve_out_said).await;
                    match tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, hook_port)).await {
                        Ok(bound_again) => {
                            socket = Some(bound_again);
                            break;
                        }
                        Err(error) => {
                            tracing::warn!(
                                component = COMPONENT,
                                %error,
                                port = hook_port,
                                "the interim answerer's serve loop exited and the hook \
                                 port could not be re-bound; the host arm decides the \
                                 answerer from here"
                            );
                            status.set_hosting(false);
                            return;
                        }
                    }
                }
                command = commands.recv() => {
                    let Some(command) = command else { continue };
                    match command {
                        HandoverCommand::Cancel(reply_to) => {
                            let _ = reply_to.send(ReleaseReply::no_op(
                                "no release is pending; the interim answerer is serving",
                            ));
                        }
                        HandoverCommand::Release(reply_to) => {
                            serve_stop.cancel();
                            if let Some(task) = serve_task.take() {
                                let _ = task.await;
                            }
                            status.set(minimald_rpc::ZoneAnswererStatus::Starting);
                            let detail = format!(
                                "released the interim answerer: 127.0.0.1:{hook_port} is free; \
                                 waiting up to {} s for the answerer service's channel at {}",
                                paths.release_window.as_secs(),
                                paths.channel.display(),
                            );
                            tracing::info!(
                                component = COMPONENT,
                                port = hook_port,
                                channel = %paths.channel.display(),
                                window = ?paths.release_window,
                                status = "released",
                                "released the interim answerer: 127.0.0.1:{hook_port} is free; \
                                 waiting up to {} s for the answerer service's channel at {}",
                                paths.release_window.as_secs(),
                                paths.channel.display()
                            );
                            let _ = reply_to.send(ReleaseReply::acted(detail));
                            match release_window(paths, registry, node, commands, shutdown)
                                .await
                            {
                                WindowEnd::Switched(published) => {
                                    // The service took the port and this daemon's publish
                                    // landed, so it is a channel client from now on.
                                    *erroring = false;
                                    status.set_hosting(false);
                                    publish_track_of(registry).set_publishing(true);
                                    warn_refused(node, &published.refused);
                                    announce_publish(
                                        &published.holder,
                                        hook_port,
                                        &paths.channel,
                                        node,
                                    );
                                    let service_bind = adopt_service_bind(
                                        daemon,
                                        status,
                                        &published.holder,
                                        &paths.marker,
                                        unit_warned,
                                    )
                                    .await;
                                    recheck_live_carve_outs(
                                        daemon,
                                        service_bind,
                                        &HolderFacts {
                                            interim: None,
                                            service: service_bind,
                                        },
                                        carve_out_said,
                                    )
                                    .await;
                                    if !hold_the_publish(
                                        registry,
                                        commands,
                                        published.registration,
                                        published.carried,
                                        published.generation,
                                        status,
                                        node,
                                        erroring,
                                        shutdown,
                                    )
                                    .await
                                    {
                                        crate::net::classifier::clear_live_answerer();
                                        recheck_live_carve_outs(
                                            daemon,
                                            None,
                                            &HolderFacts::of(paths, status, None).await,
                                            carve_out_said,
                                        )
                                        .await;
                                    }
                                    return;
                                }
                                WindowEnd::Cancelled(reply_to) => {
                                    tracing::info!(
                                        component = COMPONENT,
                                        port = hook_port,
                                        "the release was cancelled; re-binding the interim \
                                         answerer"
                                    );
                                    rebound = Some(reply_to);
                                }
                                WindowEnd::TimedOut => {
                                    tracing::info!(
                                        component = COMPONENT,
                                        port = hook_port,
                                        window = ?paths.release_window,
                                        "no answerer service channel came within {} s of the \
                                         release; re-binding the interim answerer",
                                        paths.release_window.as_secs()
                                    );
                                }
                            }
                            // Cancel and timeout both re-bind.
                            match tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, hook_port))
                                .await
                            {
                                Ok(bound_again) => {
                                    socket = Some(bound_again);
                                    break;
                                }
                                Err(error) => {
                                    tracing::warn!(
                                        component = COMPONENT,
                                        %error,
                                        port = hook_port,
                                        "could not re-bind the interim answerer; the hook \
                                         port stayed taken"
                                    );
                                    if let Some(reply_to) = rebound.take() {
                                        let _ = reply_to.send(ReleaseReply::no_op(
                                            "the interim answerer could not re-bind: the hook \
                                             port stayed taken",
                                        ));
                                    }
                                    status.set_hosting(false);
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Polls for the service's channel and answers commands until its publish lands, a cancel arrives
/// or the window runs out.
async fn release_window(
    paths: &AnswererPaths,
    registry: &Arc<std::sync::RwLock<HostnameRegistry>>,
    node: &str,
    commands: &mut mpsc::Receiver<HandoverCommand>,
    shutdown: &CancellationToken,
) -> WindowEnd {
    let deadline = tokio::time::Instant::now() + paths.release_window;
    loop {
        if shutdown.is_cancelled() {
            return WindowEnd::TimedOut;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return WindowEnd::TimedOut;
        }
        // Try the channel every poll once the install marker says the service is there. A channel
        // that answers with no marker is a corpse or a foreign program. The try is bounded by
        // the rest of the window, because the hello and the publish can each take
        // [`CHANNEL_REPLY_TIMEOUT`] and a shorter window must not overrun. A failed try is the
        // next poll's.
        if paths.marker.exists() {
            let attempt = tokio::time::timeout(
                remaining,
                connect_and_publish_observed(&paths.channel, node, registry),
            )
            .await;
            if let Ok(Ok(published)) = attempt {
                return WindowEnd::Switched(published);
            }
        }
        // Sleep from now, not from `remaining`: the connect may have used part of the window, and
        // the stale figure would overrun the deadline by up to a poll.
        let next_poll = deadline.min(tokio::time::Instant::now() + RELEASE_POLL);
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else {
                    tokio::time::sleep_until(next_poll).await;
                    continue;
                };
                match command {
                    HandoverCommand::Cancel(reply_to) => {
                        return WindowEnd::Cancelled(reply_to);
                    }
                    HandoverCommand::Release(reply_to) => {
                        let _ = reply_to.send(ReleaseReply::no_op(
                            "already released: the interim answerer is waiting for the \
                             service's channel",
                        ));
                    }
                }
            }
            _ = tokio::time::sleep_until(next_poll) => {}
        }
    }
}

/// The pid and executable of the process holding UDP `127.0.0.1:port`, read from `/proc`.
/// `None` when it is not visible, such as another user's process.
fn hook_port_holder(port: u16) -> Option<(u32, String)> {
    let wanted = [
        format!("0100007F:{port:04X}"),
        format!("00000000:{port:04X}"),
    ];
    let table = std::fs::read_to_string("/proc/net/udp").ok()?;
    let inode = table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.len() > 9 && wanted.iter().any(|want| fields[1] == want))
            .then(|| fields[9].to_string())
    })?;
    let target = format!("socket:[{inode}]");
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        if fds.flatten().any(|fd| {
            std::fs::read_link(fd.path()).is_ok_and(|link| link.as_os_str() == target.as_str())
        }) {
            let exe = std::fs::read_link(entry.path().join("exe")).map_or_else(
                |_| "an unreadable executable".to_string(),
                |exe| exe.display().to_string(),
            );
            return Some((pid, exe));
        }
    }
    None
}

/// The error for a held hook port that no answerer channel answers.
fn channelless_holder_error(port: u16, holder: Option<(u32, String)>) -> String {
    match holder {
        Some((pid, exe)) => format!(
            "the zone answerer's hook port 127.0.0.1:{port} is held by pid {pid} ({exe}) and \
             no answerer channel answers: this daemon can neither host the answerer nor \
             publish its rows; free the port or install the answerer service"
        ),
        None => format!(
            "the zone answerer's hook port 127.0.0.1:{port} is held by a process this \
             daemon cannot see and no answerer channel answers: this daemon can neither \
             host the answerer nor publish its rows; free the port or install the answerer \
             service"
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;

    use boxes::BoxId;

    use super::super::DEFAULT_SUBNET;
    use super::super::dns::{DEFAULT_HOST_ID, is_host_answerable};
    use super::*;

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

    impl MakeWriter<'_> for CaptureWriter {
        type Writer = CaptureWriter;
        fn make_writer(&self) -> Self::Writer {
            self.clone()
        }
    }

    /// A `HostNet` box `web` and an `OwnIp` box `api`. Without a switch, `api` is published at host
    /// loopback. With one, it is attached at a switch lease.
    fn registry(on_switch: bool) -> HostnameRegistry {
        let mut reg = HostnameRegistry::new(DEFAULT_HOST_ID, on_switch);
        reg.register_host_net(BoxId::nil(), "web");
        if !on_switch {
            reg.publish_own_address(
                BoxId::nil(),
                "api",
                Ipv4Addr::LOCALHOST,
                std::collections::BTreeSet::new(),
            );
        }
        reg.report_own_address(
            BoxId::nil(),
            "api",
            Ipv4Addr::new(100, 64, 0, 7),
            BTreeMap::new(),
        );
        reg
    }

    fn answerer(
        reg: HostnameRegistry,
        scope: AnswerScope,
    ) -> ZoneAnswerer<std::sync::RwLock<HostnameRegistry>> {
        ZoneAnswerer::new(Arc::new(std::sync::RwLock::new(reg)), scope)
    }

    fn on_host() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353)
    }

    /// TEST-NET-3, never assigned to a real interface.
    fn off_host() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 5353)
    }

    fn on_fabric() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 7)), 5353)
    }

    fn exchange<T: Zone>(
        answ: &ZoneAnswerer<T>,
        peer: SocketAddr,
        datagram: &[u8],
    ) -> Option<Message> {
        let reply = answ.respond(peer, datagram)?;
        Some(Message::from_vec(&reply).expect("the answerer's reply decodes"))
    }

    /// A refused datagram gets no reply, not even REFUSED, which would tell a scanner a DNS server is
    /// here.
    #[test]
    fn min_internal_zone_not_served_off_host() {
        let buf = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let native = answerer(registry(false), AnswerScope::Native);
        let lookup = encode_query("web.min.internal.", RecordType::A);

        let reply = exchange(&native, on_host(), &lookup).expect("an on-host lookup is answered");
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(
            !reply.answers.is_empty(),
            "the held name answers its address"
        );

        assert!(
            exchange(&native, off_host(), &lookup).is_none(),
            "an off-host lookup must get no reply at all"
        );

        let log = buf.contents();
        assert!(
            log.contains("web.min.internal"),
            "the refusal must name the lookup, got: {log}"
        );
        assert!(
            log.contains("203.0.113.7"),
            "the refusal must name the off-host source, got: {log}"
        );
        assert!(
            log.contains("off-host"),
            "the refusal must say why, got: {log}"
        );

        // The gvproxy forwarder rides the switch fabric, so a fabric peer is on this machine.
        let vm = answerer(
            registry(true),
            AnswerScope::Microvm {
                subnet: DEFAULT_SUBNET,
            },
        );
        assert!(
            exchange(&vm, on_fabric(), &lookup).is_some(),
            "a fabric peer is on this machine"
        );
        assert!(
            exchange(&vm, off_host(), &lookup).is_none(),
            "a source off the fabric is off-host"
        );
    }

    #[test]
    fn min_internal_absent_from_certs_and_audit() {
        let answ = answerer(registry(false), AnswerScope::Native);
        for rtype in [
            RecordType::AAAA,
            RecordType::CERT,
            RecordType::TLSA,
            RecordType::HTTPS,
            RecordType::SVCB,
            RecordType::TXT,
            RecordType::NULL,
            RecordType::ANY,
        ] {
            let reply = exchange(&answ, on_host(), &encode_query("web.min.internal.", rtype))
                .expect("a held name answers every type");
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "a held name is NODATA for {rtype:?}, never NXDOMAIN"
            );
            assert!(
                reply.answers.is_empty(),
                "NODATA carries no {rtype:?} record"
            );
            for record in reply.answers.iter().chain(&reply.authorities) {
                assert!(
                    matches!(&record.data, RData::SOA(_)),
                    "only the zone's own SOA appears, got {:?} for {rtype:?}",
                    record.record_type()
                );
            }
        }

        let mut rows = registry(false).zone_table(&[]);
        let row = rows.pop().expect("the registered box has a row");
        assert_eq!(row.name, "web.min.internal");
        let json = serde_json_lenient::to_vec(&row).expect("the row serializes");
        let fields: BTreeMap<String, serde_json_lenient::Value> =
            serde_json_lenient::from_slice(&json).expect("a row is a JSON object");
        assert_eq!(
            fields.len(),
            3,
            "a row carries only the name, its address, and its owner: {fields:?}"
        );
        assert_eq!(fields["name"].as_str(), Some("web.min.internal"));
        assert_eq!(fields["address"].as_str(), Some("127.0.0.1"));
        assert_eq!(fields["owner"].as_str(), Some("web"));
    }

    /// A non-A lookup on a held name answers NODATA, never NXDOMAIN. Negative caching is name-wide and
    /// browsers pair A lookups with HTTPS ones, so NXDOMAIN would poison the name of a live box.
    #[test]
    fn non_a_in_zone_query_is_nodata() {
        let native = answerer(registry(false), AnswerScope::Native);
        for rtype in [
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::SVCB,
            RecordType::TXT,
        ] {
            let reply = exchange(
                &native,
                on_host(),
                &encode_query("web.min.internal.", rtype),
            )
            .expect("a held name answers every type");
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "NODATA for {rtype:?}"
            );
            assert!(
                reply.metadata.authoritative,
                "the answerer is authoritative for the zone"
            );
            assert!(reply.answers.is_empty(), "NODATA carries no records");
            assert_eq!(
                reply.authorities.len(),
                1,
                "a negative carries the zone's SOA"
            );
        }

        let vm = answerer(
            registry(true),
            AnswerScope::Microvm {
                subnet: DEFAULT_SUBNET,
            },
        );
        let reply = exchange(
            &vm,
            on_host(),
            &encode_query("api.min.internal.", RecordType::A),
        )
        .expect("a held name is answered");
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::NoError,
            "held-without-A is NODATA, never NXDOMAIN"
        );
        assert!(reply.answers.is_empty());

        let reply = exchange(
            &native,
            on_host(),
            &encode_query("min.internal.", RecordType::A),
        )
        .expect("the apex is answered");
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(reply.answers.is_empty());
    }

    /// The host row belongs to the answerer, so a box registered as `host` cannot take it.
    #[test]
    fn interim_answerer_answers_host_min_internal_at_loopback() {
        let mut reg = registry(false);
        reg.publish_own_address(
            BoxId::nil(),
            "host",
            Ipv4Addr::new(127, 0, 0, 9),
            std::collections::BTreeSet::new(),
        );
        let native = answerer(reg, AnswerScope::Native);
        for name in ["host.min.internal.", "HOST.Min.Internal."] {
            let reply = exchange(&native, on_host(), &encode_query(name, RecordType::A))
                .expect("the host row is answered");
            assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
            assert!(reply.metadata.authoritative, "for {name}");
            let [answer] = &reply.answers[..] else {
                panic!("{name} must carry exactly one answer")
            };
            assert_eq!(
                answer.data,
                RData::A(A(Ipv4Addr::LOCALHOST)),
                "{name} answers the host loopback, not the box named host"
            );
        }

        let reply = exchange(
            &native,
            on_host(),
            &encode_query("host.min.internal.", RecordType::AAAA),
        )
        .expect("the host row is answered");
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(reply.answers.is_empty());

        assert!(
            native
                .respond(
                    off_host(),
                    &encode_query("host.min.internal.", RecordType::A)
                )
                .is_none()
        );
    }

    /// Every negative carries the zone's SOA so the host resolver can cache it. The negative TTL is the
    /// SOA's TTL capped by its `minimum` (RFC 2308), and an uncacheable negative stalls every lookup on
    /// a macOS host.
    #[test]
    fn negative_answers_carry_zone_authority() {
        let native = answerer(registry(false), AnswerScope::Native);
        let negatives = [
            ("web.min.internal.", RecordType::AAAA), // NODATA: non-A on a held name
            ("min.internal.", RecordType::A),        // NODATA: the apex
            ("ghost.min.internal.", RecordType::A),  // NXDOMAIN: nothing holds it
        ];
        for (name, rtype) in negatives {
            let reply = exchange(&native, on_host(), &encode_query(name, rtype))
                .expect("an in-zone lookup is answered");
            let [soa] = &reply.authorities[..] else {
                panic!("the negative for {name} must carry exactly the zone's SOA")
            };
            assert_eq!(soa.record_type(), RecordType::SOA, "for {name}");
            assert_eq!(
                soa.name,
                Name::from_utf8("min.internal.").unwrap(),
                "the SOA's owner is the zone apex"
            );
            let RData::SOA(soa) = &soa.data else {
                panic!("the authority record is the SOA")
            };
            assert_eq!(
                soa.minimum,
                zone_answer::ANSWER_TTL_SECS,
                "the negative TTL must be cacheable: {name}"
            );
        }

        let vm = answerer(
            registry(true),
            AnswerScope::Microvm {
                subnet: DEFAULT_SUBNET,
            },
        );
        let reply = exchange(
            &vm,
            on_host(),
            &encode_query("api.min.internal.", RecordType::A),
        )
        .expect("a held name is answered");
        assert_eq!(reply.authorities.len(), 1, "NODATA carries the zone's SOA");
    }

    #[test]
    fn unknown_in_zone_name_is_nxdomain() {
        let native = answerer(registry(false), AnswerScope::Native);

        let reply = exchange(
            &native,
            on_host(),
            &encode_query("ghost.min.internal.", RecordType::A),
        )
        .expect("an in-zone name is answered");
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert!(
            reply.metadata.authoritative,
            "in-zone answers are authoritative"
        );
        assert!(reply.answers.is_empty(), "NXDOMAIN carries no answers");
        assert_eq!(
            reply.authorities.len(),
            1,
            "NXDOMAIN carries the zone's SOA"
        );

        let reply = exchange(
            &native,
            on_host(),
            &encode_query("ghost.local.min.internal.", RecordType::A),
        )
        .expect("the legacy form is answered");
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);

        let shared = Arc::new(std::sync::RwLock::new(registry(false)));
        shared.write().unwrap().deregister("web");
        let answ = ZoneAnswerer::new(Arc::clone(&shared), AnswerScope::Native);
        let reply = exchange(
            &answ,
            on_host(),
            &encode_query("web.min.internal.", RecordType::A),
        )
        .expect("the zone still answers");
        assert_eq!(
            reply.metadata.response_code,
            ResponseCode::NXDomain,
            "a withdrawn name is held by nothing"
        );

        let reply = exchange(
            &native,
            on_host(),
            &encode_query("example.com.", RecordType::A),
        )
        .expect("an out-of-zone name is answered");
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert!(!reply.metadata.authoritative, "not our zone");
        crate::net::dns_gate::tests::assert_cites_root_soa(&reply);
    }

    /// Never REFUSED: glibc reads REFUSED as a temporary failure, so a native deny-all box with a
    /// host-address resolver retries it.
    #[test]
    fn out_of_zone_name_is_nxdomain_with_root_soa() {
        let native = answerer(registry(false), AnswerScope::Native);
        for name in ["example.com.", "github.com.", "min.internal.example.com."] {
            for rtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
                let reply = exchange(&native, on_host(), &encode_query(name, rtype))
                    .expect("an out-of-zone name is answered");
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::NXDomain,
                    "{name} {rtype:?} is NXDOMAIN, not REFUSED"
                );
                assert!(!reply.metadata.authoritative, "{name}: not our zone");
                assert!(reply.answers.is_empty(), "{name}: no answers");
                crate::net::dns_gate::tests::assert_cites_root_soa(&reply);
            }
        }
    }

    /// Every record has a TTL of at most 15 s, so a newly published box is found without reloading the
    /// host resolver and no cached answer outlives the next registry change.
    #[test]
    fn zone_answers_carry_short_ttl() {
        let native = answerer(registry(false), AnswerScope::Native);
        for (name, rtype) in [
            ("web.min.internal.", RecordType::A),     // a positive A answer
            ("web.min.internal.", RecordType::HTTPS), // NODATA
            ("ghost.min.internal.", RecordType::A),   // NXDOMAIN
        ] {
            let reply = exchange(&native, on_host(), &encode_query(name, rtype))
                .expect("an in-zone lookup is answered");
            for record in reply.answers.iter().chain(&reply.authorities) {
                assert!(
                    record.ttl <= zone_answer::ANSWER_TTL_SECS,
                    "{} in the reply for {name} {rtype:?} carries a {}s TTL",
                    record.name,
                    record.ttl
                );
            }
        }

        let reply = exchange(
            &native,
            on_host(),
            &encode_query("web.min.internal.", RecordType::A),
        )
        .expect("the held name answers");
        assert_eq!(reply.answers[0].ttl, zone_answer::ANSWER_TTL_SECS);
    }

    /// An address outside the permitted classes answers NODATA, not NXDOMAIN, because the box exists.
    #[test]
    fn host_zone_a_answers_confined_to_local_addresses() {
        let node = [Ipv4Addr::new(192, 168, 1, 20)];
        assert!(
            is_host_answerable(Ipv4Addr::LOCALHOST, &node),
            "127.0.0.1 answers"
        );
        assert!(
            is_host_answerable(Ipv4Addr::new(127, 0, 64, 1), &node),
            "the reserved local range answers"
        );
        assert!(
            !is_host_answerable(Ipv4Addr::new(127, 0, 65, 0), &node),
            "the reserved range is a /24; past it, nothing answers"
        );
        assert!(
            is_host_answerable(node[0], &node),
            "one of the node's own addresses answers"
        );
        assert!(
            !is_host_answerable(Ipv4Addr::new(100, 64, 0, 7), &[]),
            "a box's switch lease does not answer the host"
        );
        assert!(
            !is_host_answerable(Ipv4Addr::new(10, 9, 9, 9), &[]),
            "an address another host holds does not answer"
        );

        let native = answerer(registry(false), AnswerScope::Native);
        let reply = exchange(
            &native,
            on_host(),
            &encode_query("web.min.internal.", RecordType::A),
        )
        .expect("the held name answers");
        let [answer] = &reply.answers[..] else {
            panic!("an A lookup on a held-with-A name answers once")
        };
        assert_eq!(answer.record_type(), RecordType::A);
        let RData::A(A(addr)) = &answer.data else {
            panic!("the answer is an A record")
        };
        assert_eq!(*addr, Ipv4Addr::LOCALHOST);

        let reply = exchange(
            &native,
            on_host(),
            &encode_query("api.min.internal.", RecordType::A),
        )
        .expect("the published-loopback name answers");
        let RData::A(A(addr)) = &reply.answers[0].data else {
            panic!("the answer is an A record")
        };
        assert_eq!(*addr, Ipv4Addr::LOCALHOST);

        let vm = answerer(
            registry(true),
            AnswerScope::Microvm {
                subnet: DEFAULT_SUBNET,
            },
        );
        let reply = exchange(
            &vm,
            on_host(),
            &encode_query("api.min.internal.", RecordType::A),
        )
        .expect("the held name is answered");
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(
            reply.answers.is_empty(),
            "a box's switch lease must not leak to the host"
        );
        let api = registry(true)
            .zone_table(&[])
            .into_iter()
            .find(|row| row.name == "api.min.internal")
            .expect("a held name has a zone-table row");
        assert_eq!(api.address, None, "held-without-A, not absent");
        assert_eq!(api.owner, "api");
    }

    fn free_udp_port() -> u16 {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a probe binds");
        socket
            .local_addr()
            .expect("a probe reads its own port")
            .port()
    }

    fn probe_udp_port(port: u16) -> std::io::Result<()> {
        std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).map(|_| ())
    }

    /// Runs the acquisition on its own OS thread with a current-thread runtime, so the thread-local log
    /// capture in `buf` sees every line. A task migrating between runtime workers would log on threads
    /// the capture does not cover.
    fn drive(
        state: crate::server::ServerStateHandle,
        hook_port: u16,
        status: AnswererStatus,
        paths: AnswererPaths,
        shutdown: CancellationToken,
        buf: CaptureWriter,
    ) -> std::thread::JoinHandle<()> {
        drive_stalled(
            state,
            hook_port,
            status,
            paths,
            shutdown,
            buf,
            Duration::ZERO,
        )
    }

    /// [`drive`] with every carve-out re-check stalled by `stall`, as a host that probes its table per
    /// box would stall it.
    fn drive_stalled(
        state: crate::server::ServerStateHandle,
        hook_port: u16,
        status: AnswererStatus,
        paths: AnswererPaths,
        shutdown: CancellationToken,
        buf: CaptureWriter,
        stall: Duration,
    ) -> std::thread::JoinHandle<()> {
        std::thread::Builder::new()
            .name("the acquisition".to_string())
            .spawn(move || {
                super::RECHECK_STALL.with(|cell| cell.set(stall));
                let subscriber = tracing_subscriber::fmt()
                    .with_writer(buf)
                    .with_ansi(false)
                    .finish();
                let _guard = tracing::subscriber::set_default(subscriber);
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("the acquisition's own runtime builds");
                let local = tokio::task::LocalSet::new();
                local.block_on(&runtime, async move {
                    let inputs = crate::server::answerer_inputs(&state).await;
                    acquire_at(inputs, hook_port, status, paths, shutdown).await
                });
            })
            .expect("the acquisition's thread spawns")
    }

    fn end(task: std::thread::JoinHandle<()>, shutdown: &CancellationToken) {
        shutdown.cancel();
        task.join()
            .expect("the acquisition thread ends once its token is cancelled");
    }

    async fn await_status_is(
        status: &AnswererStatus,
        wanted: minimald_rpc::ZoneAnswererStatus,
        what: &str,
    ) -> minimald_rpc::ZoneAnswererStatus {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let seen = status.get();
            if seen == wanted {
                return seen;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the acquisition never reached {what}: still {seen:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn query_udp(port: u16, name: &str) -> Message {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a client socket binds");
        let lookup = encode_query(name, RecordType::A);
        socket
            .send_to(&lookup, (Ipv4Addr::LOCALHOST, port))
            .await
            .expect("the lookup is sent");
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let (len, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .expect("the answerer replies within 2 s")
            .expect("a reply datagram arrives");
        Message::from_vec(&buf[..len]).expect("the answerer's reply decodes")
    }

    use super::stand_in::{FakeServiceHandle, fake_manager_held_service};

    async fn ask_control(
        sock: &std::path::Path,
        request: minimald_rpc::BoxControlRequest,
    ) -> (bool, String) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let mut stream = tokio::net::UnixStream::connect(sock)
            .await
            .expect("the control socket accepts");
        let line = serde_json_lenient::to_string(&request).expect("the request serializes");
        stream
            .write_all(format!("{line}\n").as_bytes())
            .await
            .expect("the request is sent");
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
            .await
            .expect("the control socket answers within 5 s")
            .expect("the reply reads to its end");
        let reply: minimald_rpc::BoxControlReply = serde_json_lenient::from_slice(&buf)
            .unwrap_or_else(|error| panic!("the control reply decodes: {error}: {buf:?}"));
        match reply {
            minimald_rpc::BoxControlReply::AnswererRelease { acted, detail } => (acted, detail),
            other => panic!("the control reply was a release answer, got {other:?}"),
        }
    }

    /// The labels need liveness, not an address match. A foreign holder at the interim's bind after the
    /// interim died, or at the service's bind while its channel does not answer, is non-Minimal.
    #[tokio::test]
    async fn carve_out_target_holder_is_classified() {
        let free = SocketAddrV4::new(Ipv4Addr::LOCALHOST, free_udp_port());
        assert_eq!(
            classify_carve_out_target(free, &HolderFacts::default()),
            CarveOutHolder::Free
        );

        let held = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a holder binds");
        let Ok(SocketAddr::V4(target)) = held.local_addr() else {
            panic!("the holder is IPv4");
        };
        let at = Some(SocketAddr::V4(target));
        assert_eq!(
            classify_carve_out_target(
                target,
                &HolderFacts {
                    interim: at,
                    service: None
                }
            ),
            CarveOutHolder::Interim
        );
        assert_eq!(
            classify_carve_out_target(
                target,
                &HolderFacts {
                    interim: None,
                    service: at
                }
            ),
            CarveOutHolder::ManagerHeld
        );
        assert_eq!(
            classify_carve_out_target(target, &HolderFacts::default()),
            CarveOutHolder::NonMinimal
        );

        let dir = tempfile::tempdir().expect("a tempdir for the unit and the channel");
        let paths = AnswererPaths {
            channel: dir.path().join("answerer.sock"),
            marker: dir.path().join("minzoned.socket"),
            release_window: RELEASE_WINDOW,
        };
        std::fs::write(
            &paths.marker,
            format!("[Socket]\nListenDatagram={target}\n").as_bytes(),
        )
        .expect("the unit is written");
        let status = AnswererStatus::starting();

        let facts = HolderFacts::of(&paths, &status, at).await;
        assert_eq!(facts.interim, None, "a dead interim is no holder");
        assert_eq!(
            facts.service, None,
            "a service whose channel is dead is no holder"
        );
        assert_eq!(
            classify_carve_out_target(target, &facts),
            CarveOutHolder::NonMinimal
        );

        status.set_hosting(true);
        assert_eq!(
            classify_carve_out_target(target, &HolderFacts::of(&paths, &status, at).await),
            CarveOutHolder::Interim
        );
        status.set_hosting(false);

        let _channel = tokio::net::UnixListener::bind(&paths.channel).expect("the channel binds");
        assert_eq!(
            classify_carve_out_target(target, &HolderFacts::of(&paths, &status, None).await),
            CarveOutHolder::ManagerHeld
        );
    }

    /// A channel whose mode refuses the connect gets a plain sentence, never a bare `Permission denied`.
    #[tokio::test]
    async fn a_connect_the_socket_mode_refuses_names_the_other_account() {
        use std::os::unix::fs::PermissionsExt as _;
        if nix::unistd::geteuid().is_root() {
            // Root connects through any mode, so there is no refusal to see.
            return;
        }
        let dir = tempfile::tempdir().expect("a tempdir for the channel");
        let channel = dir.path().join("answerer.sock");
        let _listener = tokio::net::UnixListener::bind(&channel).expect("the channel binds");
        std::fs::set_permissions(&channel, std::fs::Permissions::from_mode(0o000))
            .expect("the channel's mode is set");
        let Err(refused) = connect_and_publish(&channel, "node-a", Vec::new()).await else {
            panic!("a connect the socket's mode refuses never publishes");
        };
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
        assert_eq!(refused.to_string(), FOREIGN_CHANNEL_CONNECT);
    }

    /// The bind comes from the unit's `ListenDatagram=`. A unit that names none yields `None`.
    #[test]
    fn recorded_service_bind_reads_the_installed_unit() {
        let dir = tempfile::tempdir().expect("a tempdir for the unit");
        let unit = dir.path().join("minzoned.socket");
        std::fs::write(
            &unit,
            b"[Socket]\nListenDatagram=127.0.0.1:17999\nListenStream=/run/minimal/answerer.sock\n",
        )
        .expect("the unit is written");
        assert_eq!(
            recorded_service_bind(&unit),
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                17999
            )))
        );
        std::fs::write(&unit, b"[Unit]\n").expect("the unit is rewritten");
        assert_eq!(recorded_service_bind(&unit), None);
        std::fs::remove_file(&unit).expect("the unit is removed");
        assert_eq!(recorded_service_bind(&unit), None);
    }

    /// An unreadable `ListenDatagram=` claims no bind. The cell never takes the default and one warn
    /// names the unit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unreadable_service_unit_leaves_the_cell_unset() {
        let buf = CaptureWriter::default();
        let server = crate::test_harness::TestServer::new().await;
        server
            .state
            .box_manager()
            .await
            .hostnames()
            .write()
            .expect("the registry lock is held")
            .register_host_net(BoxId::nil(), "web");
        let dir = tempfile::tempdir().expect("a tempdir for the channel and the marker");
        let channel = dir.path().join("answerer.sock");
        let marker = dir.path().join("minzoned.socket");
        std::fs::write(&marker, b"[Socket]\nListenDatagram=not-an-address\n")
            .expect("the install marker is written");
        let service = fake_manager_held_service(channel.clone());

        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();
        let task = drive(
            server.state.clone(),
            free_udp_port(),
            status.clone(),
            AnswererPaths {
                channel,
                marker: marker.clone(),
                release_window: RELEASE_WINDOW,
            },
            shutdown.clone(),
            buf.clone(),
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while service.publishes().is_empty()
            || !buf
                .contents()
                .contains("names no readable ListenDatagram= bind")
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the publish or the unit's warn never came: {}",
                buf.contents()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let log = buf.contents();
        assert!(
            log.contains(&marker.display().to_string()),
            "the warn names the unit: {log}"
        );
        assert_eq!(
            status.get(),
            minimald_rpc::ZoneAnswererStatus::Starting,
            "the status claims no port"
        );
        assert_eq!(
            server.state.zone_answerer_port().await,
            None,
            "no answerer port is reported"
        );
        assert_ne!(
            crate::net::classifier::live_answerer(),
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                ANSWERER_PORT
            ))),
            "the cell never takes the documented default"
        );

        service.stop();
        end(task, &shutdown);
    }

    /// A unit on another port moves the cell, never the daemon's own pinned hook port.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_unit_on_another_port_moves_the_cell() {
        let buf = CaptureWriter::default();
        let server = crate::test_harness::TestServer::new().await;
        let dir = tempfile::tempdir().expect("a tempdir for the channel and the marker");
        let channel = dir.path().join("answerer.sock");
        let marker = dir.path().join("minzoned.socket");
        std::fs::write(&marker, b"[Socket]\nListenDatagram=127.0.0.1:17999\n")
            .expect("the install marker is written");
        let service = fake_manager_held_service(channel.clone());

        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();
        let hook_port = free_udp_port();
        assert_ne!(
            hook_port, 17999,
            "the pinned hook port differs from the unit's"
        );
        let task = drive(
            server.state.clone(),
            hook_port,
            status.clone(),
            AnswererPaths {
                channel,
                marker,
                release_window: RELEASE_WINDOW,
            },
            shutdown.clone(),
            buf,
        );
        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::ManagerHeld { port: 17999 },
            "published into the manager-held answerer",
        )
        .await;
        // The port and the cell are written just after the status: poll.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while server.state.zone_answerer_port().await != Some(17999)
            || crate::net::classifier::live_answerer().is_none()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the reported port never took the service's recorded one: {:?}",
                server.state.zone_answerer_port().await
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            crate::net::classifier::live_answerer(),
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::LOCALHOST,
                17999
            ))),
            "the cell takes the unit's recorded bind"
        );

        service.stop();
        end(task, &shutdown);
    }

    /// With the service installed and its channel answering, the daemon publishes its rows with its node
    /// id and hosts nothing. The held publish keeps following the registry, so a second registration's
    /// row reaches the service.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_daemon_publishes_into_the_held_answerer() {
        let buf = CaptureWriter::default();
        let server = crate::test_harness::TestServer::new().await;
        server
            .state
            .box_manager()
            .await
            .hostnames()
            .write()
            .expect("the registry lock is held")
            .register_host_net(BoxId::nil(), "web");
        let dir = tempfile::tempdir().expect("a tempdir for the channel and the marker");
        let channel = dir.path().join("answerer.sock");
        let marker = dir.path().join("minzoned.socket");
        std::fs::write(&marker, b"[Socket]\nListenDatagram=127.0.0.1:17656\n")
            .expect("the install marker is written");
        let service = fake_manager_held_service(channel.clone());
        let recorded = recorded_service_bind(&marker).expect("the unit records a bind");

        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();
        let hook_port = free_udp_port();
        let task = drive(
            server.state.clone(),
            hook_port,
            status.clone(),
            AnswererPaths {
                channel: channel.clone(),
                marker,
                release_window: RELEASE_WINDOW,
            },
            shutdown.clone(),
            buf.clone(),
        );
        // The port is the service's recorded bind, not this daemon's hook port, which can be pinned
        // elsewhere than where the service serves.
        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::ManagerHeld {
                port: recorded.port(),
            },
            "published into the manager-held answerer",
        )
        .await;

        let first = service.publishes();
        assert!(
            first
                .first()
                .is_some_and(|rows| rows.iter().any(|row| row.name == "web.min.internal")),
            "the first publish carries the registry's zone rows, got {first:?}"
        );

        probe_udp_port(hook_port).expect("the hook port stays free while the daemon publishes");

        assert_eq!(
            crate::net::classifier::live_answerer(),
            Some(recorded),
            "the cell takes the service's recorded bind while the publish is held"
        );

        let log = buf.contents();
        assert!(
            log.contains("registered this table's zone rows"),
            "the start line names the publish, got: {log}"
        );
        assert!(
            log.contains("the manager-held answerer service"),
            "the start line names who holds the answerer, got: {log}"
        );
        assert!(
            log.contains(&channel.display().to_string()),
            "the start line names the channel path, got: {log}"
        );

        server
            .state
            .box_manager()
            .await
            .hostnames()
            .write()
            .expect("the registry lock is held")
            .register_host_net(BoxId::nil(), "api");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if service
                .publishes()
                .iter()
                .any(|rows| rows.iter().any(|row| row.name == "api.min.internal"))
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the diff poll never re-published the second box's row"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        service.stop();
        end(task, &shutdown);
    }

    /// The publish lasts as long as the connection, so the service ending it clears the live-answerer
    /// cell. A channel that stops answering while the marker is present is a surfaced error, never a
    /// reason to host.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_withdrawal_clears_the_live_answerer_cell() {
        let buf = CaptureWriter::default();
        let server = crate::test_harness::TestServer::new().await;
        server
            .state
            .box_manager()
            .await
            .hostnames()
            .write()
            .expect("the registry lock is held")
            .register_host_net(BoxId::nil(), "web");
        let dir = tempfile::tempdir().expect("a tempdir for the channel and the marker");
        let channel = dir.path().join("answerer.sock");
        let marker = dir.path().join("minzoned.socket");
        std::fs::write(&marker, b"[Socket]\nListenDatagram=127.0.0.1:17656\n")
            .expect("the install marker is written");
        let service = fake_manager_held_service(channel.clone());
        let recorded = recorded_service_bind(&marker).expect("the unit records a bind");

        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();
        let hook_port = free_udp_port();
        let task = drive(
            server.state.clone(),
            hook_port,
            status.clone(),
            AnswererPaths {
                channel: channel.clone(),
                marker,
                release_window: RELEASE_WINDOW,
            },
            shutdown.clone(),
            buf.clone(),
        );
        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::ManagerHeld {
                port: recorded.port(),
            },
            "published into the manager-held answerer",
        )
        .await;
        assert_eq!(
            crate::net::classifier::live_answerer(),
            Some(recorded),
            "the cell takes the service's recorded bind while the publish is held"
        );

        service.stop();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if crate::net::classifier::live_answerer().is_none() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the withdrawal never cleared the live-answerer cell"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::PortHeldNoChannel { port: hook_port },
            "surfaced the channel that stopped answering",
        )
        .await;
        probe_udp_port(hook_port).expect("the hook port stays free through the withdrawal");
        assert_eq!(
            server.state.zone_answerer_port().await,
            None,
            "the replies stop naming the service's port once the status says no channel \
             answers"
        );

        end(task, &shutdown);
    }

    /// A bind change or clear names each live deny-all box whose carve-out it leaves stale, once per
    /// stale state. The return to a matching bind logs one info line. The test pins the recorded
    /// carve-out so every arm of the comparison is reached.
    // The guard is held across the awaited creates and re-checks because the fact is process-global,
    // so another test's create or launch in the window would answer over it.
    #[expect(
        clippy::await_holding_lock,
        reason = "the fact is process-global, so the guard must span the awaited \
                  creates and re-checks it is set for"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_recheck_names_each_stale_carve_out_state_once() {
        use minimald_rpc::{
            ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, FinalizeSession,
            FinalizeSessionRequest,
        };

        // The fact is process-global: hold the window every fact-writing
        // test holds, and put it back before the test ends.
        let _fact_window = crate::box_runtime::PROBE_TEST_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let capture = crate::test_harness::captured_log();
        crate::box_runtime::set_host_ip_enforcement_fact(
            &crate::net::classifier::Decision::decided(),
        );

        let server = crate::test_harness::TestServer::new().await;
        let mut client = server.connect().await;

        let mut deny_all = crate::test_harness::create_session_req("carve-out-box", "/uwu");
        deny_all.config.policy =
            minimald_rpc::BoxPolicy::new(Some(minimald_rpc::EgressPolicy::deny_all()), None);
        let id = client.call::<CreateSession>(&deny_all).await.unwrap().id;
        crate::test_harness::unwrap_ready(
            client
                .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                    session_id: id,
                    contribution: Default::default(),
                })
                .await
                .unwrap(),
        );
        client
            .call::<FinalizeSession>(&FinalizeSessionRequest {
                session_id: id,
                report_shared_port_collisions: false,
            })
            .await
            .unwrap();

        // The mock launcher records the fact's per-box placement on attach, and only a running box has
        // the attrs the re-check filters on. The shell stays bound so the box keeps running.
        let channel = client.open_shell(id).await;
        let daemon = server.state.clone();
        let manager = server.state.box_manager().await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let listed = manager.list().await.unwrap();
            if listed
                .iter()
                .any(|info| info.name.as_deref() == Some("carve-out-box") && info.attrs.is_some())
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the launched box never surfaced its attrs: {listed:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // The contract is one line per stale state, not one per pass, so count lines over the capture.
        let stale_lines = |log: &str| -> usize {
            log.lines()
                .filter(|line| line.contains("no longer names the answerer actually serving"))
                .count()
        };
        let matched_lines = |log: &str| -> usize {
            log.lines()
                .filter(|line| line.contains("matches the table's recorded carve-out again"))
                .count()
        };

        let mut said = None;
        let facts = HolderFacts::default();
        recheck_live_carve_outs(
            &daemon,
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7001)),
            &facts,
            &mut said,
        )
        .await;
        let after_first = stale_lines(&capture.contents());
        assert_eq!(after_first, 1, "one stale state is one line per box");

        recheck_live_carve_outs(
            &daemon,
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7001)),
            &facts,
            &mut said,
        )
        .await;
        assert_eq!(
            stale_lines(&capture.contents()),
            after_first,
            "the same stale state is never re-logged"
        );

        // A free target, so the probe classifies it free whatever this host runs at the answerer's
        // documented port.
        let recorded = SocketAddrV4::new(Ipv4Addr::LOCALHOST, free_udp_port());
        recheck_live_carve_outs_against(
            &daemon,
            Some(recorded),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7002)),
            &facts,
            &mut said,
        )
        .await;
        let after_change = stale_lines(&capture.contents());
        assert_eq!(
            after_change,
            after_first + 1,
            "a changed bind is a new stale state, named once"
        );

        recheck_live_carve_outs_against(&daemon, Some(recorded), None, &facts, &mut said).await;
        let after_clear = stale_lines(&capture.contents());
        assert_eq!(
            after_clear,
            after_change + 1,
            "a cleared bind is a new stale state, named once"
        );

        recheck_live_carve_outs_against(
            &daemon,
            Some(recorded),
            Some(SocketAddr::V4(recorded)),
            &facts,
            &mut said,
        )
        .await;
        let log = capture.contents();
        assert_eq!(
            matched_lines(&log),
            1,
            "the return to a matching bind is one info line"
        );
        assert_eq!(
            stale_lines(&log),
            after_clear,
            "a matching bind logs no stale state"
        );

        let foreign =
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a foreign listener binds");
        let Ok(SocketAddr::V4(foreign_at)) = foreign.local_addr() else {
            panic!("the foreign listener is IPv4");
        };
        recheck_live_carve_outs_against(&daemon, Some(foreign_at), None, &facts, &mut said).await;
        let log = capture.contents();
        let foreign_line = log
            .lines()
            .find(|line| {
                line.contains(&format!(
                    "box carve-out-box's resolver carve-out reaches a non-Minimal listener at \
                     {foreign_at}"
                ))
            })
            .unwrap_or_else(|| panic!("the box is named at the foreign listener, got: {log}"));
        assert!(
            foreign_line.contains("ERROR"),
            "a non-Minimal listener is an error: {foreign_line}"
        );
        assert!(
            foreign_line.contains("min box rm --force carve-out-box"),
            "the line names the command that stops the box: {foreign_line}"
        );
        drop(foreign);

        drop(channel);
        crate::box_runtime::clear_host_ip_enforcement_fact();
    }

    /// A daemon stand-in that answers the re-check from fixed values and counts its box reads.
    struct GivenDaemon {
        boxes: Vec<RunningBox>,
        decides: bool,
        box_reads: std::sync::atomic::AtomicUsize,
    }

    impl AnswererDaemon for GivenDaemon {
        async fn running_boxes(&self) -> Result<Vec<RunningBox>, String> {
            self.box_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.boxes.clone())
        }

        fn can_decide_per_box(&self) -> bool {
            self.decides
        }

        async fn set_answerer_port(&self, _port: u16) {}

        async fn clear_answerer_port(&self) {}

        async fn hostname_proxy_port(&self) -> Option<u16> {
            None
        }
    }

    /// The re-check after a name service restart reads the running boxes and the host's ability
    /// from the values it is given, with no server and no box manager, and logs the same lines.
    #[tokio::test]
    async fn name_service_recheck_reads_only_what_it_is_given() {
        let capture = crate::test_harness::captured_log();
        let deny_all = Some(boxes::EgressPolicy::deny_all());
        let running = vec![
            RunningBox {
                name: "given-stale-box".to_string(),
                placed_per_box: true,
                network: boxes::NetworkMode::HostNet,
                egress: deny_all.clone(),
            },
            RunningBox {
                name: "given-unplaced-box".to_string(),
                placed_per_box: false,
                network: boxes::NetworkMode::HostNet,
                egress: deny_all.clone(),
            },
            RunningBox {
                name: "given-own-address-box".to_string(),
                placed_per_box: true,
                network: boxes::NetworkMode::OwnIp,
                egress: deny_all,
            },
        ];
        let named = |log: &str, name: &str| -> usize {
            log.lines()
                .filter(|line| {
                    line.contains("no longer names the answerer actually serving")
                        && line.contains(&format!("session={name}"))
                })
                .count()
        };

        // A host that cannot decide per box has no carve-outs to re-check, so the boxes are not read.
        let undecided = GivenDaemon {
            boxes: running.clone(),
            decides: false,
            box_reads: std::sync::atomic::AtomicUsize::new(0),
        };
        let mut said = None;
        recheck_live_carve_outs(
            &undecided,
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7003)),
            &HolderFacts::default(),
            &mut said,
        )
        .await;
        assert_eq!(
            undecided
                .box_reads
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the re-check reads no box on a host that cannot decide per box"
        );
        assert_eq!(said, None, "nothing is named");

        // A stale carve-out names the one placed, host-address, deny-all box it was given.
        let decided = GivenDaemon {
            boxes: running,
            decides: true,
            box_reads: std::sync::atomic::AtomicUsize::new(0),
        };
        let recorded = SocketAddrV4::new(Ipv4Addr::LOCALHOST, free_udp_port());
        recheck_live_carve_outs_against(
            &decided,
            Some(recorded),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7004)),
            &HolderFacts::default(),
            &mut said,
        )
        .await;
        assert_eq!(
            decided.box_reads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the boxes come from the daemon value"
        );
        let log = capture.contents();
        assert_eq!(
            named(&log, "given-stale-box"),
            1,
            "the stale box is named: {log}"
        );
        assert_eq!(
            named(&log, "given-unplaced-box"),
            0,
            "an unplaced box is skipped"
        );
        assert_eq!(
            named(&log, "given-own-address-box"),
            0,
            "an own-address box is skipped"
        );
    }

    /// A socket at the channel path without the install marker is treated as absent, because the path
    /// is where the installed service serves. A present channel that answers no is a surfaced error,
    /// never a reason to host.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_daemon_hosts_only_when_the_channel_is_absent() {
        let buf = CaptureWriter::default();
        let server = crate::test_harness::TestServer::new().await;
        server
            .state
            .box_manager()
            .await
            .hostnames()
            .write()
            .expect("the registry lock is held")
            .register_host_net(BoxId::nil(), "web");
        let dir = tempfile::tempdir().expect("a tempdir for the absent channel and marker");
        let hook_port = free_udp_port();
        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();
        let task = drive(
            server.state.clone(),
            hook_port,
            status.clone(),
            AnswererPaths {
                channel: dir.path().join("answerer.sock"),
                marker: dir.path().join("minzoned.socket"),
                release_window: RELEASE_WINDOW,
            },
            shutdown.clone(),
            buf.clone(),
        );
        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::Holder { port: hook_port },
            "hosted the interim with no channel",
        )
        .await;

        let reply = query_udp(hook_port, "web.min.internal.").await;
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert!(
            !reply.answers.is_empty(),
            "the held name answers its address from the interim"
        );

        let log = buf.contents();
        assert!(
            log.contains("holds the host loopback answerer port itself"),
            "the start line names the interim hosting, got: {log}"
        );
        assert!(
            log.contains(&format!("127.0.0.1:{hook_port}")),
            "the start line names the hook port, got: {log}"
        );

        assert_eq!(
            crate::net::classifier::live_answerer(),
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hook_port)),
            "the cell takes the interim's own bind while it serves"
        );

        end(task, &shutdown);

        let buf = CaptureWriter::default();
        let server = crate::test_harness::TestServer::new().await;
        let unmarked = dir.path().join("unmarked.sock");
        let _listener = tokio::net::UnixListener::bind(&unmarked)
            .expect("the unmarked channel's socket file binds");
        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();
        let task = drive(
            server.state.clone(),
            hook_port,
            status.clone(),
            AnswererPaths {
                channel: unmarked,
                marker: dir.path().join("unmarked-marker.socket"),
                release_window: RELEASE_WINDOW,
            },
            shutdown.clone(),
            buf.clone(),
        );
        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::Holder { port: hook_port },
            "hosted the interim over an unmarked channel socket",
        )
        .await;
        let log = buf.contents();
        assert!(
            log.contains("treating the path as absent"),
            "the unmarked socket is named as the absent path it is treated as, got: {log}"
        );

        end(task, &shutdown);

        let buf = CaptureWriter::default();
        let server = crate::test_harness::TestServer::new().await;
        let channel = dir.path().join("refusing.sock");
        std::fs::write(dir.path().join("refusing-marker.socket"), b"[Unit]\n")
            .expect("the install marker is written");
        let listener = tokio::net::UnixListener::bind(&channel)
            .expect("the refusing channel's listener binds");
        crate::traced::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let _ = read_reply_line(&mut stream).await;
                let _ = write_line(
                    &mut stream,
                    &RegistrationReply {
                        ok: false,
                        error: Some("refused: this test's channel answers no".to_string()),
                        refused: Vec::new(),
                        holder: None,
                    },
                )
                .await;
            }
        });
        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();
        let task = drive(
            server.state.clone(),
            hook_port,
            status.clone(),
            AnswererPaths {
                channel,
                marker: dir.path().join("refusing-marker.socket"),
                release_window: RELEASE_WINDOW,
            },
            shutdown.clone(),
            buf.clone(),
        );
        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::PortHeldNoChannel { port: hook_port },
            "surfaced the channel that answered no",
        )
        .await;
        probe_udp_port(hook_port)
            .expect("a present channel that answers no is never a reason to host");
        let log = buf.contents();
        assert!(
            log.contains("the answerer service is installed") && log.contains("did not answer"),
            "the surfaced error names the installed service whose channel answered \
             no, got: {log}"
        );

        end(task, &shutdown);
    }

    /// The release request stops the interim, frees the hook port and waits the bounded window for the
    /// service's channel. With none coming, the daemon re-binds the interim. A cancel with no release
    /// pending is a no-op.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_release_rebinds_the_interim_when_the_channel_never_comes() {
        let buf = CaptureWriter::default();
        let server = crate::test_harness::TestServer::new().await;
        server
            .state
            .box_manager()
            .await
            .hostnames()
            .write()
            .expect("the registry lock is held")
            .register_host_net(BoxId::nil(), "web");
        let dir = tempfile::tempdir().expect("a tempdir for the channel that never comes");
        let hook_port = free_udp_port();
        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();

        crate::rpc::spawn_answerer_control(&server.state, status.clone())
            .await
            .expect("the answerer control socket binds");
        let sock = std::path::PathBuf::from(server.state.minimal_state_dir().await.as_str())
            .join(crate::rpc::ANSWERER_CONTROL_SOCK_FILE);

        let task = drive(
            server.state.clone(),
            hook_port,
            status.clone(),
            AnswererPaths {
                channel: dir.path().join("answerer.sock"),
                marker: dir.path().join("minzoned.socket"),
                release_window: Duration::from_secs(1),
            },
            shutdown.clone(),
            buf.clone(),
        );
        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::Holder { port: hook_port },
            "hosted the interim before the release",
        )
        .await;
        let reply = query_udp(hook_port, "web.min.internal.").await;
        assert!(
            !reply.answers.is_empty(),
            "the interim answers before the release"
        );

        let (acted, detail) = ask_control(
            &sock,
            minimald_rpc::BoxControlRequest::ReleaseAnswererCancel,
        )
        .await;
        assert!(
            !acted,
            "a cancel with no release pending answers a no-op: {detail}"
        );

        let (acted, detail) =
            ask_control(&sock, minimald_rpc::BoxControlRequest::ReleaseAnswerer).await;
        assert!(acted, "the release is answered as acted on: {detail}");
        assert!(
            detail.contains("released the interim answerer"),
            "the release's answer says what happened, got: {detail}"
        );
        probe_udp_port(hook_port).expect("the hook port is free while the window waits");

        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::Holder { port: hook_port },
            "re-bound the interim after the window ran out",
        )
        .await;
        let log = buf.contents();
        assert!(
            log.contains("no answerer service channel came within 1 s of the release"),
            "the timeout names the window that ran out, got: {log}"
        );
        assert!(
            log.contains("re-binding the interim answerer"),
            "the timeout says the interim re-bound, got: {log}"
        );
        let reply = query_udp(hook_port, "web.min.internal.").await;
        assert!(
            !reply.answers.is_empty(),
            "the re-bound interim answers again"
        );

        end(task, &shutdown);
    }

    /// Once the status is `PortHeldNoChannel`, `zone_answerer_port` is cleared, so a reader that prefers
    /// the daemon-reported port over the status (`min ls`'s `DNS SERVICE` row) reads the held port from
    /// the status.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_interim_that_loses_its_port_reports_no_answerer_port() {
        let buf = CaptureWriter::default();
        let server = crate::test_harness::TestServer::new().await;
        let dir = tempfile::tempdir().expect("a tempdir for the channel that never comes");
        let hook_port = free_udp_port();
        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();

        crate::rpc::spawn_answerer_control(&server.state, status.clone())
            .await
            .expect("the answerer control socket binds");
        let sock = std::path::PathBuf::from(server.state.minimal_state_dir().await.as_str())
            .join(crate::rpc::ANSWERER_CONTROL_SOCK_FILE);

        let task = drive(
            server.state.clone(),
            hook_port,
            status.clone(),
            AnswererPaths {
                channel: dir.path().join("answerer.sock"),
                marker: dir.path().join("minzoned.socket"),
                release_window: Duration::from_secs(1),
            },
            shutdown.clone(),
            buf.clone(),
        );
        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::Holder { port: hook_port },
            "hosted the interim before the release",
        )
        .await;
        assert_eq!(
            server.state.zone_answerer_port().await,
            Some(hook_port),
            "the hosting daemon reports its interim's port"
        );

        let (acted, detail) =
            ask_control(&sock, minimald_rpc::BoxControlRequest::ReleaseAnswerer).await;
        assert!(acted, "the release is answered as acted on: {detail}");
        let _foreign = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, hook_port))
            .expect("the foreign process takes the freed hook port");

        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::PortHeldNoChannel { port: hook_port },
            "surfaced the hook port the foreign process holds",
        )
        .await;
        assert_eq!(
            server.state.zone_answerer_port().await,
            None,
            "a daemon whose hook port a foreign process holds reports no answerer port"
        );

        end(task, &shutdown);
    }

    async fn await_answer(
        service: &FakeServiceHandle,
        name: &str,
        wanted: Option<Option<Ipv4Addr>>,
        bound: Duration,
    ) -> Duration {
        let started = tokio::time::Instant::now();
        loop {
            if service.answer(name) == wanted {
                return started.elapsed();
            }
            assert!(
                started.elapsed() < bound,
                "the installed answerer never answered {name} as {wanted:?} within {bound:?}: \
                 it holds {:?}",
                service.publishes().last()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Starts a stand-in installed answerer whose first publish stays unacknowledged until `gate` is
    /// notified, and returns once that publish has reached the service.
    async fn drive_gated(
        server: &crate::test_harness::TestServer,
        gate: Arc<tokio::sync::Notify>,
    ) -> (
        FakeServiceHandle,
        std::thread::JoinHandle<()>,
        CancellationToken,
        AnswererStatus,
        tempfile::TempDir,
    ) {
        drive_gated_stalled(server, gate, Duration::ZERO).await
    }

    /// [`drive_gated`] with the carve-out re-checks stalled by `stall`.
    async fn drive_gated_stalled(
        server: &crate::test_harness::TestServer,
        gate: Arc<tokio::sync::Notify>,
        stall: Duration,
    ) -> (
        FakeServiceHandle,
        std::thread::JoinHandle<()>,
        CancellationToken,
        AnswererStatus,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("a tempdir for the channel and the marker");
        let channel = dir.path().join("answerer.sock");
        let marker = dir.path().join("minzoned.socket");
        std::fs::write(&marker, b"[Socket]\nListenDatagram=127.0.0.1:17656\n")
            .expect("the install marker is written");
        let service = super::stand_in::fake_manager_held_service_gated(
            channel.clone(),
            Some(gate),
            Duration::ZERO,
        );
        let status = AnswererStatus::starting();
        let shutdown = CancellationToken::new();
        let task = drive_stalled(
            server.state.clone(),
            free_udp_port(),
            status.clone(),
            AnswererPaths {
                channel,
                marker,
                release_window: RELEASE_WINDOW,
            },
            shutdown.clone(),
            CaptureWriter::default(),
            stall,
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while service.publishes().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the daemon's first publish never reached the service"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        (service, task, shutdown, status, dir)
    }

    /// A row registered while the first publish waits for its ack goes out at the next slice, not at
    /// the 30 s recheck, because the held publish diffs against the rows the first publish carried.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn row_registered_during_first_publish_reaches_answerer() {
        let server = crate::test_harness::TestServer::new().await;
        let registry = server.state.box_manager().await.hostnames();
        registry
            .write()
            .expect("the registry lock is held")
            .register_host_net(BoxId::nil(), "web");
        let gate = Arc::new(tokio::sync::Notify::new());
        let (service, task, shutdown, _status, _dir) =
            drive_gated(&server, Arc::clone(&gate)).await;
        assert_eq!(
            service.answer("api.min.internal"),
            None,
            "the first publish was read before the second row existed"
        );

        // Registered with no waiter, so no ping: only the held publish's
        // own diff can carry it.
        registry
            .write()
            .expect("the registry lock is held")
            .register_host_net(BoxId::mint(), "api");
        gate.notify_one();

        let took = await_answer(
            &service,
            "api.min.internal",
            Some(Some(Ipv4Addr::LOCALHOST)),
            Duration::from_secs(5),
        )
        .await;
        assert!(
            took < PORT_RECHECK,
            "the row waited for the recheck: {took:?}"
        );

        service.stop();
        end(task, &shutdown);
    }

    /// A box registered while the first publish is in flight is acknowledged inside the activate's
    /// wait even when the carve-out re-check takes longer. The re-check runs beside the held publish,
    /// so the publish sends the row while the re-check still runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_carve_out_recheck_does_not_hold_back_a_new_name() {
        // Longer than the 2 s the activate waits (`NAME_CHANGE_BOUND`).
        let stall = Duration::from_secs(3);
        let server = crate::test_harness::TestServer::new().await;
        let registry = server.state.box_manager().await.hostnames();
        let gate = Arc::new(tokio::sync::Notify::new());
        let (service, task, shutdown, _status, _dir) =
            drive_gated_stalled(&server, Arc::clone(&gate), stall).await;

        let waiter = {
            let mut reg = registry.write().expect("the registry lock is held");
            reg.register_host_net(BoxId::nil(), "web");
            reg.zone_change_waiter()
        };
        gate.notify_one();
        assert!(
            waiter.wait(Duration::from_secs(2)).await,
            "the box's registration was not acknowledged inside the activate's wait"
        );
        assert_eq!(
            service.answer("web.min.internal"),
            Some(Some(Ipv4Addr::LOCALHOST)),
            "the box's name answers at the installed answerer when the wait returns"
        );

        service.stop();
        end(task, &shutdown);
    }

    /// A registration's waiter resolves only once the installed answerer acknowledged the row, for a
    /// box registered during the first publish and for one registered after it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn activated_box_name_answers_at_installed_answerer_on_return() {
        let server = crate::test_harness::TestServer::new().await;
        let registry = server.state.box_manager().await.hostnames();
        let gate = Arc::new(tokio::sync::Notify::new());
        let (service, task, shutdown, status, _dir) = drive_gated(&server, Arc::clone(&gate)).await;

        let waiter = {
            let mut reg = registry.write().expect("the registry lock is held");
            reg.register_host_net(BoxId::nil(), "web");
            reg.zone_change_waiter()
        };
        let released = {
            let gate = Arc::clone(&gate);
            crate::traced::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                gate.notify_one();
            })
        };
        assert!(
            waiter.wait(Duration::from_secs(5)).await,
            "the first box's registration was acknowledged"
        );
        assert_eq!(
            service.answer("web.min.internal"),
            Some(Some(Ipv4Addr::LOCALHOST)),
            "the first box's name answers at the installed answerer on return"
        );
        released.await.expect("the gate task ends");
        await_status_is(
            &status,
            minimald_rpc::ZoneAnswererStatus::ManagerHeld { port: 17656 },
            "published into the manager-held answerer",
        )
        .await;

        let waiter = {
            let mut reg = registry.write().expect("the registry lock is held");
            reg.register_host_net(BoxId::mint(), "api");
            reg.zone_change_waiter()
        };
        assert!(
            waiter.wait(Duration::from_secs(2)).await,
            "the later box's registration was acknowledged inside the bound"
        );
        assert_eq!(
            service.answer("api.min.internal"),
            Some(Some(Ipv4Addr::LOCALHOST)),
            "the later box's name answers at the installed answerer on return"
        );

        service.stop();
        end(task, &shutdown);
    }

    /// A withdrawal's waiter resolves only once the installed answerer acknowledged a table without
    /// the row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn destroyed_box_name_is_nxdomain_at_installed_answerer_on_return() {
        let server = crate::test_harness::TestServer::new().await;
        let registry = server.state.box_manager().await.hostnames();
        let stand_in = super::stand_in::InstalledStandIn::start(server.state.clone()).await;

        let waiter = {
            let mut reg = registry.write().expect("the registry lock is held");
            reg.register_host_net(BoxId::nil(), "web");
            reg.zone_change_waiter()
        };
        assert!(waiter.wait(Duration::from_secs(2)).await);
        assert_eq!(
            stand_in.service.answer("web.min.internal"),
            Some(Some(Ipv4Addr::LOCALHOST)),
            "the name answers while the box lives"
        );

        let waiter = {
            let mut reg = registry.write().expect("the registry lock is held");
            reg.deregister("web");
            reg.zone_change_waiter()
        };
        assert!(
            waiter.wait(Duration::from_secs(2)).await,
            "the withdrawal was acknowledged inside the bound"
        );
        assert_eq!(
            stand_in.service.answer("web.min.internal"),
            None,
            "the destroyed box's name is NXDOMAIN at the installed answerer on return"
        );
    }

    #[test]
    fn name_change_waiter_resolves_at_once_without_an_installed_answerer() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime builds");
        let mut registry = registry(false);
        let waiter = registry.zone_change_waiter();
        assert!(runtime.block_on(waiter.wait(Duration::ZERO)));
    }

    /// The VM host daemon's snapshot of every type the channel carries. This daemon's copies of the
    /// node-side types must fit it.
    const WIRE_SNAPSHOT: &str = include_str!("../../../minvmd/tests/golden/answerer_channel.json");

    /// Asserts that `sent` carries every field the answerer requires and no field it does not know,
    /// each as the JSON type the answerer reads.
    fn assert_fits_the_wire<T: Serialize>(types: &serde_json_lenient::Value, ty: &str, sent: &T) {
        let full = types[ty]["full"]
            .as_object()
            .unwrap_or_else(|| panic!("the wire snapshot has no {ty}"));
        let required = types[ty]["minimal"].as_object().unwrap_or(full);
        let sent = serde_json_lenient::to_value(sent).expect("the line serializes");
        let sent = sent.as_object().expect("a channel line is a JSON object");
        for field in required.keys() {
            assert!(
                sent.contains_key(field),
                "this daemon's {ty} leaves out `{field}`, which the answerer requires"
            );
        }
        for (field, value) in sent {
            let pinned = full.get(field).unwrap_or_else(|| {
                panic!(
                    "this daemon's {ty} sends `{field}`, which the wire snapshot does not \
                     have. Add the field to the VM host daemon's {ty} in \
                     crates/minvmd/src/net/answerer.rs; its snapshot test says what to do next."
                )
            });
            assert_eq!(
                std::mem::discriminant(value),
                std::mem::discriminant(pinned),
                "this daemon's {ty} sends `{field}` as another JSON type than the wire's"
            );
        }
    }

    #[test]
    fn channel_lines_fit_the_wire_snapshot() {
        let snapshot: serde_json_lenient::Value =
            serde_json_lenient::from_str(WIRE_SNAPSHOT).expect("the snapshot is JSON");
        assert_eq!(
            snapshot["version"], CHANNEL_PROTOCOL_VERSION,
            "the wire snapshot is for another protocol version than this daemon speaks"
        );
        let types = &snapshot["types"];

        let row = RegisteredRow {
            name: "web.min.internal".to_string(),
            address: Some(Ipv4Addr::new(127, 0, 64, 9)),
            live: true,
        };
        assert_fits_the_wire(
            types,
            "Hello",
            &Hello {
                node: "/var/lib/minimal#native".to_string(),
                version: CHANNEL_PROTOCOL_VERSION,
            },
        );
        assert_fits_the_wire(types, "RegisteredRow", &row);
        assert_fits_the_wire(types, "PublishRequest", &PublishRequest { rows: vec![row] });

        for form in ["full", "minimal"] {
            let pinned = &types["RegistrationReply"][form];
            let reply: RegistrationReply = serde_json_lenient::from_value(pinned.clone())
                .unwrap_or_else(|error| panic!("the {form} reply does not parse: {error}"));
            assert_eq!(pinned["ok"], reply.ok);
            assert_eq!(pinned["error"].as_str(), reply.error.as_deref());
            assert_eq!(pinned["holder"].as_str(), reply.holder.as_deref());
            let refused: Vec<RefusedRow> = match pinned.get("refused") {
                Some(rows) => {
                    serde_json_lenient::from_value(rows.clone()).expect("the refused rows parse")
                }
                None => Vec::new(),
            };
            assert_eq!(refused, reply.refused);
            assert_fits_the_wire(types, "RegistrationReply", &reply);
        }
        assert_fits_the_wire(
            types,
            "RefusedRow",
            &RefusedRow {
                name: "web.min.internal".to_string(),
                reason: "another node holds the name".to_string(),
            },
        );
    }
}

/// Test stand-in for the installed answerer service.
#[cfg(test)]
pub(crate) mod stand_in {
    use std::sync::{Arc, Mutex};

    use super::*;

    /// The channel half of the manager-held answerer. It holds no UDP port, answers the hello with
    /// `service` as the holder, and acks and records every publish.
    pub(crate) struct FakeServiceHandle {
        publishes: Arc<Mutex<Vec<Vec<RegisteredRow>>>>,
        stop: CancellationToken,
        /// The connections the service holds, so a stop can end them. The connection's end is the
        /// withdrawal the daemon sees.
        connections: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    }

    impl FakeServiceHandle {
        /// `None` is NXDOMAIN, `Some(None)` is NODATA, and `Some(Some(address))` is a held name, read from
        /// the newest acknowledged publish.
        pub(crate) fn answer(&self, name: &str) -> Option<Option<Ipv4Addr>> {
            self.publishes
                .lock()
                .unwrap()
                .last()?
                .iter()
                .find(|row| row.name == name)
                .map(|row| row.address)
        }

        pub(super) fn publishes(&self) -> Vec<Vec<RegisteredRow>> {
            self.publishes.lock().unwrap().clone()
        }

        /// Ends the accept loop and drops every connection, which is how a service stopping looks to a
        /// daemon holding a publish.
        pub(crate) fn stop(&self) {
            self.stop.cancel();
            for connection in self.connections.lock().unwrap().drain(..) {
                connection.abort();
            }
        }
    }

    /// Binds the channel listener on the calling task, so the daemon's first connect cannot race the
    /// service up, then serves hellos and publishes.
    pub(crate) fn fake_manager_held_service(channel: std::path::PathBuf) -> FakeServiceHandle {
        fake_manager_held_service_gated(channel, None, Duration::ZERO)
    }

    /// [`fake_manager_held_service`] whose first publish is recorded at once but acknowledged only when
    /// `first_ack` is notified.
    pub(crate) fn fake_manager_held_service_gated(
        channel: std::path::PathBuf,
        first_ack: Option<Arc<tokio::sync::Notify>>,
        ack_delay: Duration,
    ) -> FakeServiceHandle {
        let listener =
            tokio::net::UnixListener::bind(&channel).expect("the service's channel listener binds");
        let publishes: Arc<Mutex<Vec<Vec<RegisteredRow>>>> = Arc::new(Mutex::new(Vec::new()));
        let publishes_loop = Arc::clone(&publishes);
        let stop = CancellationToken::new();
        let stop_task = stop.clone();
        let connections: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let connections_loop = Arc::clone(&connections);
        // Taken by the first publish of any connection, so only that one waits.
        let first_ack = Arc::new(Mutex::new(first_ack));
        crate::traced::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_task.cancelled() => return,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { return };
                        let publishes = Arc::clone(&publishes_loop);
                        let first_ack = Arc::clone(&first_ack);
                        let connection = crate::traced::spawn(async move {
                            let mut stream = stream;
                            let mut saw_hello = false;
                            loop {
                                let Ok(Some(line)) = read_reply_line(&mut stream).await else {
                                    return;
                                };
                                if !saw_hello {
                                    saw_hello = true;
                                    let hello: Hello = serde_json_lenient::from_str(&line)
                                        .expect("the daemon's hello parses");
                                    assert_eq!(
                                        hello.version, CHANNEL_PROTOCOL_VERSION,
                                        "the daemon speaks the channel's protocol version"
                                    );
                                    assert!(
                                        hello.node.contains("#native"),
                                        "the daemon's node id names what it runs as: {}",
                                        hello.node
                                    );
                                    let _ = write_line(
                                        &mut stream,
                                        &RegistrationReply {
                                            ok: true,
                                            error: None,
                                            refused: Vec::new(),
                                            holder: Some(SERVICE_HOLDER.to_string()),
                                        },
                                    )
                                    .await;
                                    continue;
                                }
                                let request: PublishRequest = serde_json_lenient::from_str(&line)
                                    .expect("the daemon's publish parses");
                                // A slow service: the rows are held, and
                                // answer, only once the delay has passed.
                                if !ack_delay.is_zero() {
                                    tokio::time::sleep(ack_delay).await;
                                }
                                publishes.lock().unwrap().push(request.rows);
                                let gate = first_ack.lock().unwrap().take();
                                if let Some(gate) = gate {
                                    gate.notified().await;
                                }
                                let _ = write_line(
                                    &mut stream,
                                    &RegistrationReply {
                                        ok: true,
                                        error: None,
                                        refused: Vec::new(),
                                        holder: None,
                                    },
                                )
                                .await;
                            }
                        });
                        connections_loop.lock().unwrap().push(connection);
                    }
                }
            }
        });
        FakeServiceHandle {
            publishes,
            stop,
            connections,
        }
    }

    /// How long the stand-in takes to hold and acknowledge each publish:
    /// longer than a registration takes to return without waiting, so a
    /// lookup made on return finds the name only when the return waited.
    const STAND_IN_ACK_DELAY: Duration = Duration::from_millis(300);

    /// A daemon publishing into a stand-in service, with the install marker beside its channel.
    /// Dropping it ends both.
    pub(crate) struct InstalledStandIn {
        pub(crate) service: FakeServiceHandle,
        shutdown: CancellationToken,
        task: Option<std::thread::JoinHandle<()>>,
        _dir: tempfile::TempDir,
    }

    impl InstalledStandIn {
        pub(crate) async fn start(state: crate::server::ServerStateHandle) -> Self {
            let dir = tempfile::tempdir().expect("a tempdir for the channel and the marker");
            let channel = dir.path().join("answerer.sock");
            let marker = dir.path().join("minzoned.socket");
            std::fs::write(&marker, b"[Socket]\nListenDatagram=127.0.0.1:17656\n")
                .expect("the install marker is written");
            let service =
                fake_manager_held_service_gated(channel.clone(), None, STAND_IN_ACK_DELAY);
            let status = AnswererStatus::starting();
            let shutdown = CancellationToken::new();
            let hook_port = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .and_then(|socket| socket.local_addr())
                .expect("a free UDP port")
                .port();
            let paths = AnswererPaths {
                channel,
                marker,
                release_window: RELEASE_WINDOW,
            };
            let task = {
                let status = status.clone();
                let shutdown = shutdown.clone();
                std::thread::Builder::new()
                    .name("the stand-in acquisition".to_string())
                    .spawn(move || {
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .expect("the acquisition's own runtime builds");
                        let local = tokio::task::LocalSet::new();
                        local.block_on(&runtime, async move {
                            let inputs = crate::server::answerer_inputs(&state).await;
                            acquire_at(inputs, hook_port, status, paths, shutdown).await;
                        });
                    })
                    .expect("the acquisition's thread spawns")
            };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while !matches!(
                status.get(),
                minimald_rpc::ZoneAnswererStatus::ManagerHeld { .. }
            ) {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the daemon never published into the stand-in: {:?}",
                    status.get()
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Self {
                service,
                shutdown,
                task: Some(task),
                _dir: dir,
            }
        }
    }

    impl Drop for InstalledStandIn {
        fn drop(&mut self) {
            self.shutdown.cancel();
            if let Some(task) = self.task.take() {
                let _ = task.join();
            }
            self.service.stop();
        }
    }
}
