//! The host-side egress gate: sits between the guest's vsock bridge and gvproxy's switch socket and
//! decides each guest frame against the host table of published namespaces
//! ([`crate::box_registry`]) before writing it on. Switch to guest frames pass verbatim, and are
//! read only for DNS replies.
//!
//! The gate is on the host because the in-guest relay, which applies the same verdict, runs inside
//! the escape boundary: a process that breaks out of a box into the VM controls it. The switch
//! forwards by destination and believes whatever source address a frame carries.
//!
//! The gate fails closed: a frame whose source no published namespace holds is dropped. A control
//! request (`/services/...` verbs) is decided before any of it is written on, and a control
//! connection carries exactly one request. Any further guest byte tears the connection down.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tracing::Instrument as _;

use boxes::EgressDefaultPhase;
use boxes::core::egress::{self, DropReason};
use boxes::core::switch_request::{
    self, Applied, MAX_REQUEST_RECORDS, Record, Refusal, SwitchRequest, SwitchRow, SwitchTable,
    SwitchVerb,
};
use netcore::cohort::CohortArm;
use netcore::flow::Inbound;
use netcore::frame::Facts;
use netcore::gate::Stray;
use netcore::ingress::Seen;
use netcore::judge::SentKind;
use netcore::node::NodeArm;
use netcore::notes::Noted;
use netcore::row::RowArm;
use netcore::split::{Arm, First};
use switch::{DEFAULT_MTU, RESERVED_LOCAL_RANGE};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

use crate::bep_attach::{BoxId, BoxIdText};
use crate::box_registry::{AskedFor, BoxRecord, BoxTable, KernelPorts, NotRecorded, RowWithdrawal};
use crate::net::kernel_config::{Answered, AtCap, Recorded, Toward, Whose};

use super::baseline::{self, NodeBaselinePhase, NodePlaneBaseline};
use super::dns_pins;
use super::drop_limiter::{DropLimiter, WarnDecision};
use super::forward_revoke::{self, ForwardedFlows};
use super::host_exposures;
use super::kernel_config::{Decided, Poisoned, Unrecorded};
use super::kernel_facts;

/// gvproxy hijacks the connection after this head and writes no response.
const CONNECT_REQUEST: &[u8] = b"POST /connect HTTP/1.0\r\nHost: localhost\r\n\r\n";

/// gvproxy hijacks a connection on this path whatever the method, however late the request
/// arrives. It is the one hijacking path the gate relays, and only as a first request, so on a
/// control connection there is no second request to hide one in.
const CONNECT_PATH: &[u8] = b"/connect";

/// The daemon's own control verbs, matched exactly on the request target. gvproxy's socket carries
/// other verbs, including the hijacking `/tunnel?ip=&port=`, which dials any switch address and
/// relays bytes with no rule consulted, so nothing else is forwarded.
const CONTROL_VERBS: [(ControlVerb, &[u8]); 3] = [
    (ControlVerb::Expose, b"/services/forwarder/expose"),
    (ControlVerb::Unexpose, b"/services/forwarder/unexpose"),
    (ControlVerb::DnsAdd, b"/services/dns/add"),
];

/// Which publish verb a control request speaks. A retraction names only its listener and is decided
/// at the address the publish it retracts was applied at ([`PublishedForwards`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlVerb {
    Expose,
    Unexpose,
    DnsAdd,
}

const CONTROL_READ: usize = 4 * 1024;

/// Checked against the head's declared length before any body byte is read, so a guest cannot buy
/// host memory by declaring a large body.
const MAX_CONTROL_BODY: usize = 8 * 1024;

const HEAD_END: &[u8] = b"\r\n\r\n";

/// Bound on the bytes read looking for the first head's end. A guest still talking past it is
/// refused rather than buffered.
const MAX_HEAD: usize = 4 * 1024;

/// The head is read into a fixed scratch because a growable read doubles its reserve, so the
/// buffer would pass [`MAX_HEAD`] by more than one chunk before the bound was checked.
const HEAD_READ_CHUNK: usize = 512;

/// The peer writing the head is inside the escape boundary, so the host does not wait on it. The
/// timeout releases the switch connection and relay task a silent guest would otherwise hold.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounds a sustained fd or memory shortage to a few retries a second instead of a spin.
const ACCEPT_RETRY_BACKOFF: Duration = Duration::from_millis(100);

/// Each relay costs the host two sockets and a task, and the guest decides how many to open. It is
/// a cap and not an idle timeout because the guest shuttle holds one connection per box for the
/// box's lifetime and does not reconnect.
const MAX_LIVE_RELAYS: usize = 64;

/// MTU plus the 14-byte Ethernet header and a 4-byte 802.1Q tag, the bound the in-guest relay
/// reads to.
const fn max_frame() -> usize {
    DEFAULT_MTU as usize + 14 + 4
}

/// A full queue drops the frame ([`QueueDirection`]): TCP recovers a drop, while a blocked write
/// wedges the VM through the shared paths. A frame is allocated when it is queued, so only a far end
/// that falls behind costs the memory: [`MAX_LIVE_RELAYS`] relays x 512 x 1520 bytes, about 50 MB.
const SWITCH_QUEUE_FRAMES: usize = 512;

/// The switch sends a TCP window in one burst, faster than the guest's end of the connection takes
/// it. At 512 frames each burst overflowed the queue, and a 4 MiB upload to a box could crawl for
/// tens of seconds, one retransmission timeout after another. Worst case is [`MAX_LIVE_RELAYS`]
/// relays x 4096 x 1520 bytes, about 400 MB, and about 450 MB with [`SWITCH_QUEUE_FRAMES`].
const GUEST_QUEUE_FRAMES: usize = 4096;

/// How long teardown lets a writer drain its queue after the leg feeding it ended on a clean close.
/// A far end that stopped reading holds teardown no longer, and the rest of its queue is discarded.
const RELAY_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

/// Which writer still owes its queue to a far end, and which writer's handle the race spent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayEnd {
    GuestClosed,
    SwitchClosed,
    SwitchWriter,
    GuestWriter,
    /// A leg ended on an error: nothing is owed, and both writers are aborted at once.
    Failed,
}

/// Which relay queue dropped a frame because its far end stopped reading. The reader keeps
/// draining so the VM's shared paths stay free, and the drop is logged once per address per
/// direction per interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueDirection {
    /// guest → switch: the line names the frame's source.
    TowardSwitch,
    /// switch → guest: the line names the frame's destination.
    TowardGuest,
}

impl QueueDirection {
    const fn rule(self) -> &'static str {
        match self {
            Self::TowardSwitch => "egress-backpressure",
            Self::TowardGuest => "ingress-backpressure",
        }
    }

    const fn toward(self) -> &'static str {
        match self {
            Self::TowardSwitch => "switch",
            Self::TowardGuest => "guest",
        }
    }
}

/// The name the shared table of refusal reasons gives `rule`, the name the daemon logs for the same
/// refusal. Every caller is a `const` item, so a rule number past the table fails the build.
const fn shared_name(rule: u8) -> &'static str {
    #[expect(
        clippy::indexing_slicing,
        reason = "evaluated only in `const` items, where an index past the table is a build error"
    )]
    netcore::report::NAMES[rule as usize]
}

/// A frame whose source no published namespace holds and which is outside the plan's lease block.
/// An in-plan source takes [`UNREGISTERED_SOURCE_RULE`].
const UNKNOWN_SOURCE_RULE: &str = shared_name(netcore::report::UNKNOWN_SOURCE);

/// A frame from the in-VM daemon's address toward an address no baseline entry pinned, or toward a
/// pinned address at another protocol or port.
const NODE_PLANE_UNPINNED_RULE: &str = shared_name(netcore::report::NODE_PLANE_UNPINNED);

// The baseline set opens the host alias at the port the kernel lifts the node
// plane's pinned fetches at, over TCP, and at nothing else.
const _: () = assert!(
    baseline::ALIAS_FETCH_PORTS.len() == 1
        && baseline::ALIAS_FETCH_PORTS[0] == netcore::node::NODE_FETCH_PORT
        && baseline::ALIAS_FETCH_PROTOCOL == egress::IPPROTO_TCP
);

/// A non-resolver frame to the switch's own address, the plan's gateway. TCP or UDP to
/// [`RESOLVER_PORT`] is the only carve-out, and nothing else at the gateway answers a box. Refused
/// before any row or phase is consulted.
const SWITCH_CONTROL_RULE: &str = shared_name(netcore::report::SWITCH_CONTROL);

/// An inbound flow refused at a box's reply-flow cap. The opening frame is never delivered to the
/// box, while flows already recorded keep refreshing and keep their replies admitted.
const INBOUND_FLOW_CAP_RULE: &str = shared_name(netcore::report::INBOUND_FLOW_CAP);

/// A DNS datagram to the resolver dropped host-side from a row or the cohort that declares no
/// subnet and no DNS host: anything but a whole standard query for a name below the box zone's
/// apex.
const DENY_ALL_DNS_RULE: &str = shared_name(netcore::report::DENY_ALL_DNS);

/// A DNS frame to the resolver dropped for a row with `egress.allow_dns_hosts`: a UDP question
/// outside class IN, naming anything the list does not match other than a box-zone name, or not a
/// readable standard query ([`dns_pins::unmatched_question`]), and every TCP segment to the
/// resolver's port. The kernel passes these frames and the gate drops them after its answer
/// ([`resolver_narrowing`]).
const UNMATCHED_NAME_DNS_RULE: &str = "egress-unmatched-dns-name";

/// DNS over UDP or TCP, since a query falls back to TCP on truncation. The switch-control refusal
/// excepts this port only. A frame past the exception is still decided by its row, so a deny-all
/// box's resolver frame is refused.
const RESOLVER_PORT: u16 = 53;

/// A frame into the infrastructure deny set: link-local, loopback, the plane outside the switch's
/// own block, and RFC 1918 space the row's `allow_subnets` does not cover. Decided for every row,
/// before its own rules and before any DNS pin.
const INFRASTRUCTURE_RULE: &str = shared_name(netcore::report::INFRASTRUCTURE);

/// A frame to the host alias, `host.min.internal`, at a port no opening of the source's row covers.
/// The drop line names the row ([`AliasRow`]) and the port.
const HOST_ALIAS_RULE: &str = shared_name(netcore::report::HOST_ALIAS);

/// The rule name for a frame the gate could not decide on the
/// configuration it asked ([`InternalCause`]).
const INTERNAL_RULE: &str = "internal";

/// The row a frame to the host alias is decided for: the in-VM daemon's own
/// traffic (`node`), the host-address boxes that share the guest's root
/// namespace (`cohort`, the frames the node address carries for them), or
/// one box with its own address (`box`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AliasRow {
    Node,
    Cohort,
    Box,
}

impl AliasRow {
    fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Cohort => "cohort",
            Self::Box => "box",
        }
    }
}

/// The rule name for a frame to another box's lease that the source's
/// `allow_subnets` leaves undeclared, from a box whose
/// `egress.allow_dns_hosts` names boxes but not that one. The
/// drop line names the source box and the target box beside it.
const BOX_NAME_RULE: &str = shared_name(netcore::report::BOX_NAME);

/// A frame to the Box Egress Proxy's address that the lane does not admit. Only a row that declared
/// a credentialed upstream is admitted, and only at TCP to [`switch::bep_host::PROXY_PORT`]
/// ([`GateAdmit::ProxyLane`]). Every other source is refused, a deny-all row, an unregistered
/// source and the node plane included, and so is any other port or protocol from the lane's source.
const PROXY_LANE_RULE: &str = shared_name(netcore::report::PROXY_LANE);

/// An opening TCP packet (SYN set, ACK clear) from the proxy's address toward a box's published
/// inside port. The proxy only answers a box's dial and never opens toward one. Its answers
/// (SYN-ACK, ACK, data, FIN, RST) are never dropped under this rule.
const PROXY_OPENING_RULE: &str = shared_name(netcore::report::PROXY_OPENING);

/// A frame whose source is an in-plan address, one the plan could lease, that no row holds. It is
/// separate from [`UNKNOWN_SOURCE_RULE`] because an in-plan source is a lease the guest daemon's
/// allocator could have minted, whose row only the creator-side registration publishes.
const UNREGISTERED_SOURCE_RULE: &str = shared_name(netcore::report::UNREGISTERED);

/// A frame from a lease the gate's ledger ([`PublishedForwards`]) holds an applied publish for
/// while no row names the box: a namespace in the VM is serving through it, so the box predates
/// host registration and the line says to restart it. The publish informs the line only, and the
/// frame drops as under the generic rule.
const UNREGISTERED_LIVE_LEASE_RULE: &str = shared_name(netcore::report::LIVE_LEASE);

/// A request head refused before anything of it is written on: a target outside the allow-list
/// (`/tunnel` among them), a control head whose body cannot be framed (chunked, or disagreeing
/// `Content-Length`s), or a declared body the guest withholds past the bound ([`relay_control`]).
/// Rate-limited like a frame drop.
const UNDECLARED_VERB_RULE: &str = "egress-undeclared-verb";

/// A publish applied under the announced arm at an address the plan could lease but no published
/// namespace holds. A warn because no row bounds its reach. The in-force default refuses the same
/// publish under [`UNKNOWN_PUBLISH_ADDRESS_RULE`].
const UNREGISTERED_PUBLISH_RULE: &str = "egress-unregistered-publish";

/// A publish refused because no published namespace holds the address it names: outside the plan's
/// lease block under the interim, anywhere once the per-box default binds.
const UNKNOWN_PUBLISH_ADDRESS_RULE: &str = "egress-unknown-publish-address";

/// A publish refused because the namespace holding its address does not admit the record: a port
/// or name its row does not declare.
const UNDECLARED_PUBLISH_RECORD_RULE: &str = "egress-undeclared-publish-record";

/// A publish refused because a withdrawn box's revocation still holds the address. A forward
/// published there would be taken for the old box's and unbound with it.
const REVOKING_ADDRESS_RULE: &str = "egress-publish-at-revoking-address";

/// A publish refused because the publish ledger is at its bound ([`PUBLISHED_FORWARDS_TRACKED`]).
/// A forward the ledger cannot hold could never be unbound at its box's end.
const PUBLISH_LEDGER_FULL_RULE: &str = shared_name(netcore::report::LEDGER_FULL);

/// A publish held back because the ledger attributes its listener to another box's address. The
/// switch binds one forwarder per listener, and a publish relayed between the holder's unbind and
/// the ledger's update would be attributed to nobody. A declared port's publish is kept as its
/// row's waiting forward ([`PublishedForwards`]). The guest is answered as the switch answers a
/// held listener.
const LISTENER_HELD_RULE: &str = shared_name(netcore::report::LISTENER_HELD);

/// A retraction applied by nothing: a listener no applied publish names, or one the row at its
/// attributed address never published at runtime, such as a declared port's forward, which the
/// host holds for the session. Under the interim a retraction keyed at an in-plan address no row
/// holds is still applied, and refused only after the flip.
const UNDECLARED_RETRACT_RULE: &str = "egress-undeclared-retract";

/// A control body that is not the JSON the daemon's client sends for its verb: unparsable, a
/// wrong-shaped field, non-port ports, a zone-add whose records disagree on the address, or more
/// records than one decision summarizes. Nothing is written on or answered, and the connection
/// ends.
const MALFORMED_PUBLISH_RULE: &str = "egress-malformed-publish";

/// A control connection spoken past its one request. gvproxy hijacks a hijacking request however
/// late it arrives, so the first byte past the body is refused unread and the connection comes
/// down. Rate-limited like frame drops.
const CONTROL_UPGRADE_RULE: &str = "egress-control-upgrade";

/// A guest connection refused because the gate already holds [`MAX_LIVE_RELAYS`] relays.
/// Rate-limited like frame drops.
const CONNECTION_CAP_RULE: &str = "egress-connection-cap";

/// The limiter's key for an accept failure the gate rides out. It is not a verdict.
const ACCEPT_RETRY_RULE: &str = "egress-accept-failed";

/// What the guest's first request head came for, read off its request line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuestSpeak {
    Frames,
    /// One control request. Head and body are relayed only after the whole request has been read
    /// and decided.
    Control {
        verb: ControlVerb,
        /// The head's `Content-Length`: exactly this many bytes are read and relayed with the head,
        /// and the first one after them is refused.
        body: usize,
    },
}

/// A first request head the gate refuses to relay. `target` is the request-target, or the line's
/// start when it never reached one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RefusedHead {
    target: Vec<u8>,
}

/// The relayed verbs are under thirty bytes, so anything longer is not one, and a warning does not
/// echo a hostile head.
const MAX_NAMED_TARGET: usize = 64;

/// Every byte of the bounded target escaped to `\xNN`, plus the quotes, so it is never cut twice.
const MAX_NAMED_TARGET_ESCAPED: usize = MAX_NAMED_TARGET * 4 + 2;

impl RefusedHead {
    fn new(what: &[u8]) -> Self {
        Self {
            target: what.iter().copied().take(MAX_NAMED_TARGET).collect(),
        }
    }

    /// The bytes are the guest's. Printable ASCII is named as is, and any other target is quoted
    /// and escaped byte by byte ([`crate::loggable`]) so it cannot overwrite the line or forge
    /// another.
    fn named(&self) -> std::borrow::Cow<'_, str> {
        crate::loggable::bytes_within(&self.target, MAX_NAMED_TARGET_ESCAPED)
    }
}

impl GuestSpeak {
    /// Classifies a first head by its request-target: [`CONNECT_PATH`] is a frame stream and a verb
    /// in [`CONTROL_VERBS`] is one control request. Anything else is refused before forwarding,
    /// including an unreadable line and a control head without a single numeric `Content-Length`.
    ///
    /// The target is matched on its path alone, because gvproxy hijacks the connect path whatever
    /// the method and query. An absolute-form target and anything before or after the path are
    /// refused.
    fn of_head(head: &[u8]) -> Result<Self, RefusedHead> {
        let line = strip_cr(head.split(|&b| b == b'\n').next().unwrap_or(&[]));
        // The method is stepped over unread: gvproxy ignores it on the connect path.
        let mut words = line.split(|&b| b == b' ');
        words.next();
        let Some(target) = words.next() else {
            return Err(RefusedHead::new(line));
        };
        if words.next().is_none() || words.next().is_some() {
            return Err(RefusedHead::new(line));
        }
        let path = target.split(|&b| b == b'?').next().unwrap_or(target);
        if path == CONNECT_PATH {
            return Ok(Self::Frames);
        }
        let Some(verb) = CONTROL_VERBS
            .iter()
            .find_map(|(verb, verb_path)| (*verb_path == path).then_some(*verb))
        else {
            return Err(RefusedHead::new(target));
        };
        // The gate reads exactly `Content-Length` body bytes before it decides anything, so the
        // head must frame one body of bounded size. Chunked, disagreeing counts or a count past the
        // bound is refused.
        match framed_body(head) {
            Some(body) if body <= MAX_CONTROL_BODY => Ok(Self::Control { verb, body }),
            _ => Err(RefusedHead::new(target)),
        }
    }
}

/// The body byte count the head frames its request by, or nothing when the gate cannot frame it. An
/// absent count reads as no body, as in HTTP. A `Transfer-Encoding`, a count that is not one plain
/// decimal and two disagreeing counts are refused, because the count decides where the request ends
/// and where the bytes the gate must never write on begin.
fn framed_body(head: &[u8]) -> Option<usize> {
    let mut found: Option<usize> = None;
    for line in head.split(|&b| b == b'\n').skip(1) {
        let line = strip_cr(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let (name, rest) = line.split_at(colon);
        if name.eq_ignore_ascii_case(b"Transfer-Encoding") {
            // Chunked framing is the smuggling shape: the gate relays by byte count.
            return None;
        }
        if !name.eq_ignore_ascii_case(b"Content-Length") {
            continue;
        }
        let value = rest.strip_prefix(b":")?;
        let count = std::str::from_utf8(value.trim_ascii())
            .ok()?
            .parse::<usize>()
            .ok()?;
        if found.replace(count).is_some() {
            // Two `Content-Length` headers is a smuggling shape: refuse rather than pick one.
            return None;
        }
    }
    found.or(Some(0))
}

/// The line without the CR left on it by splitting the CRLF-framed head at LF.
fn strip_cr(line: &[u8]) -> &[u8] {
    match line.split_last() {
        Some((&b'\r', rest)) => rest,
        _ => line,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlEnd {
    GuestClosed,
    /// The bytes are refused unread. The gate parses no second request, because gvproxy hijacks a
    /// hijacking request however late it arrives.
    SpokePastRequest,
    /// Silence is the guest's normal posture while it waits for the answer, so it is not read as a
    /// close. The leg ends at the drain bound so the exchange finishes whichever peer went quiet.
    GuestSilent,
}

/// A running host-side egress gate: the accept loop on the gate socket plus one relay task per live
/// guest connection. Dropping the handle stops them all.
#[derive(Debug)]
#[must_use = "dropping the handle stops the gate and every live relay"]
pub struct EgressGate {
    /// Aborting the loop drops its [`JoinSet`], which aborts every live relay.
    accept: JoinHandle<()>,
    /// Unbinds a withdrawn box's forwards and terminates their connections
    /// ([`revoke_on_row_withdrawal`]).
    revoker: JoinHandle<()>,
}

impl EgressGate {
    /// Binds `gate_sock` and starts deciding every frame the guest's shuttle sends against `table`,
    /// relaying admitted ones to the switch on `switch_sock`. Must be called within a tokio
    /// runtime. A stale socket file from a previous run must be removed first, or the bind fails.
    ///
    /// The egress default's phase is [`UNREGISTERED_SOURCE_PHASE`]. A test that needs the other arm
    /// uses [`spawn_with_phase`](Self::spawn_with_phase).
    pub(crate) fn spawn(
        gate_sock: PathBuf,
        switch_sock: PathBuf,
        table: BoxTable,
        baseline: NodePlaneBaseline,
    ) -> io::Result<Self> {
        Self::spawn_with_phase(
            gate_sock,
            switch_sock,
            table,
            baseline,
            UNREGISTERED_SOURCE_PHASE,
        )
    }

    /// [`spawn`](Self::spawn) with the egress default's phase named, so a test can build the gate
    /// under [`UnregisteredSourcePhase::Announced`]. The phase decides the publish half only: the
    /// drop of an unregistered source's frame is unconditional ([`guest_frame`] reads no phase).
    pub(crate) fn spawn_with_phase(
        gate_sock: PathBuf,
        switch_sock: PathBuf,
        table: BoxTable,
        baseline: NodePlaneBaseline,
        phase: UnregisteredSourcePhase,
    ) -> io::Result<Self> {
        let listener = UnixListener::bind(&gate_sock)?;
        // The two postures are separate fields so a bundle's reader reads each off one line: the
        // unconditional frame-level drop of sources no row holds, and the egress default's phase,
        // which decides the publish half and a row with no egress section.
        tracing::info!(
            gate_socket = %gate_sock.display(),
            switch_socket = %switch_sock.display(),
            unregistered_sources = "dropped",
            undeclared_box_default = phase.as_str(),
            host_exposure_ports = %baseline.render_host_exposure(),
            "host-side egress gate listening",
        );
        // The network kernel takes the baseline once, before the gate accepts a connection, with no
        // registry lock held.
        table.adopt_node_baseline(&baseline);
        tracing::info!(
            baseline = %baseline.render(),
            node_addr = %Ipv4Addr::from(baseline.node_addr()),
            node_baseline_phase = baseline.phase().as_str(),
            "node-plane baseline set at the gate; each entry's addresses are pinned from the \
             node's own lookups",
        );
        // One limiter for the whole gate: a guest that reconnects must not
        // reset the rate window its drops are counted in.
        let limiter = Arc::new(DropLimiter::new());
        // One ledger for the whole gate: a publish and the teardown that retracts it arrive on
        // different connections.
        let forwards = Arc::new(PublishedForwards::new());
        // The node's mirrored binds go through this ledger too, so
        // the gate tracks their connections and admits the node's replies.
        table.attach_mirror_ledger(MirrorLedger {
            forwards: Arc::downgrade(&forwards),
            kernel: table.kernel_ports(),
            switch_sock: switch_sock.clone(),
            runtime: tokio::runtime::Handle::current(),
        });
        // Subscribed before the accept loop starts, so no row withdrawn while the gate serves
        // escapes the revoker. Each task has a span of its own that follows from this one, because
        // a held span would stop the supervisor's start phase from exporting
        // (`telemetry::vm_task`).
        let withdrawn = table.subscribe_row_withdrawals();
        let revoker = tokio::spawn(
            revoke_on_row_withdrawal(
                withdrawn,
                switch_sock.clone(),
                Arc::clone(&forwards),
                table.kernel_ports(),
            )
            .instrument(crate::telemetry::vm_task("net.gate.revoke")),
        );
        Ok(Self {
            revoker,
            accept: tokio::spawn(
                accept_loop(
                    listener,
                    switch_sock,
                    table,
                    baseline,
                    limiter,
                    forwards,
                    HANDSHAKE_TIMEOUT,
                    phase,
                )
                .instrument(crate::telemetry::vm_task("net.gate.accept")),
            ),
        })
    }
}

impl Drop for EgressGate {
    fn drop(&mut self) {
        self.accept.abort();
        self.revoker.abort();
    }
}

/// Lets a test drive the accept loop's failure handling without hitting a real fd limit.
trait GuestSource {
    fn accept(&mut self) -> impl Future<Output = io::Result<UnixStream>> + Send;
}

impl GuestSource for UnixListener {
    #[expect(
        clippy::manual_async_fn,
        reason = "an `async fn` in a trait returns a future that is not known `Send`, and this \
                  loop is spawned on the tokio runtime, which needs the Send"
    )]
    fn accept(&mut self) -> impl Future<Output = io::Result<UnixStream>> + Send {
        async { UnixListener::accept(self).await.map(|(guest, _)| guest) }
    }
}

/// What an accept failure means: a condition the host can ride out, or the listener's own end.
/// Treating every error as the latter would sever every box's egress over a condition that clears
/// on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptFailure {
    /// A per-attempt condition: the gate backs off and keeps accepting.
    RideOut,
    Fatal,
}

impl AcceptFailure {
    /// The ride-out set is the accept(2) errors that are per-attempt rather than per-listener.
    /// `std` leaves the fd-limit errors uncategorized, so they are read off the raw errno, and the
    /// kind check covers an error with no errno behind it. Everything else is fatal.
    fn of(error: &io::Error) -> Self {
        if matches!(
            error.raw_os_error(),
            Some(
                libc::EMFILE
                    | libc::ENFILE
                    | libc::ENOMEM
                    | libc::ENOBUFS
                    | libc::ECONNABORTED
                    | libc::EPROTO
            )
        ) || matches!(
            error.kind(),
            io::ErrorKind::OutOfMemory | io::ErrorKind::ConnectionAborted
        ) {
            return Self::RideOut;
        }
        Self::Fatal
    }
}

/// Accepts guest connections and gives each a relay task in a [`JoinSet`] this loop owns, so
/// aborting the loop aborts every relay. An accept failure is classified ([`AcceptFailure`]), and
/// live relays are counted against [`MAX_LIVE_RELAYS`]. `handshake_timeout` is a parameter only so
/// a test can shrink it.
#[expect(
    clippy::too_many_arguments,
    reason = "the source, the switch socket, the table, the baseline, the limiter, the \
              publish ledger, the bound and the phase are each a distinct input to every \
              relay the loop spawns; grouping them would name the bundle without naming \
              the members"
)]
async fn accept_loop<A: GuestSource>(
    mut source: A,
    switch_sock: PathBuf,
    table: BoxTable,
    baseline: NodePlaneBaseline,
    limiter: Arc<DropLimiter>,
    forwards: Arc<PublishedForwards>,
    handshake_timeout: Duration,
    phase: UnregisteredSourcePhase,
) {
    let mut relays = JoinSet::new();
    loop {
        let guest = match source.accept().await {
            Ok(guest) => guest,
            Err(error) => match AcceptFailure::of(&error) {
                AcceptFailure::RideOut => {
                    // Logged at the frame drops' cadence, so a sustained shortage is a line a
                    // minute and not ten a second.
                    if limiter.should_warn_at(None, ACCEPT_RETRY_RULE, Instant::now())
                        != WarnDecision::Silent
                    {
                        tracing::warn!(
                            %error,
                            rule_matched = ACCEPT_RETRY_RULE,
                            retry_backoff = ?ACCEPT_RETRY_BACKOFF,
                            "egress gate accept failed transiently; the gate is retrying",
                        );
                    }
                    tokio::time::sleep(ACCEPT_RETRY_BACKOFF).await;
                    continue;
                }
                AcceptFailure::Fatal => {
                    // A gate that cannot accept cannot be bypassed: the guest's connect fails and
                    // its relay reports no egress.
                    tracing::warn!(%error, "egress gate accept failed; the gate has stopped");
                    return;
                }
            },
        };
        // Reap finished relays so the bound below counts only live ones.
        while relays.try_join_next().is_some() {}
        if relays.len() >= MAX_LIVE_RELAYS {
            // Dropping the guest's end shows it a failed connection, not one that never answers.
            // Nothing is dialed into the switch.
            if limiter.should_warn_at(None, CONNECTION_CAP_RULE, Instant::now())
                != WarnDecision::Silent
            {
                tracing::warn!(
                    live = relays.len(),
                    max = MAX_LIVE_RELAYS,
                    rule_matched = CONNECTION_CAP_RULE,
                    "refused a guest connection past the egress gate's live-relay bound",
                );
            }
            continue;
        }
        // In the accept loop's span, as every minvmd task is: a JoinSet task
        // starts with no current span, and the relay's records (errors,
        // refusals, frame drops) would lose the `vm` they belong to.
        relays.spawn(
            serve_connection(
                guest,
                switch_sock.clone(),
                table.clone(),
                baseline.clone(),
                Arc::clone(&limiter),
                Arc::clone(&forwards),
                handshake_timeout,
                phase,
            )
            .in_current_span(),
        );
    }
}

/// Serves one guest connection: dials the switch, classifies the request head, forwards it only if
/// the gate relays what it asks for, then relays by what it asked. Frames go through the verdict. A
/// control request is read whole and written on only when the table admits it.
///
/// `handshake_timeout` bounds the handshake and, on a control connection, the body read, the wait
/// on a guest silent past its request and the drain of the answer. It is a parameter only so a test
/// can shrink it.
#[expect(
    clippy::too_many_arguments,
    reason = "the two sockets, the table, the baseline, the limiter, the publish ledger, \
              the drain bound and the phase are each a distinct input to what one \
              connection does; grouping them would name the bundle without naming the \
              members"
)]
async fn serve_connection(
    mut guest: UnixStream,
    switch_sock: PathBuf,
    table: BoxTable,
    baseline: NodePlaneBaseline,
    limiter: Arc<DropLimiter>,
    forwards: Arc<PublishedForwards>,
    handshake_timeout: Duration,
    phase: UnregisteredSourcePhase,
) {
    // The guest is the untrusted side, so a peer that connects and sends nothing, or never ends its
    // head, is refused within the bound and the switch connection the dial opened comes down.
    let handshake = async {
        // With no switch there is no egress, but the guest gets a closed connection rather than a
        // silent one.
        let mut switch = match UnixStream::connect(&switch_sock).await {
            Ok(switch) => switch,
            Err(error) => {
                tracing::warn!(
                    %error,
                    switch_socket = %switch_sock.display(),
                    "egress gate could not reach the switch; refusing the guest connection"
                );
                return Err(());
            }
        };
        let (head, carry) = match read_request_head(&mut guest).await {
            Ok(pair) => pair,
            Err(error) => {
                tracing::warn!(
                    %error,
                    "egress gate could not read the request head from the guest"
                );
                return Err(());
            }
        };
        // Classified before a byte of it is written on, so an unclassified target never reaches the
        // switch.
        let speak = match GuestSpeak::of_head(&head) {
            Ok(speak) => speak,
            Err(refused) => {
                refuse_head(&limiter, &refused);
                return Err(());
            }
        };
        // A frame stream's head is forwarded here: gvproxy hijacks on the head itself, so it is the
        // last guest byte to reach the switch undecided. A control request's head is never
        // forwarded. What is written on is the request rebuilt from what the gate decided
        // ([`canonical_control_request`]).
        if matches!(speak, GuestSpeak::Frames)
            && let Err(error) = switch.write_all(&head).await
        {
            tracing::warn!(%error, "egress gate could not forward the request head");
            return Err(());
        }
        Ok((switch, carry, speak))
    };
    let (switch, carry, speak) = match tokio::time::timeout(handshake_timeout, handshake).await {
        Ok(Ok(triple)) => triple,
        // Whichever step failed has already said why; the connection is
        // refused either way.
        Ok(Err(())) => return,
        Err(_) => {
            tracing::warn!(
                handshake_timeout = ?handshake_timeout,
                "egress gate handshake timed out; refusing the guest connection"
            );
            return;
        }
    };
    let (switch_rx, switch_tx) = switch.into_split();
    let (guest_rx, guest_tx) = guest.into_split();
    match speak {
        GuestSpeak::Frames => {
            relay_frames(
                Prefixed::new(carry, guest_rx),
                switch_tx,
                switch_rx,
                guest_tx,
                table,
                baseline,
                limiter,
                forwards,
            )
            .await;
        }
        GuestSpeak::Control { verb, body } => {
            relay_control(
                Prefixed::new(carry, guest_rx),
                switch_tx,
                switch_rx,
                guest_tx,
                verb,
                body,
                table,
                limiter,
                &forwards,
                &switch_sock,
                handshake_timeout,
                phase,
            )
            .await;
        }
    }
}

/// Refuses a first request head at the frame drops' cadence, since a guest can retry on a fresh
/// connection as cheaply as it sends a frame. Nothing of the head is written on.
fn refuse_head(limiter: &DropLimiter, refused: &RefusedHead) {
    if limiter.should_warn_at(None, UNDECLARED_VERB_RULE, Instant::now()) != WarnDecision::Silent {
        tracing::warn!(
            rule_matched = UNDECLARED_VERB_RULE,
            request_target = %refused.named(),
            "refused a request head the egress gate does not relay",
        );
    }
}

/// guest ↔ switch on an upgraded connection: egress goes through the frame verdict per source
/// address. Ingress is not decided here, because a box's ingress policy is the target's and is
/// enforced in the guest, but DNS replies the switch returns toward a box are read for
/// [`crate::net::dns_pins`] ([`relay_switch_frames_to_guest`]).
#[expect(
    clippy::too_many_arguments,
    reason = "the relay's full state in one place: both directions' halves, the \
              deciding table and the node-plane baseline set, the limiter and the publish \
              ledger — splitting it would hide one of them"
)]
async fn relay_frames(
    mut guest: Prefixed<OwnedReadHalf>,
    switch_tx: OwnedWriteHalf,
    switch_rx: OwnedReadHalf,
    guest_tx: OwnedWriteHalf,
    table: BoxTable,
    baseline: NodePlaneBaseline,
    limiter: Arc<DropLimiter>,
    forwards: Arc<PublishedForwards>,
) {
    // Two bounded frame queues, one per direction, keep both legs reading while their far ends
    // stall. A leg blocked on its peer would hold paths the whole VM shares (the vsock bridge's
    // proxy under its mutex, the switch's write lock). A full queue drops the frame under its
    // direction's rule.
    let (switch_queue, switch_drain) = mpsc::channel::<Vec<u8>>(SWITCH_QUEUE_FRAMES);
    let (guest_queue, guest_drain) = mpsc::channel::<Vec<u8>>(GUEST_QUEUE_FRAMES);
    // One writer task per direction owns that direction's write half. A failed write ends the
    // relay, so the select below races the writers with the readers.
    let mut switch_writer = tokio::spawn(drain_frames(switch_drain, switch_tx).in_current_span());
    let mut guest_writer = tokio::spawn(drain_frames(guest_drain, guest_tx).in_current_span());
    let mut ingress = tokio::spawn(
        relay_switch_frames_to_guest(
            switch_rx,
            guest_queue,
            table.clone(),
            Arc::clone(&limiter),
            Arc::clone(&forwards),
        )
        .in_current_span(),
    );
    // A relay aborted from outside never reaches the teardown below, and a dropped JoinHandle
    // detaches its task rather than ending it, so this guard aborts all three on drop.
    let _children = AbortOnDrop([
        ingress.abort_handle(),
        switch_writer.abort_handle(),
        guest_writer.abort_handle(),
    ]);
    // The rows the admitted frames' sources were attributed to, by box id, reported at the end so
    // the registry detaches the boxes this connection carried. Owned here so it outlives whichever
    // leg loses the race.
    let mut carried = crate::box_registry::RelayCarry::default();
    let end = {
        let egress = relay_frames_to_switch(
            &mut guest,
            &switch_queue,
            &table,
            &baseline,
            &limiter,
            &forwards,
            &mut carried,
        );
        tokio::pin!(egress);
        // The legs and writers race because neither can see another's end. The egress leg blocks on
        // an idle guest, so only the ingress leg can learn that the switch hung up this connection.
        // Without the race the relay task, the dial and the switch write half would stay open.
        tokio::select! {
            result = &mut egress => match result {
                Ok(()) => RelayEnd::GuestClosed,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    RelayEnd::GuestClosed
                }
                Err(error) => {
                    tracing::warn!(%error, "egress gate relay ended on an error");
                    RelayEnd::Failed
                }
            },
            result = &mut ingress => match result {
                // The guest's egress is down and nothing else tells it why, so say so.
                Ok(Ok(())) => {
                    tracing::warn!(
                        "the switch closed its side of the connection; the egress gate \
                         relay is down for it"
                    );
                    RelayEnd::SwitchClosed
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    RelayEnd::SwitchClosed
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "egress gate ingress leg ended on an error");
                    RelayEnd::Failed
                }
                Err(error) => {
                    tracing::warn!(%error, "egress gate ingress leg ended");
                    RelayEnd::Failed
                }
            },
            // A writer's clean exit means its queue closed, which happens only when the leg feeding
            // it ended, so that leg's own arm says the line. Re-awaiting the leg here is its first
            // completed poll. The switch writer cannot exit cleanly: the relay holds its queue's
            // sender for the egress leg. A writer's error is a failed write to the switch or guest.
            result = &mut switch_writer => {
                match result {
                    Ok(Ok(())) => {
                        unreachable!("the switch writer's queue cannot close while the relay lives")
                    }
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "{SWITCH_WRITER_FAILED}");
                    }
                    Err(error) => {
                        tracing::warn!(%error, "egress gate switch writer ended");
                    }
                }
                RelayEnd::SwitchWriter
            },
            result = &mut guest_writer => {
                match result {
                    Ok(Ok(())) => match (&mut ingress).await {
                        Ok(Ok(())) => tracing::warn!(
                            "the switch closed its side of the connection; the egress gate \
                             relay is down for it"
                        ),
                        Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {}
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "egress gate ingress leg ended on an error");
                        }
                        Err(error) => {
                            tracing::warn!(%error, "egress gate ingress leg ended");
                        }
                    },
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "{GUEST_WRITER_FAILED}");
                    }
                    Err(error) => {
                        tracing::warn!(%error, "egress gate guest writer ended");
                    }
                }
                RelayEnd::GuestWriter
            },
        }
    };
    // The relay is over, however it ended. The rows whose traffic this connection carried are
    // detached and withdrawn once their grace passes unless a relay carries them again. The guest
    // never reconnects a closed shuttle connection, so egress at those addresses is already down.
    // The same event retires the DNS pins and reply-flow records those boxes earned, so a
    // re-attachment starts fail-closed. The report runs after the select so the ingress leg's win
    // still files it. A control connection files no report, because the daemon opens one per
    // request and that churn is not box end.
    //
    // The leg that lost the race is awaited out before the retires, because abort only asks and a
    // running ingress leg could still pin a DNS reply or record a reply flow for a source the
    // retires already cleared. The writers go the same way. A clean close leaves the frames sent
    // before it owed to the far end, so that direction's writer, whose queue is closed by now, gets
    // [`RELAY_FLUSH_TIMEOUT`] to finish. Every other writer is aborted and its queued frames are
    // discarded, since what the legs observed when they queued them is cleared by the retires.
    if !ingress.is_finished() {
        ingress.abort();
        let _ = (&mut ingress).await;
    }
    drop(switch_queue);
    if end != RelayEnd::SwitchWriter {
        end_writer(
            &mut switch_writer,
            end == RelayEnd::GuestClosed,
            SWITCH_WRITER_FAILED,
        )
        .await;
    }
    if end != RelayEnd::GuestWriter {
        end_writer(
            &mut guest_writer,
            end == RelayEnd::SwitchClosed,
            GUEST_WRITER_FAILED,
        )
        .await;
    }
    table.report_withdrawals(carried.into_report());
}

/// One direction's writer: drains the frames its reader leg admitted to the peer, one whole framed
/// frame per write. The queue closing is the clean exit. Observation stays in the reader legs.
async fn drain_frames(
    mut queue: mpsc::Receiver<Vec<u8>>,
    mut peer: OwnedWriteHalf,
) -> io::Result<()> {
    while let Some(framed) = queue.recv().await {
        peer.write_all(&framed).await?;
    }
    Ok(())
}

const SWITCH_WRITER_FAILED: &str = "egress gate switch writer ended on an error";
const GUEST_WRITER_FAILED: &str = "egress gate guest writer ended on an error";

/// Ends one of a relay's writers at teardown. With `flush` the queue is closed and the writer gets
/// [`RELAY_FLUSH_TIMEOUT`] to write what it holds, otherwise or past the bound it is aborted. A
/// writer that already failed says so here under `failed`, because the leg feeding it can end the
/// relay on its own stand-in error first and the write's real error would go unsaid.
async fn end_writer(writer: &mut JoinHandle<io::Result<()>>, flush: bool, failed: &'static str) {
    let flushed = if flush {
        tokio::time::timeout(RELAY_FLUSH_TIMEOUT, &mut *writer)
            .await
            .ok()
    } else {
        None
    };
    let result = match flushed {
        Some(result) => result,
        None => {
            writer.abort();
            writer.await
        }
    };
    if let Ok(Err(error)) = result {
        tracing::warn!(%error, "{failed}");
    }
}

/// Aborts the tasks it holds when dropped, so a relay's child tasks end with its future even when
/// it is aborted from outside and skips its teardown.
struct AbortOnDrop([tokio::task::AbortHandle; 3]);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// One control request on a connection, decided before any of it is written on. The head was not
/// forwarded. The gate reads the `Content-Length` body ([`canonical_control_body`]), decides the
/// request against the host table, and writes an admitted request in one write as the gate rebuilt
/// it ([`canonical_control_request`]), never the guest's own bytes, so gvproxy decodes exactly what
/// was decided. A refused request writes nothing, so gvproxy never sees it and the connection comes
/// down. A body with no strict read is answered with an HTTP refusal, so the guest reads a refusal
/// and not a channel fault.
///
/// The daemon's own client speaks one request per connection, so the first guest byte past the body
/// is refused unread. gvproxy hijacks a hijacking request however late it arrives, and with no
/// second request read there is nothing for an upgrade to hide in.
///
/// The decision is [`decide_control_request`]'s and the application is this function's. The
/// interim's admission is the one publish whose reach no row bounds, so it is warned at the frame
/// drops' cadence.
///
/// The legs race because neither can see the other's end. The request leg blocks on an idle guest,
/// so only the response leg can learn that the switch hung up this connection, and it would
/// otherwise hold the relay task, the dial and both socket halves open.
///
/// The request leg's waits, the body read and the wait past it, are bounded by `drain_timeout`. A
/// guest that declares a body and withholds it is refused like one that closed mid-body instead of
/// holding a [`MAX_LIVE_RELAYS`] slot, and a guest waiting after its request does not hold the
/// relay on a switch that neither answers nor hangs up.
///
/// However the request leg ends, the answer is still owed. The switch side is half-closed so
/// gvproxy answers the request it was given, and the response is drained, bounded by
/// `drain_timeout`, before the relay comes off ([`finish_control`]).
#[expect(
    clippy::too_many_arguments,
    reason = "the four socket halves, the framed request, the table, the limiter, the \
              publish ledger and the drain bound are each a distinct input to one leg; \
              grouping them would name the bundle without naming the members"
)]
async fn relay_control(
    mut guest: Prefixed<OwnedReadHalf>,
    mut switch: OwnedWriteHalf,
    switch_rx: OwnedReadHalf,
    mut guest_tx: OwnedWriteHalf,
    verb: ControlVerb,
    body: usize,
    table: BoxTable,
    limiter: Arc<DropLimiter>,
    forwards: &Arc<PublishedForwards>,
    switch_sock: &std::path::Path,
    drain_timeout: Duration,
    phase: UnregisteredSourcePhase,
) {
    // The head framed the body by count, so it is read exactly. The read runs under `drain_timeout`
    // because a guest that declares a body and withholds it would hold the relay task, the dial,
    // both socket halves and a [`MAX_LIVE_RELAYS`] slot, and enough of those close the gate to
    // every later connection.
    let request =
        match tokio::time::timeout(drain_timeout, read_control_body(&mut guest, body)).await {
            Ok(Some(request)) => request,
            Ok(None) => {
                // The guest's side ended mid-body. Nothing was written on, so gvproxy holds no
                // request to answer and no drain is owed.
                return;
            }
            Err(_) => {
                // Withheld past the bound: refused as a mid-body close is, and said under the rule
                // for a head the gate cannot frame, at the frame drops' cadence.
                if limiter.should_warn_at(None, UNDECLARED_VERB_RULE, Instant::now())
                    != WarnDecision::Silent
                {
                    tracing::warn!(
                        rule_matched = UNDECLARED_VERB_RULE,
                        declared_body = body,
                        read_timeout = ?drain_timeout,
                        "a control body was withheld past the bound; \
                         the egress gate refused the request",
                    );
                }
                return;
            }
        };
    // The body is read strictly: the verb's own fields, once each, spelled exactly, in strict JSON.
    // gvproxy's Go decoder matches keys without regard to case and lets a repeated key's last value
    // win, so any other body could make gvproxy act on a value the decision never read. From here
    // `request` is the body rebuilt from the strict read, and it is what the switch is written.
    let Some(request) = canonical_control_body(verb, &request) else {
        refuse_request(
            &limiter,
            &RefusedRequest {
                rule: MALFORMED_PUBLISH_RULE,
                addr: None,
                what: None,
                reason: "the body is not exactly the JSON shape the daemon's own client \
                         sends: an unknown, repeated or case-variant key, a missing \
                         field, or not strict JSON"
                    .to_string(),
            },
        );
        answer_unrelayed(
            &mut guest,
            &mut guest_tx,
            &malformed_body_answer(),
            drain_timeout,
        )
        .await;
        return;
    };
    // One round of the guest daemon's loopback range probe is decided by the probe's own bounds,
    // never by a row ([`range_probe_listener`]). The guest is untrusted, so a round binds only at a
    // range address no box holds, one round at a time, for no longer than [`RANGE_PROBE_HOLD`]. An
    // expose at a held address is answered as held and never relayed, a second outstanding round is
    // refused, and a release names only the outstanding round. A round's relay takes no ledger
    // note.
    //
    // A request naming a listener a round can bind takes the probe turn, so its classification,
    // ledger note and write are one step against every other such request and the gate's own
    // release of a round.
    let _probe_turn = if names_probe_listener(verb, &request) {
        Some(forwards.probe_turn.lock().await)
    } else {
        None
    };
    let mut probe_round = None;
    let mut probe_spoken = None;
    let probe = range_probe_listener(verb, &request);
    let decision = match probe {
        Some(listener) if !range_address_held(&table, forwards, listener.0) => {
            probe_spoken = Some(canonical_probe_request(verb, listener));
            if verb == ControlVerb::Expose {
                match forwards.begin_probe(listener) {
                    Ok(generation) => {
                        tokio::spawn(
                            release_probe_after_hold(
                                switch_sock.to_path_buf(),
                                Arc::downgrade(forwards),
                                generation,
                            )
                            .in_current_span(),
                        );
                        probe_round = Some(generation);
                    }
                    Err(held) => {
                        refuse_request(
                            &limiter,
                            &RefusedRequest {
                                rule: RANGE_PROBE_RULE,
                                addr: Some(listener.0),
                                what: Some(format!("port {}", listener.1)),
                                reason: format!(
                                    "another loopback range probe round is still bound at {}",
                                    forward_revoke::listener_local(held.0, held.1)
                                ),
                            },
                        );
                        answer_unrelayed(
                            &mut guest,
                            &mut guest_tx,
                            &probe_refused_answer(),
                            drain_timeout,
                        )
                        .await;
                        return;
                    }
                }
            } else {
                match forwards.outstanding_probe() {
                    Some((held, generation)) if held == listener => probe_round = Some(generation),
                    // No round is bound at this listener, so the release is answered as the switch
                    // answers one that stood, and never relayed.
                    _ => {
                        answer_unrelayed(
                            &mut guest,
                            &mut guest_tx,
                            forward_revoke::bound_answer(),
                            drain_timeout,
                        )
                        .await;
                        return;
                    }
                }
            }
            tracing::debug!(?verb, "relaying a loopback range probe round");
            None
        }
        Some(_) if verb == ControlVerb::Expose => {
            // A box holds the address. Answered as the switch answers a held listener, which the
            // walk counts as present, and never relayed.
            answer_unrelayed(
                &mut guest,
                &mut guest_tx,
                &forward_revoke::held_answer(),
                drain_timeout,
            )
            .await;
            return;
        }
        _ => match decide_control_request(verb, &request, &table, phase, forwards) {
            Ok(decision) => Some(decision),
            Err(refused) => {
                // Refused at the frame drops' cadence. Nothing was written on, so gvproxy never saw
                // the request.
                refuse_request(&limiter, &refused);
                return;
            }
        },
    };
    // A publish's ends go to the ledger before the request is written on: the listener it is
    // applied at, for a later retraction's attribution and its unbind at the box's end, the inside
    // port its forward dials, for the reply-flow recording's bound
    // ([`PublishedForwards::inside_published`]), and the protocol, because the records the inside
    // port earns are keyed by it. A body whose remote does not parse is left unnoted, which records
    // nothing: fail closed.
    //
    // Noting first lets a full ledger refuse the publish ([`PUBLISH_LEDGER_FULL_RULE`]), since a
    // forward the ledger cannot hold could never be unbound at its box's end. A failed write takes
    // its note back out, and so does a publish the switch answers outside 2xx, because a note
    // nothing releases would count against the bound for the gate's lifetime.
    //
    // A publish for a listener the ledger attributes to another box's address is not written on
    // ([`LISTENER_HELD_RULE`]): the switch would bind it, attributed to nobody, in the step between
    // the holder's unbind and the ledger's update. The guest is answered as the switch answers a
    // held listener. When the publish is a port its row declared, the gate keeps it as that row's
    // waiting forward and binds it once the holder's row is withdrawn ([`unbind_pass`]).
    //
    // A forward the gate bound that way is published again by the box's daemon at its next attach.
    // That publish is not written on either: the switch refuses a second expose of a listener it
    // holds, and the daemon fails the attach on any refused bind. The gate answers it as bound.
    let noted = match (verb, forward_listener(verb, &request), &decision) {
        (ControlVerb::Expose, Some(listener), Some(decision)) => {
            match (published_inside(&request), published_protocol(&request)) {
                (Some(inside), Some(proto)) => {
                    let addr = decision.request.switch_addr();
                    let admitted = forwards.admit_publish(
                        listener,
                        addr,
                        inside,
                        proto,
                        decision.applied,
                        declaring_box(&table, decision.applied, addr, listener.1),
                    );
                    let held = |reason: String| RefusedRequest {
                        rule: LISTENER_HELD_RULE,
                        addr: Some(addr),
                        what: Some(format!("port {}", listener.1)),
                        reason,
                    };
                    match admitted {
                        Ok(Admitted::Noted) => Some(listener),
                        Ok(Admitted::Held) => None,
                        Ok(Admitted::Bound) => {
                            tracing::info!(
                                switch_addr = %Ipv4Addr::from(addr),
                                local = %forward_revoke::listener_local(listener.0, listener.1),
                                "the host already bound this forward for the box when the \
                                 listener's holder ended; the egress gate answered the \
                                 publish as bound without relaying it"
                            );
                            answer_unrelayed(
                                &mut guest,
                                &mut guest_tx,
                                forward_revoke::bound_answer(),
                                drain_timeout,
                            )
                            .await;
                            return;
                        }
                        Ok(Admitted::Waiting) => {
                            refuse_request(
                                &limiter,
                                &held(
                                    "another box holds this listener; the declared forward \
                                     waits, and the host binds it when the holder's row is \
                                     withdrawn"
                                        .to_string(),
                                ),
                            );
                            answer_unrelayed(
                                &mut guest,
                                &mut guest_tx,
                                &forward_revoke::held_answer(),
                                drain_timeout,
                            )
                            .await;
                            return;
                        }
                        Ok(Admitted::HeldElsewhere) => {
                            refuse_request(
                                &limiter,
                                &held("another box holds this listener".to_string()),
                            );
                            answer_unrelayed(
                                &mut guest,
                                &mut guest_tx,
                                &forward_revoke::held_answer(),
                                drain_timeout,
                            )
                            .await;
                            return;
                        }
                        Err(full) => {
                            refuse_request(
                                &limiter,
                                &RefusedRequest {
                                    rule: PUBLISH_LEDGER_FULL_RULE,
                                    addr: Some(addr),
                                    what: Some(format!("port {}", listener.1)),
                                    reason: full.to_string(),
                                },
                            );
                            return;
                        }
                    }
                }
                _ => None,
            }
        }
        _ => None,
    };
    // Written in one write, rebuilt from what the gate decided ([`canonical_control_request`]), so
    // gvproxy sees exactly the request the table admitted. A probe round is rebuilt from the
    // listener it checked.
    let spoken = probe_spoken.unwrap_or_else(|| canonical_control_request(verb, &request));
    if let Err(error) = switch.write_all(&spoken).await {
        tracing::warn!(%error, "egress gate could not forward an admitted control request");
        if let Some(listener) = noted {
            let _unpublished = forwards.note_retracted(listener);
        }
        return;
    }
    if let Some(decision) = &decision
        && decision.applied == Applied::Interim
    {
        // The one publish whose reach no row bounds, which the host must be able to see.
        warn_interim_publish(&limiter, decision);
        // The lease it named is one the guest daemon vouched for while no row held it: the fact the
        // live-lease drop line reads ([`PublishedForwards::lease_live_at`]).
        forwards.note_vouched(decision.request.switch_addr());
    }
    // An applied retraction's listener leaves the publish ledger. The note is taken after the
    // write, since an undelivered retraction withdrew nothing, and read back because its
    // attribution names the box whose records the publication earned.
    if let (ControlVerb::Unexpose, Some(listener)) = (verb, forward_listener(verb, &request)) {
        // The retraction takes the publication's records with it, since the records a publish's
        // inside port earned are admissions of that publish. Records at the box's other published
        // ports stand. The attribution and protocol come from the ledger, not the retraction's own
        // spelling, which could name a protocol the publish did not. The records are keyed by
        // protocol and inside port, not listener, so while another applied publish dials the same
        // port in the same protocol they stay.
        if let Some((addr, inside, proto)) = forwards.note_retracted(listener)
            && !forwards.still_published(addr, inside, proto)
        {
            end_reply_records(&table.kernel_ports(), addr, proto, inside);
        }
    }
    let answered = Arc::new(OnceLock::new());
    let mut response = tokio::spawn(
        copy_switch_to_guest(switch_rx, guest_tx, Arc::clone(&answered)).in_current_span(),
    );
    // The legs race, as the frame relay's do: only the response leg can see the switch close under
    // an idle guest. On its end the relay comes off at once, because the answer the request leg
    // waits on is not coming.
    let end = tokio::select! {
        result = &mut response => {
            match result {
                // The line a bundle's log tail carries for a control connection the host closed
                // under an idle guest.
                Ok(Ok(())) => {
                    tracing::warn!(
                        "the switch closed its side of the control connection; \
                         the egress gate relay is down for it"
                    );
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "egress gate control response leg ended on an error");
                }
                Err(error) => {
                    tracing::warn!(%error, "egress gate control response leg ended");
                }
            }
            None
        }
        end = control_request_probe(&mut guest, drain_timeout) => Some(end),
    };
    match end {
        None => {}
        // A close, or silence for the whole bound (the guest's normal posture while it waits),
        // leaves the request leg done. The answer is still owed: the switch side is half-closed so
        // gvproxy answers, and the drain is bounded.
        Some(ControlEnd::GuestClosed | ControlEnd::GuestSilent) => {
            finish_control(&mut response, &mut switch, drain_timeout).await;
        }
        Some(ControlEnd::SpokePastRequest) => {
            // Refused at the frame drops' cadence.
            if limiter.should_warn_at(None, CONTROL_UPGRADE_RULE, Instant::now())
                != WarnDecision::Silent
            {
                tracing::warn!(
                    rule_matched = CONTROL_UPGRADE_RULE,
                    "a control connection was spoken past its one request; \
                     the egress gate tore it down",
                );
            }
            // The answer to the request that was relayed is still drained, not dropped mid-flight.
            finish_control(&mut response, &mut switch, drain_timeout).await;
        }
    }
    // A publish the switch refused bound nothing: its note comes back out,
    // with any records it opened. A publish left unanswered keeps its note,
    // since the switch may have bound it, and the box's end unbinds it; an
    // unexpose of a forward that is not bound counts as done there.
    if let (Some(listener), Some(&status)) = (noted, answered.get())
        && !(200..300).contains(&status)
        && let Some((addr, inside, proto)) = forwards.note_retracted(listener)
    {
        tracing::info!(
            status,
            switch_addr = %Ipv4Addr::from(addr),
            local = %forward_revoke::listener_local(listener.0, listener.1),
            "the switch refused a publish; the egress gate's ledger released its note"
        );
        if !forwards.still_published(addr, inside, proto) {
            end_reply_records(&table.kernel_ports(), addr, proto, inside);
        }
    }
    // A probe round's expose the switch refused bound nothing, and a release
    // the switch answered stood: either way the round is over. A round left
    // unanswered stays accounted, and its hold releases it.
    if let (Some(generation), Some(&status)) = (probe_round, answered.get())
        && (200..300).contains(&status) == (verb == ControlVerb::Unexpose)
    {
        forwards.end_probe(generation);
    }
}

/// The box whose row declared `port` at `addr`, when a row applied the publish. A declared port's
/// publish is kept waiting on a held listener ([`PublishedForwards::admit_publish`]). A
/// runtime-published port is not, since its forward comes and goes with a listener inside the box
/// and the box's watcher retries it.
fn declaring_box(table: &BoxTable, applied: Applied, addr: [u8; 4], port: u16) -> Option<BoxId> {
    if applied != Applied::Row {
        return None;
    }
    let row = table.by_source(addr)?;
    row.admitted_ports().contains(&port).then(|| row.box_id())
}

/// Answers a publish the gate did not relay with `answer`, then waits for the guest to close,
/// bounded by `drain_timeout`. The answer is the one the switch gives an expose of a held listener
/// ([`forward_revoke::held_answer`]) or of a forward the gate already bound
/// ([`forward_revoke::bound_answer`]). The gate does not close first: the daemon's client closes
/// from its side, and a close from here can drop the answer in flight.
async fn answer_unrelayed(
    guest: &mut Prefixed<OwnedReadHalf>,
    guest_tx: &mut OwnedWriteHalf,
    answer: &[u8],
    drain_timeout: Duration,
) {
    if let Err(error) = guest_tx.write_all(answer).await {
        tracing::warn!(%error, "egress gate could not answer a publish it did not relay");
        return;
    }
    let _end = control_request_probe(guest, drain_timeout).await;
}

/// Ends a control connection whose request leg finished: half-close the switch side so gvproxy
/// answers the one request, then drain the answer to the guest, bounded by `drain_timeout`, so the
/// gate does not outlive the connection on a switch that will neither answer nor die.
async fn finish_control(
    response: &mut JoinHandle<io::Result<()>>,
    switch: &mut OwnedWriteHalf,
    drain_timeout: Duration,
) {
    if let Err(error) = switch.shutdown().await {
        tracing::warn!(
            %error,
            "egress gate could not close the switch's side of a control connection"
        );
    }
    match tokio::time::timeout(drain_timeout, &mut *response).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => {
            tracing::warn!(%error, "egress gate control response leg ended on an error");
        }
        Ok(Err(error)) => {
            tracing::warn!(%error, "egress gate control response leg ended");
        }
        Err(_) => {
            // The switch said nothing for the whole bound: stop waiting so the relay comes down
            // now.
            response.abort();
            tracing::warn!(
                drain_timeout = ?drain_timeout,
                "gvproxy did not answer a control request within the bound; \
                 the egress gate relay is down for it"
            );
        }
    }
}

/// Reads exactly `body` bytes, the head's `Content-Length`. `None` when the guest closes or errors
/// mid-body: nothing is written on and no answer is owed. No read takes a byte past the body,
/// because the first byte after it is not the gate's to read here. The count was bounded at the
/// head ([`MAX_CONTROL_BODY`]).
#[expect(
    clippy::indexing_slicing,
    reason = "each `chunk[..want]` / `chunk[..n]` is bounded by `want` and the read's own `n`"
)]
async fn read_control_body(guest: &mut Prefixed<OwnedReadHalf>, body: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(body);
    let mut chunk = vec![0u8; CONTROL_READ];
    while bytes.len() < body {
        let want = (body - bytes.len()).min(chunk.len());
        match guest.read(&mut chunk[..want]).await {
            Ok(0) => return None,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            Err(error) => {
                tracing::warn!(%error, "egress gate control leg ended on an error");
                return None;
            }
        }
    }
    Some(bytes)
}

/// The one-byte probe the request leg ends on. The next byte after the request, whatever it says,
/// ends the leg as spoken-past and is never written on ([`ControlEnd::SpokePastRequest`]), and a
/// close ends it as done. It is bounded by the drain bound because the guest's silence past its
/// request is normal, and an unbounded wait would hold the relay on a switch that neither answers
/// nor closes. Past the bound the leg ends ([`ControlEnd::GuestSilent`]).
async fn control_request_probe(
    guest: &mut Prefixed<OwnedReadHalf>,
    drain_timeout: Duration,
) -> ControlEnd {
    let mut probe = [0u8; 1];
    match tokio::time::timeout(drain_timeout, guest.read(&mut probe)).await {
        Ok(Ok(0)) => ControlEnd::GuestClosed,
        Ok(Ok(_)) => ControlEnd::SpokePastRequest,
        Ok(Err(error)) => {
            tracing::warn!(%error, "egress gate control leg ended on an error");
            ControlEnd::GuestClosed
        }
        Err(_) => ControlEnd::GuestSilent,
    }
}

/// A control request the gate refused, as its warn line names it. `addr` is the switch address
/// published at or retracted at, `None` only when the body never parsed far enough to name one.
/// `what` is the port or name the refusal is about. Built by [`decide_control_request`], rendered
/// by [`refuse_request`].
struct RefusedRequest {
    rule: &'static str,
    addr: Option<[u8; 4]>,
    what: Option<String>,
    reason: String,
}

/// An admitted request: what admitted it, the request summary and the name dictionary its line is
/// rendered from.
struct ControlDecision {
    applied: Applied,
    request: SwitchRequest,
    dictionary: Vec<String>,
}

/// The ledger of applied publishes: each listener with the switch address it was applied at and the
/// inside port its forward dials.
///
/// An unexpose names only its loopback listener, so the gate attributes a retraction to the address
/// the publish was applied at. A retraction for a listener no applied publish names is keyed at the
/// unspecified address, which no row holds, and refused, so a guest cannot retract a publication
/// the gate never admitted by naming a port some row declares.
///
/// The inside port is the port every client's dial toward the box arrives at, never the external
/// port the registration carried ([`BoxRecord`]'s `admitted_ports`). The reply-flow recording is
/// bounded by it: only a frame delivered at a port one of the box's applied publishes dials opens a
/// record.
///
/// The ledger is shared by the gate's connections, because a publish and its teardown arrive on
/// different ones. The lock is held only across a lookup or an update, never across an await.
///
/// Row-held publishes are bounded at [`PUBLISHED_FORWARDS_TRACKED`]. At the bound a new one is
/// refused ([`PUBLISH_LEDGER_FULL_RULE`]) and no old attribution is evicted, because an evicted
/// entry would be a forward still bound on the host that its box's end could never unbind. The
/// interim's publishes ([`Applied::Interim`]) are counted apart against
/// [`INTERIM_PUBLISHES_TRACKED`] and the oldest is evicted at that bound. No row's withdrawal names
/// their address, and counting them with the row-held ones would let them refuse every box's
/// publish until restart.
///
/// Waiting forwards ([`WaitingForward`]) are declared-port publishes for a listener attributed to
/// another box's address. They are never relayed. When the holder's row is withdrawn the gate gives
/// the listener to the waiting forward and binds it ([`unbind_pass`]). One forward waits per
/// listener: the guest's registry elects which box takes a shared port, so a later publish from
/// another row replaces the one waiting. A waiting forward goes with its own row's withdrawal and
/// is bounded at [`PUBLISHED_FORWARDS_TRACKED`]. A forward is filed as waiting only by its own
/// box's publish, because a row carries neither the inside port nor the protocol.
///
/// A forward the gate's own expose bound is marked handed over ([`Self::settle_claim`]), so its
/// box's next publish of it is answered as bound ([`Admitted::Bound`]) and not relayed. A waiting
/// forward whose listener is attributed to its own address had its expose go unanswered
/// ([`Self::keep_unanswered_claim`]): the attribution stays for the row's withdrawal to unbind and
/// the waiting record stays for the expose to be retried.
#[derive(Debug, Default)]
struct PublishedForwards {
    applied: Mutex<Vec<AppliedPublish>>,
    /// The declared forwards waiting on a listener another box holds, at
    /// most one per listener and address. Locked only while `applied` is,
    /// so a listener's attribution and its waiting forwards change in one
    /// step.
    waiting: Mutex<Vec<WaitingForward>>,
    /// The listeners a waiting forward was just given and the gate's own
    /// expose is still in flight for ([`Self::claim_waiting`]). Locked only
    /// while `applied` is.
    claiming: Mutex<Vec<Listener>>,
    /// The listeners whose standing attribution the gate's own expose bound
    /// ([`Self::settle_claim`]). A listener leaves with its attribution, so
    /// the set holds no more than the row-held side of `applied` does.
    /// Locked only while `applied` is.
    handed: Mutex<Vec<Listener>>,
    /// The rowless addresses an applied switch request named as the box's
    /// own — a port publish, a zone name, a retraction alike — oldest first,
    /// bounded at [`LEASES_VOUCHED_TRACKED`]. Each is a lease the guest
    /// daemon vouched for while no row held it ([`Self::lease_live_at`]).
    vouched: Mutex<Vec<[u8; 4]>>,
    /// The TCP connections the applied publishes' forwards carry, with the state a reset for each
    /// is built from ([`revoke_box_forwards`]).
    flows: ForwardedFlows,
    /// The guest daemon's outstanding loopback range probe round, if any:
    /// at most one at a time per gate, from its admitted expose
    /// until its unexpose stands ([`Self::begin_probe`]).
    probe: Mutex<ProbeSlot>,
    /// The turn every control request naming a listener a probe round can
    /// bind takes, from its classification through the switch's answer, and
    /// the turn the gate's own release of a round takes
    /// ([`names_probe_listener`]). One at a time, a probe's release can never
    /// be decided against a ledger an ordinary publish of the same listener
    /// is still changing, nor unbind a forward that publish bound.
    probe_turn: tokio::sync::Mutex<()>,
}

/// The gate's account of the range probe ([`PublishedForwards::probe`]).
#[derive(Debug, Default)]
struct ProbeSlot {
    /// The round bound or binding now, with the generation it was admitted
    /// under.
    outstanding: Option<(Listener, u64)>,
    /// The next round's generation, so a release meant for an ended round
    /// never ends a later one.
    next: u64,
}

/// A forwarder listener: its loopback address and port.
type Listener = ([u8; 4], u16);

/// One applied publish in the ledger: its listener, the address it was
/// applied at, the inside port its forward dials, the protocol it named, and
/// whether a row or the interim applied it.
type AppliedPublish = (Listener, [u8; 4], u16, u8, Applied);

/// A declared forward waiting on a listener another box holds: the listener,
/// the waiting row's switch address, the inside port and the protocol — all
/// from the guest's own publish — and the id of the box whose row declared
/// the port, which orders the forwards waiting on one listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WaitingForward {
    listener: Listener,
    addr: [u8; 4],
    inside: u16,
    proto: u8,
    box_id: BoxId,
}

/// What the ledger made of a publish the decision admitted
/// ([`PublishedForwards::admit_publish`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admitted {
    /// Noted as applied: the request is relayed.
    Noted,
    /// The listener is already attributed to the publish's own address:
    /// nothing new is noted, and the request is relayed.
    Held,
    /// The gate's own expose already bound this very forward for the
    /// publish's own address: nothing new is noted, the request is not
    /// relayed, and the guest is answered as bound.
    Bound,
    /// Another address holds the listener and the publish is a declared
    /// port's: kept as its row's waiting forward, not relayed.
    Waiting,
    /// Another address holds the listener and the publish is not a declared
    /// port's: not relayed, and nothing is kept.
    HeldElsewhere,
}

/// How many row-held publishes' attributions the ledger keeps. A row-held
/// publish past the bound is refused ([`LedgerFull`]).
const PUBLISHED_FORWARDS_TRACKED: usize = 1024;

/// How many of the interim's publishes' attributions the ledger keeps, apart
/// from the row-held ones. Past the bound the oldest interim one is evicted.
const INTERIM_PUBLISHES_TRACKED: usize = 1024;

/// A publish refused because the ledger holds [`PUBLISHED_FORWARDS_TRACKED`]
/// forwards already: the gate could not unbind one more at its box's end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the egress gate's publish ledger holds {PUBLISHED_FORWARDS_TRACKED} forwards, its bound; \
     a forward the ledger cannot hold could never be unbound at its box's end"
)]
struct LedgerFull;

/// The waits between a withdrawn box's unbind attempts. The list's length bounds the retries. Past
/// the last, forwards still bound are left bound and said so, and their addresses stay held against
/// reuse for the gate's lifetime.
static UNBIND_RETRY_BACKOFF: [Duration; 5] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// How many vouched rowless leases the ledger keeps.
const LEASES_VOUCHED_TRACKED: usize = 1024;

impl PublishedForwards {
    fn new() -> Self {
        Self {
            applied: Mutex::new(Vec::new()),
            waiting: Mutex::new(Vec::new()),
            claiming: Mutex::new(Vec::new()),
            handed: Mutex::new(Vec::new()),
            vouched: Mutex::new(Vec::new()),
            flows: ForwardedFlows::default(),
            probe: Mutex::new(ProbeSlot::default()),
            probe_turn: tokio::sync::Mutex::new(()),
        }
    }

    /// Admits one range probe round at `listener`, returning its generation, or the listener of the
    /// round still outstanding. At most one round is bound at a time.
    fn begin_probe(&self, listener: Listener) -> Result<u64, Listener> {
        let mut slot = self.lock_probe();
        if let Some((held, _)) = slot.outstanding {
            return Err(held);
        }
        slot.next += 1;
        let generation = slot.next;
        slot.outstanding = Some((listener, generation));
        Ok(generation)
    }

    fn outstanding_probe(&self) -> Option<(Listener, u64)> {
        self.lock_probe().outstanding
    }

    fn probe_listener(&self, generation: u64) -> Option<Listener> {
        self.lock_probe()
            .outstanding
            .filter(|(_, held)| *held == generation)
            .map(|(listener, _)| listener)
    }

    /// Ends round `generation`: its expose bound nothing, or its unexpose
    /// stood. A later round is left alone.
    fn end_probe(&self, generation: u64) {
        let mut slot = self.lock_probe();
        if slot.outstanding.is_some_and(|(_, held)| held == generation) {
            slot.outstanding = None;
        }
    }

    /// Whether an applied or waiting publish's listener is bound at the
    /// loopback address `addr`.
    fn holds_loopback_address(&self, addr: [u8; 4]) -> bool {
        let applied = self.lock();
        applied
            .iter()
            .any(|(listener, _, _, _, _)| listener.0 == addr)
            || self
                .lock_waiting()
                .iter()
                .any(|waiting| waiting.listener.0 == addr)
    }

    fn lock_probe(&self) -> MutexGuard<'_, ProbeSlot> {
        self.probe.lock().expect(
            "the probe slot's lock is held only across a lookup or an update, never \
             across a panic",
        )
    }

    /// Every applied publish at the box address `addr`: what the box's end
    /// unbinds ([`revoke_box_forwards`]). Each stays in the ledger until its
    /// unbind succeeds, so a forward whose unexpose failed is still the
    /// gate's to retry, and still attributed.
    fn published_at(&self, addr: [u8; 4]) -> Vec<(Listener, u16, u8)> {
        self.lock()
            .iter()
            .filter(|(_, at, _, _, _)| *at == addr)
            .map(|(listener, _, inside, proto, _)| (*listener, *inside, *proto))
            .collect()
    }

    /// Drops the attribution of `listener` when it is still the one applied at `addr`, returning
    /// whether it was. In the same step, when a declared forward waits on `listener`, the one to
    /// bind is noted as applied at its own row's address and handed back for the caller to expose
    /// ([`Self::claim_waiting`]). So no publish for the listener is decided while it is free at the
    /// switch and held by nobody here.
    fn hand_over_at(
        &self,
        listener: Listener,
        addr: [u8; 4],
    ) -> (bool, Result<Option<WaitingForward>, LedgerFull>) {
        let mut applied = self.lock();
        let Some(at) = applied
            .iter()
            .position(|(held, at, _, _, _)| *held == listener && *at == addr)
        else {
            return (false, Ok(None));
        };
        applied.remove(at);
        self.lock_handed().retain(|handed| *handed != listener);
        (true, self.claim_in(&mut applied, listener))
    }

    /// Gives a listener nobody holds to the declared forward waiting on it: noted as applied by its
    /// row and handed back for the caller to expose. Of a forward waiting beside one whose own
    /// claim the switch refused, the one published last is taken, the guest's latest choice of
    /// holder. `None` when the listener is held or nothing waits. A listener held by a waiting
    /// forward whose expose went unanswered ([`Self::keep_unanswered_claim`]) is claimed again by
    /// that forward with its attribution unchanged, so the retry repeats the expose.
    ///
    /// The claim is in flight until the expose is answered ([`Self::settle_claim`],
    /// [`Self::release_claim`], [`Self::keep_unanswered_claim`]). Meanwhile the waiting record
    /// stays and the claiming row's withdrawal leaves the listener alone
    /// ([`Self::claim_in_flight`]), because an unbind sent beside the expose could reach the switch
    /// on either side of it.
    ///
    /// Fails with [`LedgerFull`] when a forward waits on the free listener and the row-held side is
    /// at its bound. It stays waiting and the hand-over is owed a retry.
    fn claim_waiting(&self, listener: Listener) -> Result<Option<WaitingForward>, LedgerFull> {
        let mut applied = self.lock();
        self.claim_in(&mut applied, listener)
    }

    fn claim_in(
        &self,
        applied: &mut Vec<AppliedPublish>,
        listener: Listener,
    ) -> Result<Option<WaitingForward>, LedgerFull> {
        if let Some((_, holder, _, _, _)) = applied.iter().find(|entry| entry.0 == listener) {
            if self.lock_claiming().contains(&listener) {
                return Ok(None);
            }
            let unanswered = self
                .lock_waiting()
                .iter()
                .find(|forward| forward.listener == listener && forward.addr == *holder)
                .copied();
            if unanswered.is_some() {
                self.lock_claiming().push(listener);
            }
            return Ok(unanswered);
        }
        let Some(next) = self
            .lock_waiting()
            .iter()
            .rfind(|forward| forward.listener == listener)
            .copied()
        else {
            return Ok(None);
        };
        let row_held = applied
            .iter()
            .filter(|entry| entry.4 == Applied::Row)
            .count();
        if row_held >= PUBLISHED_FORWARDS_TRACKED {
            tracing::warn!(
                switch_addr = %Ipv4Addr::from(next.addr),
                box_id = %BoxIdText(&next.box_id),
                local = %forward_revoke::listener_local(listener.0, listener.1),
                "the egress gate's publish ledger is at its bound; a waiting declared \
                 forward stays waiting",
            );
            return Err(LedgerFull);
        }
        applied.push((listener, next.addr, next.inside, next.proto, Applied::Row));
        self.lock_claiming().push(listener);
        Ok(Some(next))
    }

    fn claim_in_flight(&self, listener: Listener) -> bool {
        let _applied = self.lock();
        self.lock_claiming().contains(&listener)
    }

    /// The expose of a claimed waiting forward was answered as bound: the
    /// claim is settled, its waiting record goes, and the listener is
    /// marked as handed over, so its box's own publish of the forward is
    /// answered as bound ([`Admitted::Bound`]).
    fn settle_claim(&self, forward: &WaitingForward) {
        let _applied = self.lock();
        self.lock_claiming()
            .retain(|listener| *listener != forward.listener);
        let mut handed = self.lock_handed();
        if !handed.contains(&forward.listener) {
            handed.push(forward.listener);
        }
        drop(handed);
        self.lock_waiting().retain(|waiting| {
            !(waiting.listener == forward.listener && waiting.addr == forward.addr)
        });
    }

    /// The expose of a claimed waiting forward went unanswered: the switch may have bound it. The
    /// claim is no longer in flight and its attribution stays, so the waiting row's withdrawal
    /// unbinds the listener and no other box's publish for it is relayed. The waiting record stays
    /// for the retry ([`Self::claim_waiting`]) unless its row was withdrawn.
    fn keep_unanswered_claim(&self, forward: &WaitingForward) {
        let _applied = self.lock();
        self.lock_claiming()
            .retain(|listener| *listener != forward.listener);
    }

    /// The switch refused the expose of a claimed waiting forward: the
    /// attribution the claim noted is taken back out, and the forward keeps
    /// waiting unless its row was withdrawn meanwhile. Returns whether the
    /// attribution was there to drop.
    fn release_claim(&self, forward: &WaitingForward) -> bool {
        let mut applied = self.lock();
        self.lock_claiming()
            .retain(|listener| *listener != forward.listener);
        let Some(at) = applied
            .iter()
            .position(|(held, at, _, _, _)| *held == forward.listener && *at == forward.addr)
        else {
            return false;
        };
        applied.remove(at);
        self.lock_handed()
            .retain(|handed| *handed != forward.listener);
        true
    }

    /// Drops every forward waiting at the box address `addr`: its row was
    /// withdrawn, so nothing is bound for it later.
    fn drop_waiting_at(&self, addr: [u8; 4]) {
        let _applied = self.lock();
        self.lock_waiting().retain(|waiting| waiting.addr != addr);
    }

    /// Decides what an admitted publish becomes, in one step with the listener's attribution. Noted
    /// as applied when nobody holds the listener ([`Self::note_published`]). Nothing new when its
    /// own address holds it, and answered as bound when the gate's own expose bound that very
    /// forward. When another address holds it, kept as a waiting forward for `declared_by`, the box
    /// whose row declared the port, or held back with nothing kept when no row declared it. A
    /// waiting forward replaces every other one waiting on the listener, since the guest publishes
    /// a held port for the one box it elected and the latest publish names its choice. The holder's
    /// own waiting record, kept while its expose is unsettled, is left alone.
    ///
    /// Fails with [`LedgerFull`] as [`Self::note_published`] does, and for a waiting forward past
    /// [`PUBLISHED_FORWARDS_TRACKED`].
    fn admit_publish(
        &self,
        listener: Listener,
        addr: [u8; 4],
        inside: u16,
        proto: u8,
        by: Applied,
        declared_by: Option<BoxId>,
    ) -> Result<Admitted, LedgerFull> {
        let mut applied = self.lock();
        let holder = applied
            .iter()
            .find(|(held, _, _, _, _)| *held == listener)
            .map(|(_, at, port, held_proto, _)| (*at, *port == inside && *held_proto == proto));
        let mut waiting = self.lock_waiting();
        match (holder, declared_by) {
            (None, _) => {
                Self::push_applied(&mut applied, listener, addr, inside, proto, by)?;
                waiting.retain(|held| !(held.listener == listener && held.addr == addr));
                Ok(Admitted::Noted)
            }
            (Some((at, same_forward)), _) if at == addr => {
                if same_forward && self.lock_handed().contains(&listener) {
                    Ok(Admitted::Bound)
                } else {
                    Ok(Admitted::Held)
                }
            }
            (Some(_), None) => Ok(Admitted::HeldElsewhere),
            (Some((holder, _)), Some(box_id)) => {
                waiting.retain(|held| held.listener != listener || held.addr == holder);
                if waiting.len() >= PUBLISHED_FORWARDS_TRACKED {
                    return Err(LedgerFull);
                }
                waiting.push(WaitingForward {
                    listener,
                    addr,
                    inside,
                    proto,
                    box_id,
                });
                Ok(Admitted::Waiting)
            }
        }
    }

    /// Notes a publish the gate is about to apply. The listener is keyed first, since gvproxy binds
    /// one forwarder per loopback listener, so a second publish for a held listener never becomes
    /// live, and `Ok(false)` says it was already held. The control leg notes through
    /// [`Self::admit_publish`]. This is the same note without that decision, for tests.
    ///
    /// An interim publish at [`INTERIM_PUBLISHES_TRACKED`] evicts the oldest interim attribution
    /// and never counts against the row-held bound. A row-held publish at
    /// [`PUBLISHED_FORWARDS_TRACKED`] fails with [`LedgerFull`], and no older attribution is
    /// evicted.
    #[cfg(test)]
    fn note_published(
        &self,
        listener: Listener,
        addr: [u8; 4],
        inside: u16,
        proto: u8,
        by: Applied,
    ) -> Result<bool, LedgerFull> {
        let mut applied = self.lock();
        if applied.iter().any(|(held, _, _, _, _)| *held == listener) {
            return Ok(false);
        }
        Self::push_applied(&mut applied, listener, addr, inside, proto, by).map(|()| true)
    }

    /// Adds a publish for a listener nobody holds, under the bounds
    /// [`Self::note_published`] documents.
    fn push_applied(
        applied: &mut Vec<AppliedPublish>,
        listener: Listener,
        addr: [u8; 4],
        inside: u16,
        proto: u8,
        by: Applied,
    ) -> Result<(), LedgerFull> {
        let held_by = applied.iter().filter(|entry| entry.4 == by).count();
        match by {
            Applied::Row if held_by >= PUBLISHED_FORWARDS_TRACKED => return Err(LedgerFull),
            Applied::Interim if held_by >= INTERIM_PUBLISHES_TRACKED => {
                if let Some(oldest) = applied.iter().position(|entry| entry.4 == Applied::Interim) {
                    let ((ip, port), at, _, _, _) = applied.remove(oldest);
                    tracing::warn!(
                        listener = %std::net::SocketAddrV4::new(ip.into(), port),
                        addr = %Ipv4Addr::from(at),
                        "the egress gate's ledger evicted its oldest interim publish at its bound; \
                         a guest retraction of that forward is now unattributed",
                    );
                }
            }
            Applied::Row | Applied::Interim => {}
        }
        applied.push((listener, addr, inside, proto, by));
        Ok(())
    }

    /// Drops the attribution an applied retraction's listener carried and hands it back. The
    /// publication is gone, so its inside port stops opening reply-flow records and the ones it
    /// opened end with it ([`relay_control`]). A listener is unique in the ledger, so one removal
    /// is the whole retraction. `None` is a retraction with no attribution, which the decision
    /// already refused.
    fn note_retracted(&self, listener: Listener) -> Option<([u8; 4], u16, u8)> {
        let mut applied = self.lock();
        applied
            .iter()
            .position(|(held, _, _, _, _)| *held == listener)
            .map(|at| {
                let (_, addr, inside, proto, _) = applied.remove(at);
                self.lock_handed().retain(|handed| *handed != listener);
                (addr, inside, proto)
            })
    }

    fn address_of(&self, listener: Listener) -> Option<[u8; 4]> {
        self.lock()
            .iter()
            .find(|(held, _, _, _, _)| *held == listener)
            .map(|(_, addr, _, _, _)| *addr)
    }

    fn protocol_of(&self, listener: Listener) -> Option<u8> {
        self.lock()
            .iter()
            .find(|(held, _, _, _, _)| *held == listener)
            .map(|(_, _, _, proto, _)| *proto)
    }

    /// Whether an applied publish's forward dials `addr` at `port`: the inside end of one of that
    /// box's live published mappings, which bounds the reply-flow recording. A port no publish
    /// names opens nothing, so a record exists only for a flow toward a port the box's own ingress
    /// published.
    fn inside_published(&self, addr: [u8; 4], port: u16) -> bool {
        self.lock()
            .iter()
            .any(|(_, at, inside, _, _)| *at == addr && *inside == port)
    }

    /// Whether an applied publish still dials `addr` at `inside` in
    /// `proto`: a retraction's records stay while another listener's
    /// publication stands at the same inside port, because they are its
    /// records too ([`relay_control`]).
    fn still_published(&self, addr: [u8; 4], inside: u16, proto: u8) -> bool {
        self.lock()
            .iter()
            .any(|(_, at, port, p, _)| *at == addr && *port == inside && *p == proto)
    }

    /// Notes a rowless address an applied switch request named as the box's own, so the guest
    /// daemon vouched for the lease while no row held it. Every request kind counts the same.
    fn note_vouched(&self, addr: [u8; 4]) {
        let mut vouched = self
            .vouched
            .lock()
            .expect("the vouched set's lock is held only across a lookup or an update");
        if vouched.contains(&addr) {
            return;
        }
        if vouched.len() >= LEASES_VOUCHED_TRACKED {
            vouched.remove(0);
        }
        vouched.push(addr);
    }

    /// Whether `addr` is a live guest lease: an applied switch request named it as a box's own, or
    /// an applied publish stands at it. This is the only host-observable fact that a live namespace
    /// holds the address, since an ARP claim the guest sends is itself a frame from a source no row
    /// holds and never reaches the switch. A lease that has spoken no switch request is
    /// indistinguishable here from a made-up one. It informs only the unregistered source's drop
    /// line ([`DropLimiter::warn_live_lease`]), never the verdict, and the gate registers no box
    /// from what the guest says it holds.
    fn lease_live_at(&self, addr: [u8; 4]) -> bool {
        let vouched = self
            .vouched
            .lock()
            .expect("the vouched set's lock is held only across a lookup or an update")
            .contains(&addr);
        vouched || self.lock().iter().any(|(_, at, _, _, _)| *at == addr)
    }

    fn lock(&self) -> MutexGuard<'_, Vec<AppliedPublish>> {
        self.applied.lock().expect(
            "the ledger's lock is held only across a lookup or an update, never across a panic",
        )
    }

    /// The listeners with a claim in flight. Taken only while [`Self::lock`]
    /// is held.
    fn lock_claiming(&self) -> MutexGuard<'_, Vec<Listener>> {
        self.claiming.lock().expect(
            "the claims' lock is held only across a lookup or an update, never across a panic",
        )
    }

    /// The handed-over listeners. Taken only while [`Self::lock`] is held.
    fn lock_handed(&self) -> MutexGuard<'_, Vec<Listener>> {
        self.handed.lock().expect(
            "the handed-over set's lock is held only across a lookup or an update, never \
             across a panic",
        )
    }

    /// The waiting forwards. Taken only while [`Self::lock`] is held.
    fn lock_waiting(&self) -> MutexGuard<'_, Vec<WaitingForward>> {
        self.waiting.lock().expect(
            "the waiting forwards' lock is held only across a lookup or an update, never \
             across a panic",
        )
    }
}

/// The gate's half of host-side ingress revocation: for every row the registry withdraws, the box
/// has ended, so its forwards are unbound and their connections terminated
/// ([`revoke_box_forwards`]). Each withdrawal runs on its own task so one box's retries never delay
/// another's. A revocation that gives up hands its withdrawal back and the loop keeps it for the
/// gate's lifetime, so the addresses stay unregistrable while a forward is still bound there. The
/// loop ends when the registry is gone.
async fn revoke_on_row_withdrawal(
    mut withdrawn: tokio::sync::mpsc::UnboundedReceiver<RowWithdrawal>,
    switch_sock: PathBuf,
    forwards: Arc<PublishedForwards>,
    kernel: KernelPorts,
) {
    let mut revocations = JoinSet::new();
    let mut stranded: Vec<RowWithdrawal> = Vec::new();
    loop {
        tokio::select! {
            next = withdrawn.recv() => {
                let Some(withdrawal) = next else {
                    break;
                };
                revocations.spawn(
                    revoke_box_forwards(
                        switch_sock.clone(),
                        Arc::clone(&forwards),
                        kernel.clone(),
                        withdrawal,
                        &UNBIND_RETRY_BACKOFF,
                    )
                    .in_current_span(),
                );
            }
            Some(done) = revocations.join_next(), if !revocations.is_empty() => {
                if let Ok(Some(held)) = done {
                    stranded.push(held);
                }
            }
        }
    }
    while let Some(done) = revocations.join_next().await {
        if let Ok(Some(held)) = done {
            stranded.push(held);
        }
    }
}

/// Unbinds every forward the gate applied at the withdrawn box's switch address, then terminates
/// the connections they still carry. Returns the withdrawal when it gave up with a forward still
/// bound, so the caller keeps holding its addresses, and `None` once every forward is unbound.
///
/// A declared port's forward is the host's to hold until the box stops, since the gate refuses any
/// guest withdrawal of it, so the host unbinds it here. A runtime publish the guest did not retract
/// comes down the same way. Each unbind ends the reply-flow records its publication opened, as an
/// applied retraction does in [`relay_control`].
///
/// An unexpose that fails leaves its forward in the ledger and the next pass retries it after the
/// next wait in `backoff`. A switch that answers it was not bound counts as unbound. The
/// withdrawal, and with it the hold on the box's addresses, is kept until every forward is unbound
/// ([`RowWithdrawal`]), so no new box is registered at an address an old forward still serves.
///
/// The listeners close first, so no new connection arrives after the snapshot of the connections to
/// end. Then each tracked connection gets a reset from the box's address, written into the switch
/// over a frame connection of the gate's own ([`terminate_flows`]).
///
/// The box's own waiting forwards are dropped first, since nothing is bound for a box that ended.
/// Each listener a pass unbinds is handed to its waiting forward in the same step
/// ([`unbind_pass`]), and a hand-over whose expose failed is retried with each pass and then on the
/// whole of `backoff` again once the box's own unbinds are done or given up
/// ([`retry_hand_overs`]). The hold on the box's addresses never waits on a hand-over.
async fn revoke_box_forwards(
    switch_sock: PathBuf,
    forwards: Arc<PublishedForwards>,
    kernel: KernelPorts,
    withdrawal: RowWithdrawal,
    backoff: &'static [Duration],
) -> Option<RowWithdrawal> {
    let switch_addr = withdrawal.switch_addr();
    let addr = switch_addr.octets();
    let mut retries = backoff.iter();
    let mut attempt = 1usize;
    forwards.drop_waiting_at(addr);
    let mut owed = Vec::new();
    loop {
        owed = hand_over_owed(&switch_sock, &forwards, &kernel, owed).await;
        owed.extend(unbind_pass(&switch_sock, &forwards, &kernel, addr, attempt).await);
        let flows = forwards.flows.take_at(addr);
        let still_bound = forwards.published_at(addr);
        if still_bound.is_empty() {
            // Every forward is unbound, so the addresses are free for a new box before the resets
            // go out.
            drop(withdrawal);
            terminate_flows(&switch_sock, switch_addr, &flows).await;
            retry_hand_overs(&switch_sock, &forwards, &kernel, owed, backoff).await;
            return None;
        }
        terminate_flows(&switch_sock, switch_addr, &flows).await;
        let Some(wait) = retries.next() else {
            for (listener, _, _) in &still_bound {
                tracing::error!(
                    %switch_addr,
                    local = %forward_revoke::listener_local(listener.0, listener.1),
                    attempts = attempt,
                    "gave up unbinding the box's forwarder at its row's withdrawal; it stays \
                     bound, and its addresses stay held against reuse"
                );
            }
            retry_hand_overs(&switch_sock, &forwards, &kernel, owed, backoff).await;
            return Some(withdrawal);
        };
        tokio::time::sleep(*wait).await;
        attempt += 1;
    }
}

/// Ends the reply records a retracted publication's inside port earned. The caller checks that no
/// other applied publish still dials the port.
fn end_reply_records(kernel: &KernelPorts, addr: [u8; 4], proto: u8, inside: u16) {
    kernel.end_port(addr, proto, inside);
}

/// One pass over the forwards the ledger still holds at `addr`: an unexpose each, dropping the
/// ledger entry and reply-flow records of each that is no longer bound. A failure is logged and
/// left for the next pass. The step that drops a listener's entry also gives it to the declared
/// forward waiting on it ([`PublishedForwards::hand_over_at`]) and the pass binds that forward
/// ([`apply_waiting`]). Returns the listeners whose hand-over failed and is owed a retry.
async fn unbind_pass(
    switch_sock: &std::path::Path,
    forwards: &PublishedForwards,
    kernel: &KernelPorts,
    addr: [u8; 4],
    attempt: usize,
) -> Vec<Listener> {
    let mut owed = Vec::new();
    let switch_addr = Ipv4Addr::from(addr);
    for (listener, inside, proto) in forwards.published_at(addr) {
        // The gate's own expose for this listener is still in flight: the
        // forward was handed to this box as its row was withdrawn. It stays
        // in the ledger, and the next pass unbinds it.
        if forwards.claim_in_flight(listener) {
            continue;
        }
        let local = forward_revoke::listener_local(listener.0, listener.1);
        let outcome = match forward_revoke::protocol_name(proto) {
            Some(protocol) => {
                forward_revoke::unexpose(
                    switch_sock,
                    &local,
                    protocol,
                    forward_revoke::REVOKE_TIMEOUT,
                )
                .await
            }
            // A protocol the switch has no spelling for was never bound.
            None => Ok(forward_revoke::Unexposed::NotBound),
        };
        match outcome {
            Ok(unexposed) => {
                let (dropped, next) = forwards.hand_over_at(listener, addr);
                if dropped && !forwards.still_published(addr, inside, proto) {
                    end_reply_records(kernel, addr, proto, inside);
                }
                tracing::info!(
                    %switch_addr,
                    %local,
                    proto,
                    attempt,
                    already_unbound = unexposed == forward_revoke::Unexposed::NotBound,
                    reason = "box ended",
                    "unbound the box's forwarder at its row's withdrawal"
                );
                let bound = match next {
                    Ok(Some(next)) => apply_waiting(switch_sock, forwards, kernel, next).await,
                    Ok(None) => true,
                    Err(LedgerFull) => false,
                };
                if !bound {
                    owed.push(listener);
                }
            }
            Err(error) => tracing::warn!(
                %switch_addr,
                %local,
                proto,
                attempt,
                %error,
                "unbinding the box's forwarder at its row's withdrawal failed; it stays in \
                 the ledger for a retry"
            ),
        }
    }
    owed
}

/// Binds a waiting declared forward the ledger just gave its listener to
/// ([`PublishedForwards::claim_waiting`]): the gate's own expose toward the waiting row's address
/// at the inside port its guest published. Returns whether it is bound, and `false` is owed a
/// retry. A refused expose takes its claim back out and the forward stays waiting. An unanswered
/// one may have been bound, so its claim stays ([`PublishedForwards::keep_unanswered_claim`]).
/// Otherwise the waiting row's withdrawal would unbind nothing, and a forward the switch did bind
/// would outlive its box and serve whichever box leased the address next.
async fn apply_waiting(
    switch_sock: &std::path::Path,
    forwards: &PublishedForwards,
    kernel: &KernelPorts,
    next: WaitingForward,
) -> bool {
    let switch_addr = Ipv4Addr::from(next.addr);
    let local = forward_revoke::listener_local(next.listener.0, next.listener.1);
    let remote = format!("{switch_addr}:{}", next.inside);
    let exposed = match forward_revoke::protocol_name(next.proto) {
        Some(protocol) => {
            forward_revoke::expose(
                switch_sock,
                &local,
                &remote,
                protocol,
                forward_revoke::REVOKE_TIMEOUT,
            )
            .await
        }
        None => Err(forward_revoke::ExposeError::Unspellable),
    };
    match exposed {
        Ok(exposed) => {
            forwards.settle_claim(&next);
            tracing::info!(
                %switch_addr,
                box_id = %BoxIdText(&next.box_id),
                %local,
                %remote,
                proto = next.proto,
                already_bound = exposed == forward_revoke::Exposed::AlreadyBound,
                reason = "holder ended",
                "bound the waiting box's declared forwarder at its listener"
            );
            true
        }
        Err(error @ forward_revoke::ExposeError::Unanswered(_)) => {
            forwards.keep_unanswered_claim(&next);
            tracing::warn!(
                %switch_addr,
                box_id = %BoxIdText(&next.box_id),
                %local,
                %remote,
                %error,
                "binding the waiting box's declared forwarder at its listener went \
                 unanswered; the switch may have bound it, so the ledger keeps it for that \
                 box, and the expose is retried"
            );
            false
        }
        Err(error) => {
            if forwards.release_claim(&next)
                && !forwards.still_published(next.addr, next.inside, next.proto)
            {
                end_reply_records(kernel, next.addr, next.proto, next.inside);
            }
            tracing::warn!(
                %switch_addr,
                box_id = %BoxIdText(&next.box_id),
                %local,
                %remote,
                %error,
                "binding the waiting box's declared forwarder at its listener failed; the \
                 ledger holds no forward for it, and it stays waiting for a retry"
            );
            false
        }
    }
}

/// Retries the hand-overs `owed`: for each listener, the forward waiting on
/// it now is claimed and bound ([`apply_waiting`]). A listener somebody
/// holds by now, or nothing waits on, is settled. One the ledger is too
/// full to attribute is still owed. Returns the listeners still owed.
async fn hand_over_owed(
    switch_sock: &std::path::Path,
    forwards: &PublishedForwards,
    kernel: &KernelPorts,
    owed: Vec<Listener>,
) -> Vec<Listener> {
    let mut still_owed = Vec::new();
    for listener in owed {
        let bound = match forwards.claim_waiting(listener) {
            Ok(Some(next)) => apply_waiting(switch_sock, forwards, kernel, next).await,
            Ok(None) => true,
            Err(LedgerFull) => false,
        };
        if !bound {
            still_owed.push(listener);
        }
    }
    still_owed
}

/// Retries the hand-overs still `owed` once the box's own unbinds are done
/// or given up, after each wait of `backoff`, and says which it gave up on.
/// The budget is the hand-overs' own: however many waits the unbinds took,
/// an owed hand-over is tried once more after every wait of `backoff`.
async fn retry_hand_overs(
    switch_sock: &std::path::Path,
    forwards: &PublishedForwards,
    kernel: &KernelPorts,
    mut owed: Vec<Listener>,
    backoff: &'static [Duration],
) {
    for wait in backoff {
        if owed.is_empty() {
            return;
        }
        tokio::time::sleep(*wait).await;
        owed = hand_over_owed(switch_sock, forwards, kernel, owed).await;
    }
    give_up_hand_overs(&owed);
}

/// Says each hand-over the retries did not settle.
fn give_up_hand_overs(owed: &[Listener]) {
    for listener in owed {
        tracing::error!(
            local = %forward_revoke::listener_local(listener.0, listener.1),
            "gave up binding the waiting box's declared forwarder at its listener; an \
             expose the switch left unanswered stays attributed to the waiting box, and \
             otherwise nothing is bound there until a box publishes it again or a later \
             holder's row is withdrawn"
        );
    }
}

/// Resets `flows`, the connections the withdrawn box's forwards carried,
/// at the switch ([`forward_revoke::inject`]), and logs the outcome.
async fn terminate_flows(
    switch_sock: &std::path::Path,
    switch_addr: Ipv4Addr,
    flows: &[(forward_revoke::FlowKey, forward_revoke::FlowTail)],
) {
    if flows.is_empty() {
        return;
    }
    match forward_revoke::inject(
        switch_sock,
        CONNECT_REQUEST,
        flows,
        forward_revoke::REVOKE_TIMEOUT,
        forward_revoke::CHALLENGE_WINDOW,
    )
    .await
    {
        Ok(challenges_answered) => tracing::info!(
            %switch_addr,
            terminated = flows.len(),
            challenges_answered,
            reason = "box ended",
            "terminated the connections the box's forwarders carried"
        ),
        Err(error) => tracing::warn!(
            %switch_addr,
            connections = flows.len(),
            %error,
            "terminating the connections the box's forwarders carried failed"
        ),
    }
}

/// The gate's publish ledger as the node's mirror reaches it. A
/// mirrored bind is a forward like a box's publish: its listener is the
/// node's reserved-range address on the host, and it dials the node's own
/// switch address at the same port. Noted in the ledger, the gate tracks
/// the connections it carries and admits the node's replies on them. Its
/// unbind takes that port's connections and resets them at the switch.
///
/// The gate attaches one to its table when it starts
/// ([`BoxTable::attach_mirror_ledger`]). It holds the ledger weakly, so a
/// gate that stopped is a ledger the mirror can no longer note in.
#[derive(Clone)]
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
pub(crate) struct MirrorLedger {
    forwards: std::sync::Weak<PublishedForwards>,
    kernel: KernelPorts,
    switch_sock: PathBuf,
    runtime: tokio::runtime::Handle,
}

impl std::fmt::Debug for MirrorLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MirrorLedger")
            .field("gate_running", &(self.forwards.strong_count() > 0))
            .field("switch_sock", &self.switch_sock)
            .finish_non_exhaustive()
    }
}

/// Why [`MirrorLedger::note_bind`] noted nothing.
#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum MirrorLedgerRefused {
    /// The gate stopped, so nothing tracks the forward's connections.
    #[error("the egress gate is not running")]
    GateStopped,
    /// Another address holds the listener in the ledger.
    #[error("the listener {0} is held for another address")]
    HeldElsewhere(String),
    /// The ledger is at its bound.
    #[error("{0}")]
    Full(String),
}

#[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
impl MirrorLedger {
    /// Notes the mirrored bind of `port` at `listener`, dialling `node` at the same port, before
    /// the switch is asked for it. Returns whether the note is new, and is refused with
    /// [`MirrorLedgerRefused`] when the gate stopped, another address holds the listener or the
    /// ledger is full.
    pub(crate) fn note_bind(
        &self,
        listener: Ipv4Addr,
        port: u16,
        node: Ipv4Addr,
    ) -> Result<bool, MirrorLedgerRefused> {
        self.note_forward(listener, port, node, port)
    }

    /// Notes a forward from `port` at `listener` that dials `node` at `inside`, before the switch
    /// is asked for it. [`Self::note_bind`] is the case where `inside` is `port`. Returns whether
    /// the note is new, and is refused with [`MirrorLedgerRefused`] when the gate stopped, a
    /// forward to another address or inside port holds the listener, or the ledger is full.
    pub(crate) fn note_forward(
        &self,
        listener: Ipv4Addr,
        port: u16,
        node: Ipv4Addr,
        inside: u16,
    ) -> Result<bool, MirrorLedgerRefused> {
        let forwards = self
            .forwards
            .upgrade()
            .ok_or(MirrorLedgerRefused::GateStopped)?;
        let key = (listener.octets(), port);
        let mut applied = forwards.lock();
        if let Some((_, at, held_inside, _, _)) =
            applied.iter().find(|(held, _, _, _, _)| *held == key)
        {
            return if *at == node.octets() && *held_inside == inside {
                Ok(false)
            } else {
                Err(MirrorLedgerRefused::HeldElsewhere(
                    forward_revoke::listener_local(key.0, key.1),
                ))
            };
        }
        PublishedForwards::push_applied(
            &mut applied,
            key,
            node.octets(),
            inside,
            egress::IPPROTO_TCP,
            Applied::Row,
        )
        .map(|()| true)
        .map_err(|full| MirrorLedgerRefused::Full(full.to_string()))
    }

    /// Drops the note of the mirrored bind of `port` at `listener` when it
    /// still dials `node`, with the reply-flow records it opened.
    pub(crate) fn forget_bind(&self, listener: Ipv4Addr, port: u16, node: Ipv4Addr) {
        let Some(forwards) = self.forwards.upgrade() else {
            return;
        };
        let key = (listener.octets(), port);
        if forwards.address_of(key) == Some(node.octets())
            && let Some((addr, inside, proto)) = forwards.note_retracted(key)
            && !forwards.still_published(addr, inside, proto)
        {
            end_reply_records(&self.kernel, addr, proto, inside);
        }
    }

    /// Takes the connections the gate tracks at `node` and `port` and
    /// resets them at the switch, in a task of the gate's runtime. Returns
    /// how many it took. The resets' outcome is logged by that task.
    pub(crate) fn reset_port(&self, node: Ipv4Addr, port: u16) -> usize {
        let Some(forwards) = self.forwards.upgrade() else {
            return 0;
        };
        let flows = forwards.flows.take_at_port(node.octets(), port);
        let taken = flows.len();
        if taken > 0 {
            let switch_sock = self.switch_sock.clone();
            self.runtime.spawn(async move {
                terminate_flows(&switch_sock, node, &flows).await;
            });
        }
        taken
    }
}

/// A ledger attached to `table` for a test, with nothing else of a gate
/// running: the strong end of the [`MirrorLedger`] it leaves there. Must be
/// made within a tokio runtime, as the gate is.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct TestMirrorLedger {
    forwards: Arc<PublishedForwards>,
}

#[cfg(test)]
impl TestMirrorLedger {
    pub(crate) fn attach(table: &BoxTable, switch_sock: PathBuf) -> Self {
        let forwards = Arc::new(PublishedForwards::new());
        table.attach_mirror_ledger(MirrorLedger {
            forwards: Arc::downgrade(&forwards),
            kernel: KernelPorts::unattached(),
            switch_sock,
            runtime: tokio::runtime::Handle::current(),
        });
        Self { forwards }
    }

    /// The address the ledger's forward at `listener` and `port` dials,
    /// when one is noted.
    pub(crate) fn dials(&self, listener: Ipv4Addr, port: u16) -> Option<Ipv4Addr> {
        self.forwards
            .address_of((listener.octets(), port))
            .map(Ipv4Addr::from)
    }
}

/// Decides one control request against the host-side table: summarizes the request the verb and
/// body ask the switch for, decides it with the pure decision
/// ([`boxes::core::switch_request::applied`]) against a table built from this gate's rows, and
/// returns the admission or the refusal its warn line is rendered from. Every shape failure is the
/// [`MALFORMED_PUBLISH_RULE`] refusal, because a body the gate cannot summarize is not a request
/// the gate can decide.
///
/// The name records are indices into a per-decision dictionary that holds the rows' own and
/// declared names first, in switch-address order, then the request's own. A name no row holds gets
/// a fresh index no row holds, so the decision refuses it without a second code path. A decision
/// with more distinct names than an index can name ([`MAX_REQUEST_NAME_INDEX`]) is refused rather
/// than wrapped, because a wrapped index is a different record than the one the guest named.
///
/// A retraction is keyed at the address the ledger holds for its listener ([`PublishedForwards`]),
/// or at the unspecified address when no applied publish names it, which no row holds.
fn decide_control_request(
    verb: ControlVerb,
    body: &[u8],
    table: &BoxTable,
    phase: UnregisteredSourcePhase,
    forwards: &PublishedForwards,
) -> Result<ControlDecision, RefusedRequest> {
    let mut dictionary = Vec::new();
    let rows = table.rows();
    // The protocol the request publishes or retracts in: the runtime half
    // of each row is keyed on (port, protocol), so only the runtime ports
    // recorded under this protocol admit it. A zone-add carries no port.
    let request_proto = match verb {
        ControlVerb::Expose => published_protocol(body),
        ControlVerb::Unexpose => retracted_protocol(body, forwards),
        ControlVerb::DnsAdd => None,
    };
    let Some(switch_rows) = switch_rows_of(&rows, request_proto, &mut dictionary) else {
        return Err(RefusedRequest {
            rule: MALFORMED_PUBLISH_RULE,
            addr: None,
            what: None,
            reason: "the published rows carry more distinct names than one \
                     decision can index"
                .to_string(),
        });
    };
    let (first_ptask, last_ptask) = table.ptask_run();
    let switch_table = SwitchTable::of(switch_rows, first_ptask, last_ptask);
    let request = match verb {
        ControlVerb::Expose => summarize_expose(body)?,
        ControlVerb::Unexpose => summarize_unexpose(body, forwards)?,
        ControlVerb::DnsAdd => summarize_dns_add(body, &mut dictionary)?,
    };
    // A publish at an address a withdrawn box's revocation still holds is
    // refused before it is decided: the revocation unbinds every forward
    // the ledger holds at that address, so a forward bound there now would
    // be unbound with the old box's. A retraction is still decided: it
    // takes a forward away, never adds one.
    if !matches!(verb, ControlVerb::Unexpose) && table.revocation_pending(request.switch_addr()) {
        return Err(RefusedRequest {
            rule: REVOKING_ADDRESS_RULE,
            addr: Some(request.switch_addr()),
            what: None,
            reason: "a withdrawn box's revocation still holds this address; the host is \
                     unbinding that box's forwards"
                .to_string(),
        });
    }
    let applied = switch_request::applied(&request, &switch_table, phase.into_sessions_phase());
    match applied {
        Ok(applied) => Ok(ControlDecision {
            applied,
            request,
            dictionary,
        }),
        Err(refusal) => {
            let (rule, addr, what) = match &refusal {
                Refusal::UnknownAddress { addr } => {
                    (UNKNOWN_PUBLISH_ADDRESS_RULE, Some(*addr), None)
                }
                Refusal::Undeclared { addr, record } => (
                    UNDECLARED_PUBLISH_RECORD_RULE,
                    Some(*addr),
                    Some(render_record(*record, &dictionary)),
                ),
                Refusal::Unheld { addr, record } => (
                    UNDECLARED_RETRACT_RULE,
                    Some(*addr),
                    record.map(|record| render_record(record, &dictionary)),
                ),
            };
            Err(RefusedRequest {
                rule,
                addr,
                what,
                // The decision's own sentence, so one place says why.
                reason: refusal.to_string(),
            })
        }
    }
}

/// Builds the decision's row table from the published rows.
///
/// Name indices come from `dictionary`, which gets each row's own name (lowercased) and then its
/// declared names in switch-address order. Returns `None` when the rows carry more distinct names
/// than a `u8` index can name. The runtime ports are those recorded under `request_proto`. The
/// decision's records carry port numbers only, so the protocol is applied here: a port admitted for
/// udp never admits a tcp publish at the same number.
fn switch_rows_of(
    rows: &[Arc<BoxRecord>],
    request_proto: Option<u8>,
    dictionary: &mut Vec<String>,
) -> Option<Vec<SwitchRow>> {
    let mut seen: HashMap<String, u8> = HashMap::new();
    let mut switch_rows = Vec::with_capacity(rows.len());
    for record in rows {
        let own = zoneanswerer::names::canonical_box_name(&record.name());
        let mut names = Vec::with_capacity(record.declared_names().len() + 1);
        for name in
            std::iter::once(own.as_str()).chain(record.declared_names().iter().map(String::as_str))
        {
            let index = match seen.get(name) {
                Some(&index) => index,
                None => {
                    let index = u8::try_from(dictionary.len()).ok()?;
                    seen.insert(name.to_string(), index);
                    dictionary.push(name.to_string());
                    index
                }
            };
            names.push(index);
        }
        // A publish is admitted by the declared ports plus the runtime ports. The runtime ports
        // also form the retraction's own set, because a declared port's forward is never retracted.
        let runtime = match request_proto {
            Some(egress::IPPROTO_TCP) => record.runtime_port_numbers_in(boxes::IpProto::Tcp),
            Some(egress::IPPROTO_UDP) => record.runtime_port_numbers_in(boxes::IpProto::Udp),
            _ => Vec::new(),
        };
        let mut ports = record.admitted_ports().to_vec();
        ports.extend(runtime.iter().copied());
        switch_rows.push(
            SwitchRow::of(record.switch_addr().octets(), ports, names).with_published(runtime),
        );
    }
    Some(switch_rows)
}

/// Renders one record for a warn line. The name is a guest's bytes, so it is cut to
/// `MAX_NAMED_TARGET` on a char boundary, because a multi-byte character straddling the bound
/// must not panic the warn path.
fn render_record(record: Record, dictionary: &[String]) -> String {
    match record {
        Record::Port(port) => format!("port {port}"),
        Record::Name(index) => dictionary.get(usize::from(index)).map_or_else(
            || format!("name #{index}"),
            |name| {
                let mut named = format!("name {name:?}");
                if named.len() > MAX_NAMED_TARGET {
                    named.truncate(named.floor_char_boundary(MAX_NAMED_TARGET));
                }
                named
            },
        ),
    }
}

/// Warns for one request admitted for an address no published namespace holds, at the drops' rate
/// limit because a box with no row publishes on every daemon boot. `interim` marks the line as an
/// applied request, not a refusal. Returns whether a line was written.
fn warn_interim_publish(limiter: &DropLimiter, decision: &ControlDecision) -> bool {
    let request = &decision.request;
    let addr = request.switch_addr();
    let what = request
        .records()
        .next()
        .map(|record| render_record(record, &decision.dictionary));
    match limiter.should_warn_at(Some(addr), UNREGISTERED_PUBLISH_RULE, Instant::now()) {
        WarnDecision::Silent => false,
        WarnDecision::Named => {
            tracing::warn!(
                interim = true,
                source = %Ipv4Addr::from(addr),
                port_or_name = %what.as_deref().unwrap_or("none"),
                rule_matched = UNREGISTERED_PUBLISH_RULE,
                "applied a switch request at an in-plan address no published \
                 namespace holds; the row that bounds it is T66 (#1711), the \
                 creator-side registration that supplies it. No row's withdrawal \
                 names this address, so a forward published here is never unbound \
                 by the host at its box's end: it stays bound until the switch \
                 restarts (a known leak of the interim)",
            );
            true
        }
        WarnDecision::Overflow => {
            tracing::warn!(
                interim = true,
                rule_matched = UNREGISTERED_PUBLISH_RULE,
                "applying switch requests from more distinct unregistered \
                 addresses than the gate keeps a window per source for; the \
                 row that bounds them is T66 (#1711)",
            );
            true
        }
    }
}

/// Warns for one refused control request: the address, the port or name, and the reason. Returns
/// whether a line was written.
fn refuse_request(limiter: &DropLimiter, refused: &RefusedRequest) -> bool {
    let what = refused
        .what
        .as_deref()
        .map_or(std::borrow::Cow::Borrowed("none"), loggable_what);
    match limiter.should_warn_at(refused.addr, refused.rule, Instant::now()) {
        WarnDecision::Silent => false,
        WarnDecision::Named => {
            tracing::warn!(
                source = %refused.addr.map_or_else(
                    || "none".to_string(),
                    |addr| Ipv4Addr::from(addr).to_string()
                ),
                port_or_name = %what,
                reason = %refused.reason,
                rule_matched = refused.rule,
                "refused a switch publish at the host-side egress gate",
            );
            true
        }
        WarnDecision::Overflow => {
            tracing::warn!(
                rule_matched = refused.rule,
                "refusing publishes from more distinct addresses than the gate \
                 keeps a window per source for; one line per rule covers the rest",
            );
            true
        }
    }
}

/// Bytes of a refused value's escaped form a refusal line carries. The daemon's own values are a
/// few dozen bytes at most.
const MAX_LOGGED_WHAT: usize = 120;

/// The refused value is the guest's: any JSON string, control characters included. Printable
/// ASCII within [`MAX_LOGGED_WHAT`] with no `=`, `"` or `\` is written as it is. Anything else is
/// written with `{:?}` as one quoted token, so it cannot pose as a field of the line or break it,
/// and is cut to the bound on a char boundary with a marker naming its full length.
fn loggable_what(what: &str) -> std::borrow::Cow<'_, str> {
    let plain = |b: u8| (b == b' ' || b.is_ascii_graphic()) && !matches!(b, b'=' | b'"' | b'\\');
    if what.len() <= MAX_LOGGED_WHAT && what.bytes().all(plain) {
        return std::borrow::Cow::Borrowed(what);
    }
    let full = format!("{what:?}");
    if full.len() <= MAX_LOGGED_WHAT {
        return std::borrow::Cow::Owned(full);
    }
    // Cut between whole escape sequences: a cut right after a backslash would make the closing
    // quote read as an escaped one.
    let mut escaped = String::from("\"");
    for ch in what.chars() {
        let piece: String = ch.escape_debug().collect();
        if escaped.len() + piece.len() > MAX_LOGGED_WHAT {
            break;
        }
        escaped.push_str(&piece);
    }
    escaped.push_str(&format!("\"... ({} bytes in all)", what.len()));
    std::borrow::Cow::Owned(escaped)
}

/// Bound on distinct names in one decision. Name records are `u8` indices, so a decision past it
/// is refused rather than wrapped.
const MAX_REQUEST_NAME_INDEX: usize = u8::MAX as usize;

/// The body the daemon's own client sends for an expose: the loopback listener to bind and the
/// switch address:port to dial.
#[derive(Debug, serde::Deserialize)]
struct ExposeBody {
    local: String,
    remote: String,
    protocol: String,
}

/// The wire carries no address, so the gate attributes a retraction to the address its listener's
/// publish was applied at ([`PublishedForwards`]).
#[derive(Debug, serde::Deserialize)]
struct UnexposeBody {
    local: String,
    protocol: String,
}

/// gvproxy answers every query that ends in the zone's name, so the name is decided too. A
/// zone-add naming `com.`, or `""` which every name ends in, would have the gateway answer names
/// outside the box zone ([`box_zone_name`]) with a box's lease.
#[derive(Debug, serde::Deserialize)]
struct DnsAddBody {
    name: String,
    records: Vec<DnsRecordBody>,
}

#[derive(Debug, serde::Deserialize)]
struct DnsRecordBody {
    name: String,
    ip: String,
}

/// The box zone as gvproxy matches it, trailing-dotted like DNS queries.
fn box_zone_name() -> String {
    format!("{}.", boxes::core::zone_answer::ZONE_APEX)
}

/// The daemon's client sends two records. A wider request is refused rather than truncated,
/// because a truncated request is a different request.
const MAX_ZONE_RECORDS: usize = MAX_REQUEST_RECORDS;

/// The listener a control request names when it has the exact shape of one round of the guest
/// daemon's loopback range probe: the expose that binds [`switch::loopback::RANGE_PROBE_PORT`] at
/// one address of the reserved local range toward [`switch::loopback::RANGE_PROBE_REMOTE`], or the
/// unexpose that releases it. `None` for any other request.
///
/// No row holds the probe's placeholder remote, so the row decision would refuse every round and
/// the guest would read the range as absent. The shape alone admits nothing, because the guest is
/// untrusted: [`relay_control`] bounds what a probe may bind ([`PublishedForwards::begin_probe`],
/// [`range_address_held`], [`RANGE_PROBE_HOLD`]).
fn range_probe_listener(verb: ControlVerb, body: &[u8]) -> Option<Listener> {
    // The body is canonical by now ([`canonical_control_body`]), so these are the fields gvproxy
    // reads.
    let value: serde_json_lenient::Value = serde_json_lenient::from_slice(body).ok()?;
    let field = |name: &str| value.get(name).and_then(serde_json_lenient::Value::as_str);
    match verb {
        ControlVerb::Expose if field("remote")? != switch::loopback::RANGE_PROBE_REMOTE => {
            return None;
        }
        ControlVerb::Expose | ControlVerb::Unexpose => {}
        ControlVerb::DnsAdd => return None,
    }
    let listener = loopback_listener(field("local")?).ok()?;
    (field("protocol")? == "tcp"
        && listener.1 == switch::loopback::RANGE_PROBE_PORT
        && in_reserved_local_range(Ipv4Addr::from(listener.0)))
    .then_some(listener)
}

/// Exactly the three fields, once each, spelled exactly. gvproxy's Go decoder matches keys without
/// regard to case and lets a repeated key's last value win, so `LOCAL` beside `local` could make
/// it bind or dial what the gate never decided. The derived reader refuses both.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct StrictExposeBody {
    local: String,
    remote: String,
    protocol: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct StrictUnexposeBody {
    local: String,
    protocol: String,
}

/// Also refuses the gvproxy zone fields the gate never decides, a record's `regexp` (which
/// answers every name it matches) and the zone's default address, in any case.
#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct StrictZoneBody {
    name: String,
    records: Vec<StrictRecordBody>,
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct StrictRecordBody {
    name: String,
    ip: String,
}

/// Rebuilds a control body from its strict read, in the daemon's own spelling. Every later step
/// reads these bytes and the switch is written exactly these bytes, so what gvproxy decodes is
/// what the gate decided. `None` for a body with no strict read: refused, never relayed.
///
/// The JSON value's shape must match too, because the derived reader also takes a struct spelled
/// as an array of its fields.
fn canonical_control_body(verb: ControlVerb, body: &[u8]) -> Option<Vec<u8>> {
    fn reread<T>(body: &[u8]) -> Option<Vec<u8>>
    where
        T: serde::de::DeserializeOwned + serde::Serialize,
    {
        let parsed: T = serde_json::from_slice(body).ok()?;
        let canonical = serde_json::to_vec(&parsed).ok()?;
        let sent: serde_json::Value = serde_json::from_slice(body).ok()?;
        let rebuilt: serde_json::Value = serde_json::from_slice(&canonical).ok()?;
        (sent == rebuilt).then_some(canonical)
    }
    match verb {
        ControlVerb::Expose => reread::<StrictExposeBody>(body),
        ControlVerb::Unexpose => reread::<StrictUnexposeBody>(body),
        ControlVerb::DnsAdd => reread::<StrictZoneBody>(body),
    }
}

/// Builds the head the daemon's own client writes, framed by the body's own length. The guest's
/// head is never relayed.
fn canonical_control_request(verb: ControlVerb, body: &[u8]) -> Vec<u8> {
    let path = match verb {
        ControlVerb::Expose => "/services/forwarder/expose",
        ControlVerb::Unexpose => "/services/forwarder/unexpose",
        ControlVerb::DnsAdd => "/services/dns/add",
    };
    switch::control::request_bytes(path, body)
}

/// Built from the checked listener and the probe's own constants, so gvproxy sees exactly what
/// the gate decided.
fn canonical_probe_request(verb: ControlVerb, listener: Listener) -> Vec<u8> {
    let local = forward_revoke::listener_local(listener.0, listener.1);
    let protocol = "tcp".to_string();
    let (verb, body) = match verb {
        ControlVerb::Unexpose => (
            ControlVerb::Unexpose,
            serde_json::to_vec(&StrictUnexposeBody { local, protocol }),
        ),
        _ => (
            ControlVerb::Expose,
            serde_json::to_vec(&StrictExposeBody {
                local,
                remote: switch::loopback::RANGE_PROBE_REMOTE.to_string(),
                protocol,
            }),
        ),
    };
    canonical_control_request(verb, &body.expect("three strings always serialize"))
}

/// An HTTP refusal, so the guest reads a refusal and not a fault of the channel.
fn malformed_body_answer() -> Vec<u8> {
    const BODY: &str = "the control body is not exactly the shape the daemon's own client sends";
    format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\r\n{BODY}\n",
        BODY.len() + 1
    )
    .into_bytes()
}

/// Whether a control request names a listener a range probe round can bind. Every such request
/// takes [`PublishedForwards::probe_turn`].
fn names_probe_listener(verb: ControlVerb, body: &[u8]) -> bool {
    forward_listener(verb, body).is_some_and(|listener| {
        listener.1 == switch::loopback::RANGE_PROBE_PORT
            && in_reserved_local_range(Ipv4Addr::from(listener.0))
    })
}

/// A range probe never binds at an address a box holds, so it cannot squat a port a box declares
/// or skew what the box's forwards hold. The round is answered as held, which the walk counts as
/// present.
fn range_address_held(table: &BoxTable, forwards: &PublishedForwards, addr: [u8; 4]) -> bool {
    forwards.holds_loopback_address(addr)
        || table
            .rows()
            .iter()
            .any(|row| row.loopback_addr().octets() == addr)
}

/// How long one round may stay bound before the gate releases it ([`release_probe_after_hold`]).
/// The guest daemon releases each round within its one-second budget, so only a guest that never
/// releases meets this bound.
#[cfg(not(test))]
const RANGE_PROBE_HOLD: Duration = Duration::from_secs(5);
#[cfg(test)]
const RANGE_PROBE_HOLD: Duration = Duration::from_secs(2);

const RANGE_PROBE_RULE: &str = "egress-range-probe";

/// An HTTP refusal, so the guest reads the refusal it reads for an address that does not bind,
/// and not a fault of the channel.
fn probe_refused_answer() -> Vec<u8> {
    const BODY: &str = "another loopback range probe round is still bound";
    format!(
        "HTTP/1.1 409 Conflict\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\r\n{BODY}\n",
        BODY.len() + 1
    )
    .into_bytes()
}

const RANGE_PROBE_RELEASE_ATTEMPTS: usize = 3;

/// Releases range probe round `generation` once [`RANGE_PROBE_HOLD`] has passed, if the guest has
/// not released it. The round stays accounted until the switch answers its release (unbound or
/// never bound), so an unanswered release is asked again a hold later, up to
/// [`RANGE_PROBE_RELEASE_ATTEMPTS`] times in all. After the last failure the round stays
/// outstanding and the gate admits no other round, failing closed. The task holds the gate's
/// ledger only weakly and ends with the gate.
async fn release_probe_after_hold(
    switch_sock: PathBuf,
    forwards: std::sync::Weak<PublishedForwards>,
    generation: u64,
) {
    for attempt in 1..=RANGE_PROBE_RELEASE_ATTEMPTS {
        tokio::time::sleep(RANGE_PROBE_HOLD).await;
        let Some(forwards) = forwards.upgrade() else {
            return;
        };
        let _turn = forwards.probe_turn.lock().await;
        let Some(listener) = forwards.probe_listener(generation) else {
            return;
        };
        // A box's publish holds the listener now. Its forward could bind only once the round's was
        // gone, so it is the box's and stays.
        if forwards.protocol_of(listener).is_some() {
            forwards.end_probe(generation);
            return;
        }
        let local = forward_revoke::listener_local(listener.0, listener.1);
        match forward_revoke::unexpose(&switch_sock, &local, "tcp", forward_revoke::REVOKE_TIMEOUT)
            .await
        {
            Ok(_) => {
                forwards.end_probe(generation);
                tracing::warn!(
                    rule_matched = RANGE_PROBE_RULE,
                    %local,
                    "released a loopback range probe round the guest left bound past its hold"
                );
                return;
            }
            Err(error) if attempt == RANGE_PROBE_RELEASE_ATTEMPTS => {
                tracing::error!(
                    rule_matched = RANGE_PROBE_RULE,
                    %local,
                    %error,
                    attempts = attempt,
                    "gave up releasing a loopback range probe round the guest left bound; \
                     it stays accounted, and the gate admits no other round"
                );
            }
            Err(error) => {
                tracing::warn!(
                    rule_matched = RANGE_PROBE_RULE,
                    %local,
                    %error,
                    attempt,
                    "releasing a loopback range probe round failed; asking again"
                );
            }
        }
    }
}

/// Summarizes an expose into a [`SwitchRequest`] keyed at the remote's switch address, with the
/// host-side listener's port as the record. That is the end the registration wire carries
/// (`ingress_ports`), so the row's publish dimension admits by it. The inside end is not a
/// record: the in-guest relay admits exactly the internal ports its box declared, and the row's
/// declaration never carried it, so demanding it would refuse every mapping whose two ends
/// differ. The gate reads it at application instead ([`published_inside`]) to bound the
/// reply-flow recording. The local must be the loopback the daemon's client binds on and the
/// protocol one the client spells.
fn summarize_expose(body: &[u8]) -> Result<SwitchRequest, RefusedRequest> {
    let malformed = |what: Option<String>| RefusedRequest {
        rule: MALFORMED_PUBLISH_RULE,
        addr: None,
        what,
        reason: "the body is not the JSON shape the daemon's own client sends \
                 for an expose"
            .to_string(),
    };
    let Ok(parsed) = serde_json_lenient::from_slice::<ExposeBody>(body) else {
        return Err(malformed(None));
    };
    let Ok(local_port) = loopback_port(&parsed.local) else {
        return Err(malformed(Some(parsed.local)));
    };
    let Some((remote_addr, _)) = host_port(&parsed.remote) else {
        return Err(malformed(Some(parsed.remote)));
    };
    if !is_client_protocol(&parsed.protocol) {
        return Err(malformed(Some(parsed.protocol)));
    }
    SwitchRequest::of(
        SwitchVerb::Publish,
        remote_addr,
        &[Record::Port(local_port)],
    )
    .ok_or_else(|| malformed(None))
}

/// Summarizes a retraction, keyed at the address the ledger holds for the listener it names
/// ([`PublishedForwards`]), or at the unspecified address when no applied publish names it,
/// which no row holds. The wire carries no address, so the attribution is the gate's.
fn summarize_unexpose(
    body: &[u8],
    forwards: &PublishedForwards,
) -> Result<SwitchRequest, RefusedRequest> {
    let malformed = |what: Option<String>| RefusedRequest {
        rule: MALFORMED_PUBLISH_RULE,
        addr: None,
        what,
        reason: "the body is not the JSON shape the daemon's own client sends \
                 for an unexpose"
            .to_string(),
    };
    let Ok(parsed) = serde_json_lenient::from_slice::<UnexposeBody>(body) else {
        return Err(malformed(None));
    };
    let Ok(listener) = loopback_listener(&parsed.local) else {
        return Err(malformed(Some(parsed.local)));
    };
    let (_, local_port) = listener;
    if !is_client_protocol(&parsed.protocol) {
        return Err(malformed(Some(parsed.protocol)));
    }
    let published_at = forwards.address_of(listener);
    SwitchRequest::of(
        SwitchVerb::Retract,
        published_at.unwrap_or([0, 0, 0, 0]),
        &[Record::Port(local_port)],
    )
    .ok_or_else(|| malformed(None))
}

/// Every record's address is the address the publish is at, and every record's name becomes a
/// name record interned into the decision's dictionary. A name no published row declares gets a
/// fresh index no row holds, and the decision refuses it. Records that disagree about the
/// address do not summarize, because a publish is at one address.
fn summarize_dns_add(
    body: &[u8],
    dictionary: &mut Vec<String>,
) -> Result<SwitchRequest, RefusedRequest> {
    let malformed = |what: Option<String>| RefusedRequest {
        rule: MALFORMED_PUBLISH_RULE,
        addr: None,
        what,
        reason: "the body is not the JSON shape the daemon's own client sends \
                 for a zone-add"
            .to_string(),
    };
    let Ok(parsed) = serde_json_lenient::from_slice::<DnsAddBody>(body) else {
        return Err(malformed(None));
    };
    // The zone is decided before the records: a record is the row's own only inside the box zone.
    if parsed.name != box_zone_name() {
        return Err(malformed(Some(parsed.name)));
    }
    if parsed.records.is_empty() || parsed.records.len() > MAX_ZONE_RECORDS {
        return Err(malformed(None));
    }
    let mut records = Vec::with_capacity(parsed.records.len());
    let mut addr: Option<[u8; 4]> = None;
    for record in &parsed.records {
        let record_addr = Ipv4Addr::from_str(&record.ip)
            .map(|ip| ip.octets())
            .map_err(|_| malformed(Some(record.ip.clone())))?;
        match addr {
            Some(seen) if seen != record_addr => {
                return Err(malformed(Some(record.ip.clone())));
            }
            _ => addr = Some(record_addr),
        }
        if dictionary.len() >= MAX_REQUEST_NAME_INDEX {
            return Err(malformed(Some(record.name.clone())));
        }
        // A name a row already holds is that row's own. The host-qualified form the daemon
        // publishes beside it (`<name>.<host-id>`) dot-extends the held name. The host ids a shared
        // switch answers for are unbounded, so no declaration can carry the qualified form, and the
        // publish maps it onto the held name's index. The dot anchors the match at the name's
        // boundary, so `web` does not swallow `webmail`, and the decision's address keying keeps
        // the mapping the owner's. Any other name gets a fresh index no row holds.
        let index = dictionary
            .iter()
            .position(|held| held == &record.name)
            .or_else(|| {
                dictionary.iter().position(|held| {
                    record
                        .name
                        .strip_prefix(held.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
                })
            })
            .unwrap_or_else(|| {
                dictionary.push(record.name.clone());
                dictionary.len() - 1
            });
        records.push(Record::Name(
            u8::try_from(index).expect("the dictionary is bounded below the index's range"),
        ));
    }
    let addr = addr.unwrap_or([0, 0, 0, 0]);
    SwitchRequest::of(SwitchVerb::PublishName, addr, &records).ok_or_else(|| malformed(None))
}

/// The port of a control body's `local`. The `local` is shape, not decision: the request is keyed
/// at the remote switch address and decided by the port record, and the local only names where
/// the host-side forwarder binds, always loopback.
fn loopback_port(local: &str) -> Result<u16, ()> {
    loopback_listener(local).map(|(_, port)| port)
}

/// The forwarder listener a `local` names, in either of the client's two spellings:
/// `127.0.0.1:<port>` (the daemon's proxy and answerer listeners, and a box on the shared-address
/// interim), or `<lease>:<port>` on an address of the reserved local range (a box's granted
/// publish address, the address a VM node's shared one is granted from, and each round of the
/// range probe). A listener is the pair, not the port: two boxes publishing one port at their
/// own leased addresses are two listeners, and the ledger keys them apart
/// ([`PublishedForwards`]). Anything else is not a body the gate summarizes.
fn loopback_listener(local: &str) -> Result<Listener, ()> {
    let (host, port) = local.rsplit_once(':').ok_or(())?;
    let addr = Ipv4Addr::from_str(host).map_err(|_| ())?;
    if addr != Ipv4Addr::LOCALHOST && !in_reserved_local_range(addr) {
        return Err(());
    }
    let Ok(port) = port.parse::<u16>() else {
        return Err(());
    };
    // Only the client's own spelling: the switch keys a forward by the `local` string, and the
    // box's end unexposes by the spelling the ledger renders ([`forward_revoke::listener_local`]).
    // A padded port would publish a forward the box's end could not unbind.
    if forward_revoke::listener_local(addr.octets(), port) != local {
        return Err(());
    }
    Ok((addr.octets(), port))
}

/// The listener an expose or unexpose body names, for the publish ledger. `None` for a zone-add
/// and for a body that does not parse.
fn forward_listener(verb: ControlVerb, body: &[u8]) -> Option<Listener> {
    let local = match verb {
        ControlVerb::Expose => {
            serde_json_lenient::from_slice::<ExposeBody>(body)
                .ok()?
                .local
        }
        ControlVerb::Unexpose => {
            serde_json_lenient::from_slice::<UnexposeBody>(body)
                .ok()?
                .local
        }
        ControlVerb::DnsAdd => return None,
    };
    loopback_listener(&local).ok()
}

/// The inside port an expose's forward dials, its `remote`'s port. No registration wire carries
/// it, and every client's dial toward the box arrives at it, so it bounds the reply-flow
/// recording ([`PublishedForwards::note_published`]). `None` for a body that does not parse,
/// which the decision already refused.
fn published_inside(body: &[u8]) -> Option<u16> {
    host_port(
        &serde_json_lenient::from_slice::<ExposeBody>(body)
            .ok()?
            .remote,
    )
    .map(|(_, port)| port)
}

/// The protocol a publish names, as the number the reply-flow records are keyed by. The records
/// are keyed by protocol and port together, so a retraction ends the pair the publish opened
/// them at, under the protocol the ledger holds ([`PublishedForwards::note_published`]) rather
/// than the one the retraction spells. `None` for a body that does not parse or a protocol the
/// client does not spell.
fn published_protocol(body: &[u8]) -> Option<u8> {
    let protocol = serde_json_lenient::from_slice::<ExposeBody>(body)
        .ok()?
        .protocol;
    match protocol.as_str() {
        "tcp" => Some(egress::IPPROTO_TCP),
        "udp" => Some(egress::IPPROTO_UDP),
        _ => None,
    }
}

/// The protocol the ledger noted for the publish of the listener the retraction names, not the
/// one the retraction spells. `None` for a body that does not parse or a listener no applied
/// publish names.
fn retracted_protocol(body: &[u8], forwards: &PublishedForwards) -> Option<u8> {
    let parsed = serde_json_lenient::from_slice::<UnexposeBody>(body).ok()?;
    let listener = loopback_listener(&parsed.local).ok()?;
    forwards.protocol_of(listener)
}

/// Whether `addr` falls in [`RESERVED_LOCAL_RANGE`], the block published addresses are granted
/// from. Applies the same membership rule as the daemon's own answerer for a zone record.
fn in_reserved_local_range(addr: Ipv4Addr) -> bool {
    let (network, prefix) = RESERVED_LOCAL_RANGE;
    let host_bits = 32 - u32::from(prefix);
    // A /0 range means every address, and the shift below needs a network part to keep.
    if host_bits >= 32 {
        return true;
    }
    let mask = u32::MAX << host_bits;
    u32::from(network) & mask == u32::from(addr) & mask
}

/// A `<host>:<port>` pair with a dotted-quad host. A bare port, a name or a bracketed IPv6 is not
/// a switch address the gate publishes at.
fn host_port(remote: &str) -> Option<([u8; 4], u16)> {
    let (host, port) = remote.rsplit_once(':')?;
    let addr = Ipv4Addr::from_str(host).ok()?;
    let port = port.parse::<u16>().ok()?;
    Some((addr.octets(), port))
}

/// The publish decision is proto-blind (it decides by ports and names), so the protocol is
/// checked as shape only: one of the client's two spellings.
fn is_client_protocol(protocol: &str) -> bool {
    matches!(protocol, "tcp" | "udp")
}

/// switch → guest on a control connection, untouched. The gate reads the answer's status code into
/// `status`, so a publish the switch refused takes its ledger note back ([`relay_control`]).
async fn copy_switch_to_guest(
    mut switch: OwnedReadHalf,
    mut guest: OwnedWriteHalf,
    status: Arc<OnceLock<u16>>,
) -> io::Result<()> {
    let mut head = Vec::new();
    let mut chunk = [0u8; CONTROL_READ];
    loop {
        let n = switch.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        let read = chunk.get(..n).unwrap_or_default();
        if status.get().is_none() && head.len() < MAX_STATUS_LINE {
            head.extend_from_slice(read);
            if let Some(code) = status_code(&head) {
                let _set = status.set(code);
            }
        }
        guest.write_all(read).await?;
    }
}

const MAX_STATUS_LINE: usize = 256;

fn status_code(head: &[u8]) -> Option<u16> {
    let end = head.iter().position(|&byte| byte == b'\n')?;
    std::str::from_utf8(head.get(..end)?)
        .ok()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// switch → guest on an upgraded connection. Every frame flows on verbatim, because ingress is
/// decided in the guest, with two things done on the way. A DNS reply toward a box is read to pin
/// its answers in the DNS admission table ([`dns_pins`]), and a reply that pins nothing still
/// reaches the box in full. An opening frame (a bare SYN, or a flow's first UDP datagram) toward a
/// registered box at an inside port one of its applied publishes dials is recorded as the box's
/// inbound flow, which lets the box answer through the gate. A mid-stream segment opens nothing.
/// At the box's cap the new flow is refused: the frame is not written and the client's connect
/// fails.
///
/// Frames reach the guest-bound writer through the direction's bounded queue, so a guest that
/// stops reading stalls no shared path. A full queue drops the frame under
/// `ingress-backpressure` ([`QueueDirection::TowardGuest`]) and the leg keeps draining the
/// switch. Framing is as in [`relay_frames_to_switch`], and a claim past the maximum ends the leg
/// rather than reading past the buffer.
#[expect(
    clippy::indexing_slicing,
    reason = "every `frame[..n]` is bounded by the `n > frame.len()` rejection above"
)]
async fn relay_switch_frames_to_guest(
    mut switch: OwnedReadHalf,
    guest: mpsc::Sender<Vec<u8>>,
    table: BoxTable,
    limiter: Arc<DropLimiter>,
    forwards: Arc<PublishedForwards>,
) -> io::Result<()> {
    let mut len_buf = [0u8; 2];
    let mut frame = vec![0u8; max_frame()];
    loop {
        match switch.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let n = u16::from_le_bytes(len_buf) as usize;
        if n == 0 {
            continue;
        }
        if n > frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("switch frame length {n} exceeds max {}", frame.len()),
            ));
        }
        switch.read_exact(&mut frame[..n]).await?;
        // The kernel's clock for this frame, read once, before any lock.
        let now_k = table.kernel_now();
        // The queue's room is taken before anything below observes the frame, because nothing that
        // was not delivered may be observed as though it had been: no pin from an answer the box
        // never saw and no reply-flow record spending a slot under the box's cap. A full queue
        // drops the frame under the backpressure rule, keyed by the destination read off the frame
        // (none for a frame with no IPv4 header, such as an ARP), and the leg keeps draining the
        // switch. A refusal below drops the permit unused, which hands its room back. The kernel
        // reads the frame once, here: a TCP or UDP first fragment without a whole header is dropped
        // and recorded nowhere.
        let (facts, l4) = match toward_guest(&frame[..n], &table) {
            TowardGuest::Drop { dst, rule, cause } => {
                limiter.warn_toward_guest(dst, Who::of(&table, dst), rule, cause);
                continue;
            }
            TowardGuest::Deliver { facts, l4 } => (facts, l4),
        };
        let permit = match guest.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                let addr = l4.as_ref().map(|pkt| pkt.dst.ip().octets());
                limiter.warn_backpressure(QueueDirection::TowardGuest, addr, Who::of(&table, addr));
                continue;
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "the relay's guest writer is gone",
                ));
            }
        };
        // The port is the publish's inside end, not the row's. The row's declared ports are the
        // external host-side listeners, and no frame arrives at the box carrying one. The ledger
        // holds both ends of each applied publish.
        //
        // A bare SYN at a port no publish dials is delivered and noted as refusable, so the reset
        // the in-VM relay answers it with reaches the client whatever the box's egress rules say.
        //
        // The kernel's tables record the frame and decide from that whether it is delivered. The
        // proxy's opening packet (the box egress proxy answers and never opens toward a box), a new
        // flow at the box's reply-table cap, and a frame the box's tables do not take are dropped,
        // and nothing else. Each is said here, as is a record that opened, filled the table or
        // ended others. This sits ahead of the DNS observation because a refused frame is not
        // delivered.
        let published = l4
            .as_ref()
            .is_some_and(|pkt| forwards.inside_published(pkt.dst.ip().octets(), pkt.dst.port()));
        // A frame meeting the configuration's lock or its box's tables'
        // poisoned, or one for a row that has no tables, is recorded nowhere
        // and dropped under the internal rule, with the cause.
        let toward = match table.kernel_ingress(&frame[..n], published, now_k) {
            Ok(toward) => toward,
            Err(unrecorded) => {
                let dst = match &facts {
                    Facts::V4(v) => Some(v.dst.to_be_bytes()),
                    Facts::Arp { .. } | Facts::Other(_) => None,
                };
                let cause = match unrecorded {
                    Unrecorded::Poisoned => InternalCause::Poisoned,
                    Unrecorded::Misrouted => InternalCause::Misrouted,
                };
                limiter.warn_toward_guest(dst, Who::of(&table, dst), INTERNAL_RULE, Some(cause));
                continue;
            }
        };
        let Some((heard, record)) = settle_toward_guest(&toward, l4, &table, &limiter) else {
            continue;
        };
        // A TCP frame delivered at a published port is also noted in the
        // forwarded-flow table: the connection it belongs to rides one of
        // the box's forwards, and the box's end resets it
        // ([`revoke_box_forwards`]).
        if let (Some(pkt), Some(record)) = (&heard, &record)
            && forwards.inside_published(record.switch_addr().octets(), pkt.dst.port())
            && let Some(segment) = kernel_facts::tcp_segment(&facts)
        {
            forwards.flows.observe_toward_box(&segment, Instant::now());
        }
        if toward.observed
            && let Some((pkt, datagram)) = kernel_facts::udp_datagram(&frame[..n], &facts)
        {
            // Nothing the DNS lines say changes the frame.
            let answered = table.kernel_answer_said(
                pkt.src,
                pkt.dst.ip().octets(),
                pkt.dst.port(),
                datagram,
                now_k,
            );
            say_answer(&answered, &table, pkt.dst.ip().octets(), datagram, &limiter);
        }
        // One combined write keeps the length prefix and the frame together
        // even if the guest closes between two writes; the permit taken
        // above guarantees the queue has room for it.
        let mut framed = Vec::with_capacity(2 + n);
        framed.extend_from_slice(&(n as u16).to_le_bytes());
        framed.extend_from_slice(&frame[..n]);
        permit.send(framed);
    }
}

/// guest → switch: reads one length-framed Ethernet frame, decides it against the host-side
/// table ([`guest_frame`]) and hands it to the relay's switch-bound writer only when it is
/// admitted. A dropped frame is not written on and nothing is sent back toward the guest. Its
/// class is said once per source address per rule per interval, so a flood inside the VM does not
/// become a log flood.
#[expect(
    clippy::indexing_slicing,
    reason = "every `frame[..n]` is bounded by the `n > frame.len()` rejection above"
)]
async fn relay_frames_to_switch(
    guest: &mut Prefixed<OwnedReadHalf>,
    switch: &mpsc::Sender<Vec<u8>>,
    table: &BoxTable,
    baseline: &NodePlaneBaseline,
    limiter: &DropLimiter,
    forwards: &PublishedForwards,
    carried: &mut crate::box_registry::RelayCarry,
) -> io::Result<()> {
    let mut len_buf = [0u8; 2];
    let mut frame = vec![0u8; max_frame()];
    let mut first_openings = FirstOpeningDrops::default();
    loop {
        match guest.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let n = u16::from_le_bytes(len_buf) as usize;
        if n == 0 {
            continue;
        }
        // A frame past the MTU-derived maximum would overrun the buffer and means a malformed or
        // hostile peer. The connection comes down: the gate fails closed.
        if n > frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("guest frame length {n} exceeds max {}", frame.len()),
            ));
        }
        guest.read_exact(&mut frame[..n]).await?;
        // The kernel's clock for this frame, read once, before any lock.
        let now_k = table.kernel_now();
        let decided = guest_frame(&frame[..n], table, baseline, now_k);
        if let Some(src) = decided.src {
            test_hooks::after_decided(table, src);
        }
        if decided.marked {
            log_marked_decision(&decided, table, baseline);
        }
        if let Some(at_cap) = decided.at_cap {
            say_at_cap(&decided, at_cap, table);
        }
        let admitted = match decided.verdict {
            Ok(admitted) => admitted,
            // Each line below whose source a row can hold names the box that row holds beside the
            // address, because the address alone means nothing once the box is gone. [`Who`] reads
            // the row only for a line the limiter lets through and names no box for the node
            // address.
            Err(GateDrop::SwitchControlSurface { src, .. }) => {
                limiter.warn_switch_surface(src, Who::decided(table, &decided), decided.port);
                continue;
            }
            Err(GateDrop::Infrastructure { src, dst, .. }) => {
                limiter.warn_infrastructure(src, Who::decided(table, &decided), dst, decided.port);
                continue;
            }
            Err(GateDrop::HostAlias { src, row, .. }) => {
                limiter.warn_host_alias(src, Who::decided(table, &decided), decided.port, row);
                continue;
            }
            Err(GateDrop::BoxName { src, dst, .. }) => {
                limiter.warn_box_name(
                    src,
                    Who::decided(table, &decided),
                    dst,
                    Who::of(table, Some(dst)),
                    decided.port,
                );
                continue;
            }
            Err(GateDrop::ProxyLane { src, dst, .. }) => {
                // The node plane and the `host_ip` cohort raise this drop from the node address,
                // which names no one box, so that line names none.
                limiter.warn_proxy_lane(src, Who::decided(table, &decided), dst, decided.port);
                continue;
            }
            Err(GateDrop::UnregisteredSource { src }) => {
                // The line can point a host at a remedy: an applied switch request that named the
                // address (a port publish or only a zone name) shows a live namespace holds the
                // lease, so the box predates host registration and its line says to restart it. A
                // source no request named takes the generic line. Both drop the frame the same way:
                // the request informs the line, never the verdict.
                if forwards.lease_live_at(src) {
                    limiter.warn_live_lease(src);
                } else {
                    limiter.warn_unregistered(src);
                }
                continue;
            }
            Err(GateDrop::NodePlaneUnpinned { src, dst, .. }) => {
                let opening = FirstOpeningDrops::is_opening(decided.l4.as_ref());
                first_openings.note(NODE_PLANE_UNPINNED_RULE, src, dst, decided.port, opening);
                limiter.warn_node_plane_unpinned(src, dst, decided.port);
                continue;
            }
            Err(GateDrop::HostIpUnbounded {
                src, dst, resident, ..
            }) => {
                let opening = FirstOpeningDrops::is_opening(decided.l4.as_ref());
                first_openings.note(HOST_IP_BOXES_RULE, src, dst, decided.port, opening);
                limiter.warn_host_ip_unbounded(src, dst, decided.port, resident);
                continue;
            }
            Err(GateDrop::Verdict(reason @ DropReason::UndeclaredSubnet { dst, .. })) => {
                limiter.warn_undeclared_subnet(
                    decided.src,
                    Who::decided(table, &decided),
                    dst,
                    decided.port,
                    reason.rule(),
                );
                continue;
            }
            Err(GateDrop::DenyAllDns { src }) => {
                // The query is dropped by not being written on, silently toward the guest, before
                // any resolver beyond the box sees the name. The line names the question, read for
                // the line alone after the kernel decided.
                let payload = decided
                    .facts
                    .as_ref()
                    .and_then(|facts| kernel_facts::udp_datagram(&frame[..n], facts))
                    .map(|(_, payload)| payload);
                // The row at the source names the line only while it is the
                // one the frame was decided for.
                let decided_row = decided.decided_for.row.as_ref().map(|row| row.generation());
                match table
                    .by_source(src)
                    .filter(|row| Some(row.generation()) == decided_row)
                {
                    Some(record) => {
                        limiter.warn_deny_all_query(&dns_pins::deny_all_line(record, payload));
                    }
                    None => {
                        limiter.emit(Some(src), Who::decided(table, &decided), DENY_ALL_DNS_RULE);
                    }
                }
                continue;
            }
            Err(dropped @ GateDrop::UnmatchedDnsName { src }) => {
                // The query is dropped silently toward the guest, as for deny-all. The line names
                // the question, read again for the line.
                let payload = decided
                    .facts
                    .as_ref()
                    .and_then(|facts| kernel_facts::udp_datagram(&frame[..n], facts))
                    .map(|(_, payload)| payload);
                let declared = decided
                    .decided_for
                    .row
                    .as_ref()
                    .map_or(&[][..], |row| row.allow_dns_hosts());
                let (name, query_type) = dns_pins::unmatched_question(declared, payload)
                    .unwrap_or_else(|| ("<unparseable>".to_string(), None));
                limiter.warn_resolver_drop(
                    src,
                    Who::decided(table, &decided),
                    dropped.rule(),
                    Some((&name, query_type)),
                );
                continue;
            }
            Err(dropped @ GateDrop::ResolverTcp { src, .. }) => {
                limiter.warn_resolver_drop(
                    src,
                    Who::decided(table, &decided),
                    dropped.rule(),
                    None,
                );
                continue;
            }
            Err(GateDrop::Internal { src, dst, cause }) => {
                limiter.warn_internal(src, Who::decided(table, &decided), dst, cause);
                continue;
            }
            Err(GateDrop::CohortDenyAllDns { src }) => {
                // The cohort's refusal: the same line without a box, since
                // the node address names none of the members.
                let payload = decided
                    .facts
                    .as_ref()
                    .and_then(|facts| kernel_facts::udp_datagram(&frame[..n], facts))
                    .map(|(_, payload)| payload);
                let (name, query_type, outside_zone) = dns_pins::deny_all_question(payload);
                limiter.warn_cohort_deny_all_query(src, &name, query_type, outside_zone);
                continue;
            }
            Err(dropped) => {
                limiter.emit(decided.src, Who::decided(table, &decided), dropped.rule());
                continue;
            }
        };
        // Whatever admitted the frame, its source address was live traffic on this connection, and
        // this connection's end retires it. The node plane's own address is the exception: its row
        // is the host's registration for the VM's lifetime
        // ([`BoxRegistry::register_node_namespace`]), not a box's row that goes with its shuttle
        // connection, and nothing would give the address its reach back. The drainer must never see
        // it, or one relay's end would leave the daemon frameless and unpublishable for the rest of
        // the VM's life.
        let src = match admitted {
            GateAdmit::Baseline | GateAdmit::Row | GateAdmit::ProxyLane | GateAdmit::HostIpBox => {
                decided.src
            }
        };
        if let Some(src) = src
            && src != baseline.node_addr()
        {
            // The row's switch address is quarantined at its withdrawal
            // from here on: this connection may now key state by it. The
            // mark is once per row, not per source: a row reinstated while
            // this relay carries its box is marked again.
            // Only the row the frame was decided for is marked.
            if let Some(row) = &decided.decided_for.row {
                table.carry(src, row.generation(), carried);
            }
        }
        // The datagram is read only for a UDP frame headed to the resolver's port: UDP is most of a
        // box's traffic and DNS a sliver of it.
        let dns = decided
            .facts
            .as_ref()
            .filter(|_| {
                decided.l4.as_ref().is_some_and(|l4| {
                    l4.proto == egress::IPPROTO_UDP && l4.dst.port() == RESOLVER_PORT
                })
            })
            .and_then(|facts| kernel_facts::udp_datagram(&frame[..n], facts));
        // One combined write keeps the length prefix and the frame together even if the switch
        // closes between two writes. The queue keeps this leg reading when the switch stops
        // reading: a frame it has no room for is dropped under the backpressure rule. The
        // observations below happen only for a frame the queue took, because a dropped frame never
        // reaches the switch and no reply comes back for it. The source's attribution above is
        // kept: policy admitted the frame, so the address was live on this connection either way.
        let mut framed = Vec::with_capacity(2 + n);
        framed.extend_from_slice(&(n as u16).to_le_bytes());
        framed.extend_from_slice(&frame[..n]);
        match switch.try_send(framed) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                limiter.warn_backpressure(
                    QueueDirection::TowardSwitch,
                    decided.src,
                    Who::decided(table, &decided),
                );
                continue;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "the relay's switch writer is gone",
                ));
            }
        }
        // A box's segment on a connection one of its forwards carries moves
        // the sequence number a reset at its end is built at. The table
        // updates only a connection the switch's side opened, so any other
        // TCP frame costs one lookup and records nothing.
        if let Some(segment) = decided.facts.as_ref().and_then(kernel_facts::tcp_segment) {
            forwards.flows.observe_from_box(&segment, Instant::now());
        }
        // The box's own DNS query, just admitted to the switch, is recorded as its outstanding
        // question, so the only reply that can pin is one that answers it. This sits after the
        // enqueue because only a frame the queue took is recorded.
        if let Some((query, datagram)) = dns {
            let standard = standard_query(datagram);
            // Nothing the lines say changes the frame.
            if let Some(src) = decided.src {
                say_question(table, &decided, src, &query, datagram, standard, now_k);
            }
        }
    }
}

/// The egress default's rollout phase, read by the publish decision and by the handling of an
/// undeclared row, so one constant moves both. It governs only a box's declared egress: the
/// frame-level drop of a source no row holds is unconditional and reaches no phase, so such a
/// source never leaves the VM whatever this constant says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnregisteredSourcePhase {
    /// The coming default is announced, not binding: an absent egress section still allows all, and
    /// a publish at an in-plan address no row holds is applied under the interim, on its own
    /// rate-limited line. Constructed only by tests, since [`UNREGISTERED_SOURCE_PHASE`] is
    /// [`UnregisteredSourcePhase::InForce`].
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "constructed only by the tests that pin the announced arm; the shipped \
                      constant is InForce"
        )
    )]
    Announced,
    /// The default binds: a row with no egress section reaches nothing outside itself, and only a
    /// published namespace's own records publish.
    InForce,
}

impl UnregisteredSourcePhase {
    /// The value the gate's start-up line logs under `undeclared_box_default`.
    fn as_str(self) -> &'static str {
        match self {
            Self::Announced => "announced",
            Self::InForce => "in force",
        }
    }

    /// The publish decision's own phase shape ([`EgressDefaultPhase`]), so the publish half and the
    /// undeclared-row half read one phase.
    pub(crate) fn into_sessions_phase(self) -> EgressDefaultPhase {
        match self {
            Self::Announced => EgressDefaultPhase::Announced,
            Self::InForce => EgressDefaultPhase::InForce,
        }
    }
}

/// The phase this build ships: in force. It does not touch the frame-level drop of an
/// unregistered source, which reads no phase. Production reaches [`EgressGate::spawn`] and no
/// other constructor, so a shipped gate runs this phase. Tests pin the announced arm through
/// [`EgressGate::spawn_with_phase`].
pub(crate) const UNREGISTERED_SOURCE_PHASE: UnregisteredSourcePhase =
    UnregisteredSourcePhase::InForce;

// The host gate's phase and the guest daemon's (`boxes::EGRESS_DEFAULT_PHASE`) are one rollout.
// If only one flipped, the host could allow what the guest denies, and after an escape only the
// host side holds. The build refuses that split.
const _: () = assert!(
    matches!(
        (UNREGISTERED_SOURCE_PHASE, boxes::EGRESS_DEFAULT_PHASE),
        (
            UnregisteredSourcePhase::Announced,
            boxes::EgressDefaultPhase::Announced
        ) | (
            UnregisteredSourcePhase::InForce,
            boxes::EgressDefaultPhase::InForce
        )
    ),
    "flip both constants together: minvmd's UNREGISTERED_SOURCE_PHASE and \
     boxes::EGRESS_DEFAULT_PHASE are one egress-default rollout"
);

/// How the gate admitted one frame: the node-plane baseline set, a published namespace's own
/// rules, or a row's declared credentialed lane. A source the plan could have leased but no row
/// holds is none of these: it is dropped, and the relay says so on its own line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateAdmit {
    /// The node-plane baseline's compiled set admitted the frame: its source is the in-VM daemon's
    /// own address and the destination is inside the node plane's categories. A deny-all box's row
    /// must not override it.
    Baseline,
    /// A published namespace's row admitted the frame under its own rules. The
    /// undeclared-destination drop for a row that declared DNS hosts is decided beside them by the
    /// DNS admission table ([`crate::net::dns_pins`]). A frame whose five-tuple exactly reverses a
    /// live inbound flow the gate recorded at one of the box's published ports is also the row's,
    /// decided by the kernel's reply-flow table ahead of every rule.
    Row,
    /// TCP to `bep_host::PROXY_PORT` at the Box Egress Proxy's address, from a row that declared a
    /// credentialed upstream. The listener is the lane's own infrastructure, reached by declaring
    /// the upstream, so a deny-all row's frame to it passes where the same frame elsewhere does
    /// not. Nothing the guest says grants a lane, and it opens none of the address's other ports or
    /// protocols.
    ProxyLane,
    /// A resident `host_ip` box's rules admitted a frame from the node address that wears the box
    /// mark. Root in the guest can mark any frame, so the mark only says which rules decide it: the
    /// union of the resident `host_ip` boxes' rules ([`BoxTable::host_ip_boxes`]).
    HostIpBox,
}

/// The rule a box-marked frame from the node address drops under when no
/// resident `host_ip` box's rules admit it, or when no `host_ip` box is
/// resident: the rate-limit key and the drop line's `rule_matched`.
pub(crate) const HOST_IP_BOXES_RULE: &str = shared_name(netcore::report::HOST_IP_BOXES);

/// Sources one relay keeps a first-opening-drop latch for ([`FirstOpeningDrops`]). Past the bound
/// no new source is named, and the rate-limited drop line still covers it.
const FIRST_OPENING_DROP_SOURCES: usize = 64;

/// The first dropped opening packet, logged once per rule and source address on this relay. The
/// rate-limited drop line can name a later frame, or an ACK, in place of the packet that opened
/// the connection. A `host_ip` drop leaves from the node address shared with the node plane, so
/// the latch does not name a box.
#[derive(Debug, Default)]
struct FirstOpeningDrops {
    seen: std::collections::HashSet<(&'static str, [u8; 4])>,
}

impl FirstOpeningDrops {
    /// Whether `l4` opens a connection: a TCP SYN with no ACK, or a UDP
    /// datagram, which has no handshake to open with.
    fn is_opening(l4: Option<&dns_pins::L4Packet>) -> bool {
        l4.is_some_and(|pkt| match pkt.proto {
            egress::IPPROTO_TCP => {
                pkt.tcp_flags & egress::TCP_SYN != 0 && pkt.tcp_flags & egress::TCP_ACK == 0
            }
            egress::IPPROTO_UDP => true,
            _ => false,
        })
    }

    /// Logs the drop of an opening packet from `src` under `rule`, the
    /// first time this relay drops one from that source under that rule.
    /// Returns whether a line was written.
    fn note(
        &mut self,
        rule: &'static str,
        src: [u8; 4],
        dst: [u8; 4],
        dst_port: Option<u16>,
        opening: bool,
    ) -> bool {
        if !opening
            || self.seen.len() >= FIRST_OPENING_DROP_SOURCES
            || !self.seen.insert((rule, src))
        {
            return false;
        }
        tracing::warn!(
            source = %Ipv4Addr::from(src),
            destination = %Ipv4Addr::from(dst),
            port = dst_port.map(port_text).map(tracing::field::display),
            rule_matched = rule,
            "dropped the first opening packet leaving the VM under this rule from this source \
             address; later drops under this rule from this source are only in the \
             rate-limited drop line",
        );
        true
    }
}

/// A retransmitted SYN notes the connect afresh and the refusal follows the SYN at once, so the
/// window only has to outlast one relay round trip.
pub(crate) const REFUSAL_WINDOW: Duration = Duration::from_secs(5);

/// An eighth of the per-box cap, so a single client flooding SYNs at unpublished ports cannot
/// take every note and leave another client's connect to time out.
pub(crate) const REFUSAL_NOTES_PER_SOURCE: usize = egress::REPLY_MAX_FLOWS_PER_BOX / 8;

/// The debug line for `ended` inbound-flow records leaving a box's table: a window that passed,
/// a close or a retraction.
fn note_flows_ended(record: &BoxRecord, ended: usize, why: &str) {
    if ended > 0 {
        tracing::debug!(
            switch_addr = %record.switch_addr(),
            namespace = %record.name(),
            ended,
            why,
            "ended inbound-flow records"
        );
    }
}

/// How many times a frame to the host alias reads the exposure list, hands
/// it over and asks the kernel, when another frame handed over a different
/// list in between. When every round finds the configuration holding
/// another list, the frame is dropped under [`INTERNAL_RULE`].
const ALIAS_ASKS: usize = 3;

/// How many times a frame a guest sent is asked of the kernel when a
/// record the registry holds (the row at its source, and for a marked frame
/// from the node address the resident `host_ip` boxes' record) is not the
/// one the kernel's answer was made for. When the second answer is not for
/// the records held either, the frame is dropped under [`INTERNAL_RULE`].
const ROW_ASKS: usize = 2;

/// Seams where a test changes the configuration between the gate's reads of one frame. Each does
/// nothing outside tests.
mod test_hooks {
    use crate::box_registry::BoxTable;

    #[cfg(test)]
    pub(super) type SourceHook = Box<dyn FnMut(&BoxTable, [u8; 4])>;

    #[cfg(test)]
    pub(super) type TableHook = Box<dyn FnMut(&BoxTable)>;

    #[cfg(test)]
    thread_local! {
        /// Run after the kernel's answer for a frame is copied out and before
        /// the registry's row at its source is read.
        pub(super) static BETWEEN_READS: std::cell::RefCell<Option<SourceHook>> =
            const { std::cell::RefCell::new(None) };
        /// Run after a frame to the host alias hands over the exposure list
        /// it read, before it asks the kernel again.
        pub(super) static AFTER_EXPOSURES_PUSHED: std::cell::RefCell<Option<TableHook>> =
            const { std::cell::RefCell::new(None) };
        /// Run on the relay after a frame a guest sent is decided, before
        /// anything is recorded for it.
        pub(super) static AFTER_DECIDED: std::cell::RefCell<Option<SourceHook>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn between_reads(table: &BoxTable, src: [u8; 4]) {
        #[cfg(test)]
        BETWEEN_READS.with_borrow_mut(|hook| {
            if let Some(hook) = hook {
                hook(table, src);
            }
        });
        #[cfg(not(test))]
        let _ = (table, src);
    }

    pub(super) fn after_exposures_pushed(table: &BoxTable) {
        #[cfg(test)]
        AFTER_EXPOSURES_PUSHED.with_borrow_mut(|hook| {
            if let Some(hook) = hook {
                hook(table);
            }
        });
        #[cfg(not(test))]
        let _ = table;
    }

    pub(super) fn after_decided(table: &BoxTable, src: [u8; 4]) {
        #[cfg(test)]
        AFTER_DECIDED.with_borrow_mut(|hook| {
            if let Some(hook) = hook {
                hook(table, src);
            }
        });
        #[cfg(not(test))]
        let _ = (table, src);
    }
}

fn rule_name(rule: u8) -> &'static str {
    netcore::report::NAMES
        .get(usize::from(rule))
        .copied()
        .unwrap_or("internal")
}

/// The gate's decision for one frame a guest sent ([`guest_frame`]), with
/// what the relay acts on beside it and what the drop lines name.
struct GuestFrame {
    verdict: Result<GateAdmit, GateDrop>,
    /// What the kernel read of the frame; `None` for bytes that are no
    /// frame or carry a short transport header.
    facts: Option<Facts>,
    /// The frame's TCP or UDP addressing on a first fragment with a whole
    /// header, built from the kernel's reading, for the daemon's own tables.
    l4: Option<dns_pins::L4Packet>,
    src: Option<[u8; 4]>,
    dst: Option<[u8; 4]>,
    /// The destination port, when the frame is TCP or UDP with a whole
    /// header on a first fragment; `None` for a frame that has no port.
    port: Option<u16>,
    /// The frame wears the host-address boxes' mark.
    marked: bool,
    /// The registry records the frame was decided for; the relay records
    /// what it observes of the frame for them alone.
    decided_for: DecidedFor,
    /// The frame was admitted on a DNS window alone because the table's
    /// flows were at their capacity.
    at_cap: Option<AtCap>,
}

impl GuestFrame {
    /// The record a line about the frame names: the one it was decided for
    /// (the resident `host_ip` boxes' for a marked frame from the node
    /// address, the row at its source otherwise), while the registry holds it
    /// there; none once it holds another.
    fn named(&self, table: &BoxTable) -> Option<Arc<BoxRecord>> {
        let from_node = self.src == Some(table.subnet().daemon_ip().octets());
        let (decided, held) = if self.marked && from_node {
            (self.decided_for.cohort.as_ref(), table.host_ip_cohort())
        } else {
            (
                self.decided_for.row.as_ref(),
                self.src.and_then(|src| table.by_source(src)),
            )
        };
        let generation = decided?.generation();
        held.filter(|record| record.generation() == generation)
    }

    /// A drop decided before the frame was routed: nothing of it was read
    /// for the daemon's tables.
    fn unrouted(verdict: Result<GateAdmit, GateDrop>, src: Option<[u8; 4]>) -> Self {
        Self {
            verdict,
            facts: None,
            l4: None,
            src,
            dst: None,
            port: None,
            marked: false,
            decided_for: DecidedFor::default(),
            at_cap: None,
        }
    }
}

/// The registry records a frame a guest sent was decided for, each the one
/// the kernel's answer was made for ([`guest_frame`]).
#[derive(Default)]
struct DecidedFor {
    /// The row at the frame's source; `None` when no row holds it.
    row: Option<Arc<BoxRecord>>,
    /// The resident `host_ip` boxes' record, for a marked frame from the
    /// node address; `None` for every other frame, and while no resident
    /// box declares a DNS host.
    cohort: Option<Arc<BoxRecord>>,
}

impl DecidedFor {
    /// The records' generations, as the kernel's tables are keyed by them ([`AskedFor`]).
    fn asked(&self) -> AskedFor {
        let generation = |record: &Option<Arc<BoxRecord>>| record.as_ref().map(|r| r.generation());
        AskedFor {
            row: generation(&self.row),
            cohort: generation(&self.cohort),
        }
    }
}

/// Decides one frame a guest sent (`bytes`) on the kernel's tables ([`ask_kernel`]) at the
/// frame's one instant `now`. Bytes that are no frame, or carry a short transport header, drop
/// under the kernel's rule, a stray source under its own, and a resolver query from a row or the
/// cohort that names nothing under [`DENY_ALL_DNS_RULE`] before any table is asked. Every other
/// frame is the outcome of the kernel's judge for its kind, turned into the gate's terms
/// ([`outcome_verdict`]). The daemon reads no byte of the frame to decide, except to narrow a
/// frame the kernel passed to the resolver from a row that restricts names
/// ([`resolver_narrowing`]), which only ever drops.
///
/// The decision stands only for the records the registry holds when it is read here: the row at
/// the frame's source and, for a marked frame from the node address, the resident `host_ip`
/// boxes' record. When one is not the record the kernel decided for, the frame is asked again
/// once at the same instant, and when the second decision is not for the held records either the
/// frame is dropped under [`INTERNAL_RULE`]. A superseded decision wrote only to the tables of
/// the row it was made for, which left the configuration, so nothing is recorded in the tables of
/// the row now at the address.
fn guest_frame(
    bytes: &[u8],
    table: &BoxTable,
    baseline: &NodePlaneBaseline,
    now: netcore::time::Instant,
) -> GuestFrame {
    let mut asks = 0;
    let (decided, decided_for) = loop {
        let decided = match ask_kernel(bytes, table, baseline, now) {
            Ok(decided) => decided,
            Err(dropped) => {
                let src = match dropped {
                    GateDrop::Internal { src, .. } => src,
                    _ => None,
                };
                return GuestFrame::unrouted(Err(dropped), src);
            }
        };
        let First::Frame { frame, facts, .. } = decided.first else {
            break (decided, DecidedFor::default());
        };
        let src = frame.sent.src.to_be_bytes();
        test_hooks::between_reads(table, src);
        // The records the decision was made for must be the ones the registry holds now, because
        // their tables are the ones the decision wrote and the relay records in. The cohort is read
        // for a marked frame from the node address alone.
        let row = table.by_source(src);
        let cohort_frame = marked_from_node(&facts, frame.dscp, src, table);
        let cohort = if cohort_frame {
            table.host_ip_cohort()
        } else {
            None
        };
        let generation = |record: &Option<Arc<BoxRecord>>| record.as_ref().map(|r| r.generation());
        if generation(&row) == decided.asked.row
            && (!cohort_frame || generation(&cohort) == decided.asked.cohort)
        {
            break (decided, DecidedFor { row, cohort });
        }
        asks += 1;
        if asks == ROW_ASKS {
            let dst = match frame.sent.kind {
                SentKind::V4 { dst, .. } => Some(dst.to_be_bytes()),
                SentKind::Arp => None,
            };
            let dropped = GateDrop::Internal {
                src: Some(src),
                dst,
                cause: InternalCause::RowChanged,
            };
            return GuestFrame::unrouted(Err(dropped), Some(src));
        }
    };
    let (frame, facts, arm) = match decided.first {
        First::NotAFrame(why) => {
            let rule = rule_name(netcore::report::not_a_frame(why));
            return GuestFrame::unrouted(Err(GateDrop::NotAFrame { rule }), None);
        }
        First::ShortHeader => {
            // The source, for the line alone, from the kernel's own reading.
            let src = match netcore::frame::parse_frame(bytes) {
                Facts::V4(v) => Some(v.src.to_be_bytes()),
                Facts::Arp { .. } | Facts::Other(_) => None,
            };
            return GuestFrame::unrouted(Err(GateDrop::ShortHeader { src }), src);
        }
        First::Frame {
            frame, facts, arm, ..
        } => (frame, facts, arm),
    };
    let src = frame.sent.src.to_be_bytes();
    let (dst, port) = match frame.sent.kind {
        SentKind::V4 { dst, l4, .. } => (Some(dst.to_be_bytes()), l4.map(|ports| ports.dport)),
        SentKind::Arp => (None, None),
    };
    let marked = matches!(facts, Facts::V4(_)) && frame.dscp == egress::BOX_COHORT_DSCP;
    let l4 = kernel_facts::l4_packet(&facts);
    let mut decided_frame = GuestFrame {
        verdict: Err(GateDrop::Internal {
            src: Some(src),
            dst,
            cause: InternalCause::Misrouted,
        }),
        facts: Some(facts),
        l4,
        src: Some(src),
        dst,
        port,
        marked,
        decided_for,
        at_cap: decided.at_cap,
    };
    let dst_port = port.unwrap_or(0);
    decided_frame.verdict = match (arm, decided.outcome) {
        (Arm::RowDns(_), _) => Err(GateDrop::DenyAllDns { src }),
        (Arm::CohortDns, _) => Err(GateDrop::CohortDenyAllDns { src }),
        (Arm::Refused(Stray::ControlSurface), _) => {
            Err(GateDrop::SwitchControlSurface { src, dst_port })
        }
        (Arm::Refused(Stray::Unregistered), _) => Err(GateDrop::UnregisteredSource { src }),
        (Arm::Refused(Stray::Unknown), _) => Err(GateDrop::UnknownSource { src }),
        (_, Some(outcome)) => outcome_verdict(outcome, src, &decided_frame, decided.members, table),
        (_, None) => Err(GateDrop::Internal {
            src: Some(src),
            dst,
            cause: InternalCause::Misrouted,
        }),
    };
    // After the kernel's answer, and after the guard that checks the gate's
    // reading of it: a frame the kernel passed may still be dropped here,
    // and nothing the kernel refused is passed.
    if decided_frame.verdict.is_ok()
        && let Some(dropped) = resolver_narrowing(&decided_frame, bytes, table)
    {
        decided_frame.verdict = Err(dropped);
    }
    decided_frame
}

/// The gate's own narrowing of what a row that restricts names may send its resolver, applied to
/// a frame the kernel passed. `Some` is the drop. It only ever drops, so it never passes a frame
/// the kernel refused, and it runs after [`outcome_verdict`]'s guard.
///
/// Only a TCP or UDP frame to the resolver's port at the gateway, from the row the frame was
/// decided for, is read, and only when that row is deny-all or declared `egress.allow_dns_hosts`:
///
/// * A TCP segment is dropped, whatever it carries ([`GateDrop::ResolverTcp`]). A box sends a
///   query over TCP only after a truncated UDP answer, and for such a row that lookup is not
///   served.
/// * A UDP datagram from a row that declared `allow_dns_hosts` is dropped unless every question
///   is in class IN and names a declared name or a box-zone name ([`dns_pins::unmatched_question`],
///   [`GateDrop::UnmatchedDnsName`]). A deny-all row's UDP queries are the kernel's to decide.
///
/// A row with neither, the node's row among them, is not read: a box with unrestricted egress
/// resolves every name.
fn resolver_narrowing(frame: &GuestFrame, bytes: &[u8], table: &BoxTable) -> Option<GateDrop> {
    let row = frame.decided_for.row.as_ref()?;
    let deny_all = row.is_deny_all();
    let declared = row.allow_dns_hosts();
    if !deny_all && declared.is_empty() {
        return None;
    }
    let src = frame.src?;
    let l4 = frame.l4.as_ref()?;
    if l4.dst.ip().octets() != table.gateway() || l4.dst.port() != RESOLVER_PORT {
        return None;
    }
    match l4.proto {
        egress::IPPROTO_TCP => Some(GateDrop::ResolverTcp { src, deny_all }),
        egress::IPPROTO_UDP if !deny_all => {
            let payload = frame
                .facts
                .as_ref()
                .and_then(|facts| kernel_facts::udp_datagram(bytes, facts))
                .map(|(_, payload)| payload);
            dns_pins::unmatched_question(declared, payload)
                .map(|_| GateDrop::UnmatchedDnsName { src })
        }
        _ => None,
    }
}

/// Whether a frame a guest sent wears the host-address boxes' mark and the
/// node's address: the resident `host_ip` boxes' frame, whose DNS question
/// and pins are theirs.
fn marked_from_node(facts: &Facts, dscp: u8, src: [u8; 4], table: &BoxTable) -> bool {
    matches!(facts, Facts::V4(_))
        && dscp == egress::BOX_COHORT_DSCP
        && src == table.subnet().daemon_ip().octets()
}

/// The kernel's decision for a frame a guest sent at the frame's instant `now`, with the number
/// of resident `host_ip` boxes and the registry records it was made for
/// ([`crate::net::kernel_config::Decided`]). A frame to the host alias is decided on a
/// configuration that holds the exposure list this frame read, under the read lock. When the
/// configuration holds another list, nothing is decided and no table is touched: the lock is
/// released, the list is handed over and the frame is asked again. When [`ALIAS_ASKS`] rounds all
/// find another list, the frame is dropped under [`INTERNAL_RULE`] and recorded nowhere.
///
/// Every frame to the alias reads the exposure table, those whose arm reads no list included (a
/// frame without ports, and the node's at a fetch port its baseline opens, which the kernel's
/// `alias_open` answers before the list). Such a frame pays for the read though its answer does
/// not depend on it.
///
/// A frame that meets the configuration's lock poisoned is dropped under [`INTERNAL_RULE`]
/// ([`InternalCause::Poisoned`]).
fn ask_kernel(
    bytes: &[u8],
    table: &BoxTable,
    baseline: &NodePlaneBaseline,
    now: netcore::time::Instant,
) -> Result<Decided, GateDrop> {
    let decided = table
        .decide_egress(bytes, None, now)
        .map_err(|Poisoned| poisoned_drop(bytes))?;
    if let Some(decided) = decided {
        return Ok(decided);
    }
    for _ in 0..ALIAS_ASKS {
        let open = alias_exposures(table, baseline);
        let decided = table
            .decide_egress(bytes, Some(&open), now)
            .map_err(|Poisoned| poisoned_drop(bytes))?;
        if let Some(decided) = decided {
            return Ok(decided);
        }
        table.push_exposures(&open);
        test_hooks::after_exposures_pushed(table);
    }
    // Only a frame to the alias is left undecided; its source is the
    // kernel's own reading of it.
    let src = match netcore::frame::parse_frame(bytes) {
        Facts::V4(v) => Some(v.src.to_be_bytes()),
        Facts::Arp { .. } | Facts::Other(_) => None,
    };
    Err(GateDrop::Internal {
        src,
        dst: Some(table.subnet().host_alias().octets()),
        cause: InternalCause::ExposuresChanged,
    })
}

/// The drop of a frame a guest sent that met a lock it is decided under
/// poisoned: its source and destination are the kernel's own reading of it,
/// taken without the lock, and `None` for bytes that carry no IPv4 header.
fn poisoned_drop(bytes: &[u8]) -> GateDrop {
    let (src, dst) = match netcore::frame::parse_frame(bytes) {
        Facts::V4(v) => (Some(v.src.to_be_bytes()), Some(v.dst.to_be_bytes())),
        Facts::Arp { .. } | Facts::Other(_) => (None, None),
    };
    GateDrop::Internal {
        src,
        dst,
        cause: InternalCause::Poisoned,
    }
}

/// The host exposures the exposure table opens at the alias while Minimal's own listeners hold
/// their ports, read where the frame path reads them. The table stats its file at most once a
/// second, and says once each entry a listener shadows.
fn alias_exposures(
    table: &BoxTable,
    baseline: &NodePlaneBaseline,
) -> Arc<[host_exposures::HostExposure]> {
    let node = table.by_source(table.subnet().daemon_ip().octets());
    let held = host_exposures::minimal_listeners(
        node.as_deref().map_or(&[][..], BoxRecord::admitted_ports),
        baseline.alias_ports(),
        baseline::ALIAS_FETCH_PROTOCOL,
    );
    baseline.host_exposure_ports(&held)
}

/// The kernel's whole decision for a frame a guest sent, in the gate's terms: the admit, or the
/// drop the lines take. `src` is the frame's source as the kernel read it, `frame` what
/// egress_first read of the frame, and `members` the resident `host_ip` boxes. Whether the frame
/// passes is the kernel's to say (`finish::admits`): where [`outcome_line`] differs from it the
/// frame is dropped ([`agreed`]).
fn outcome_verdict(
    outcome: netcore::finish::Outcome,
    src: [u8; 4],
    frame: &GuestFrame,
    members: usize,
    table: &BoxTable,
) -> Result<GateAdmit, GateDrop> {
    let line = outcome_line(outcome, src, frame, members, table);
    agreed(
        line,
        netcore::finish::admits(outcome),
        outcome,
        src,
        frame.dst,
    )
}

/// How many frames the gate dropped because its own match and the network
/// kernel differed on whether the frame passes.
static DISAGREED: AtomicU64 = AtomicU64::new(0);

/// Says as an error, and counts, that the gate's own match gave `what`
/// another fate than the kernel's function, which says `passes`.
fn say_disagreed(what: &dyn std::fmt::Debug, passes: bool) {
    let count = DISAGREED.fetch_add(1, Ordering::Relaxed) + 1;
    tracing::error!(
        outcome = ?what,
        kernel_passes = passes,
        disagreed = count,
        "the gate's own match and the network kernel differ on whether a frame passes; \
         the frame is dropped"
    );
}

/// `line` when it passes the frame exactly when the kernel does (`passes`,
/// from `finish::admits`). Otherwise the gate's match is at fault, not the
/// kernel's step: the frame is dropped under [`INTERNAL_RULE`] with
/// [`InternalCause::Disagreed`], said as an error and counted.
fn agreed(
    line: Result<GateAdmit, GateDrop>,
    passes: bool,
    outcome: netcore::finish::Outcome,
    src: [u8; 4],
    dst: Option<[u8; 4]>,
) -> Result<GateAdmit, GateDrop> {
    if line.is_ok() == passes {
        return line;
    }
    say_disagreed(&outcome, passes);
    Err(GateDrop::Internal {
        src: Some(src),
        dst,
        cause: InternalCause::Disagreed,
    })
}

/// `line`, the relay's own answer to whether a frame toward a guest is
/// delivered, when the kernel gives the same for what the frame did to its
/// box's tables (`ingress::delivers`). Otherwise the frame is dropped, said
/// as an error and counted.
fn delivery_agreed(line: bool, seen: Seen) -> bool {
    let delivers = netcore::ingress::delivers(seen);
    if line == delivers {
        return line;
    }
    say_disagreed(&seen, delivers);
    false
}

/// An outcome's admit by its kind, or its drop with what the line names.
fn outcome_line(
    outcome: netcore::finish::Outcome,
    src: [u8; 4],
    frame: &GuestFrame,
    members: usize,
    table: &BoxTable,
) -> Result<GateAdmit, GateDrop> {
    use netcore::cohort::CohortJudged;
    use netcore::finish::Outcome;
    use netcore::judge::Judged;
    use netcore::node::NodeJudged;
    use netcore::pins::Egress;
    let dst = frame.dst.unwrap_or_default();
    let dst_port = frame.port.unwrap_or(0);
    let proto = match &frame.facts {
        Some(Facts::V4(v)) => v.proto,
        _ => 0,
    };
    let pinned = |e: Egress, admit: GateAdmit| match e {
        Egress::ByFlow | Egress::Retained | Egress::Window => Ok(admit),
        // Never a real case: the judges' theorems say an admission's lift
        // is never refused (`judged_ok`'s `Pinned(e) => e != Egress::Refused`,
        // and its twins `node_judged_ok` and `cohort_judged_ok`), so meeting
        // it is a broken contract, dropped and said as a misrouted frame is.
        Egress::Refused => Err(GateDrop::Internal {
            src: Some(src),
            dst: frame.dst,
            cause: InternalCause::Misrouted,
        }),
    };
    match outcome {
        Outcome::NotAFrame(why) => Err(GateDrop::NotAFrame {
            rule: rule_name(netcore::report::not_a_frame(why)),
        }),
        Outcome::ShortHeader => Err(GateDrop::ShortHeader { src: frame.src }),
        Outcome::Refused(Stray::ControlSurface) => {
            Err(GateDrop::SwitchControlSurface { src, dst_port })
        }
        Outcome::Refused(Stray::Unregistered) => Err(GateDrop::UnregisteredSource { src }),
        Outcome::Refused(Stray::Unknown) => Err(GateDrop::UnknownSource { src }),
        Outcome::RowDns(_) => Err(GateDrop::DenyAllDns { src }),
        Outcome::CohortDns => Err(GateDrop::CohortDenyAllDns { src }),
        Outcome::Misrouted => Err(GateDrop::Internal {
            src: Some(src),
            dst: frame.dst,
            cause: InternalCause::Misrouted,
        }),
        Outcome::Row(_, judged) => match judged {
            Judged::ReplyFlow | Judged::Refusal | Judged::AliasByName | Judged::BoxName => {
                Ok(GateAdmit::Row)
            }
            Judged::Pinned(e) => pinned(e, GateAdmit::Row),
            Judged::BoxNameRefused => Err(GateDrop::BoxName { src, dst, dst_port }),
            Judged::Row(arm) => match arm {
                RowArm::Arp | RowArm::Resolver | RowArm::Rules => Ok(GateAdmit::Row),
                RowArm::LaneAdmit => Ok(GateAdmit::ProxyLane),
                RowArm::ControlSurface => Err(GateDrop::SwitchControlSurface { src, dst_port }),
                RowArm::InfraFixed | RowArm::InfraPlane | RowArm::InfraPrivate => {
                    Err(GateDrop::Infrastructure { src, dst, dst_port })
                }
                RowArm::AliasClosed => {
                    let row = if src == table.subnet().daemon_ip().octets() {
                        AliasRow::Cohort
                    } else {
                        AliasRow::Box
                    };
                    Err(GateDrop::HostAlias { src, dst_port, row })
                }
                RowArm::LaneRefuse => Err(GateDrop::ProxyLane { src, dst, dst_port }),
                RowArm::UndeclaredProtocol => {
                    Err(GateDrop::Verdict(DropReason::UndeclaredProtocol { proto }))
                }
                RowArm::DeniedSubnet => {
                    Err(GateDrop::Verdict(DropReason::DeniedSubnet { dst, proto }))
                }
                RowArm::UndeclaredSubnet => Err(GateDrop::Verdict(DropReason::UndeclaredSubnet {
                    dst,
                    proto,
                })),
            },
        },
        Outcome::Node(judged) => match judged {
            NodeJudged::ReplyFlow | NodeJudged::Refusal => Ok(GateAdmit::Row),
            NodeJudged::Pinned(e) => pinned(e, GateAdmit::Baseline),
            NodeJudged::Node(arm) => match arm {
                NodeArm::Arp
                | NodeArm::AliasOpen
                | NodeArm::Sibling
                | NodeArm::Resolver
                | NodeArm::Baseline => Ok(GateAdmit::Baseline),
                NodeArm::ControlSurface => Err(GateDrop::SwitchControlSurface { src, dst_port }),
                NodeArm::ProxyRefuse => Err(GateDrop::ProxyLane { src, dst, dst_port }),
                NodeArm::InfraFixed | NodeArm::InfraPlane | NodeArm::InfraPrivate => {
                    Err(GateDrop::Infrastructure { src, dst, dst_port })
                }
                NodeArm::AliasClosed => Err(GateDrop::HostAlias {
                    src,
                    dst_port,
                    row: AliasRow::Node,
                }),
                NodeArm::Unpinned => Err(GateDrop::NodePlaneUnpinned { src, dst, dst_port }),
            },
        },
        Outcome::Cohort(judged) => {
            let unbounded = |resident: usize| GateDrop::HostIpUnbounded {
                src,
                dst,
                dst_port,
                resident,
            };
            match judged {
                CohortJudged::ReplyFlow | CohortJudged::Refusal => Ok(GateAdmit::Row),
                CohortJudged::Pinned(e) => pinned(e, GateAdmit::HostIpBox),
                CohortJudged::Cohort(arm) => match arm {
                    CohortArm::Arp | CohortArm::Member => Ok(GateAdmit::HostIpBox),
                    CohortArm::LaneAdmit => Ok(GateAdmit::ProxyLane),
                    CohortArm::ControlSurface => {
                        Err(GateDrop::SwitchControlSurface { src, dst_port })
                    }
                    CohortArm::NoMember => Err(unbounded(0)),
                    CohortArm::LaneRefuse => Err(GateDrop::ProxyLane { src, dst, dst_port }),
                    CohortArm::AliasClosed => Err(GateDrop::HostAlias {
                        src,
                        dst_port,
                        row: AliasRow::Cohort,
                    }),
                    CohortArm::Infrastructure => {
                        Err(GateDrop::Infrastructure { src, dst, dst_port })
                    }
                    CohortArm::Unbounded | CohortArm::NeedsPin => Err(unbounded(members)),
                },
            }
        }
    }
}

/// What the gate does with one frame the switch sent toward a guest, by the
/// kernel's reading ([`toward_guest`]).
enum TowardGuest {
    /// Dropped, and recorded nowhere: a TCP or UDP first fragment without a
    /// whole header, or a frame that met the configuration's lock poisoned.
    /// `dst` is the address the line keys by; `cause` is said for a drop
    /// under [`INTERNAL_RULE`], and is `None` for every other.
    Drop {
        dst: Option<[u8; 4]>,
        rule: &'static str,
        cause: Option<InternalCause>,
    },
    /// Delivered, unless the tables it is recorded in say otherwise.
    Deliver {
        facts: Facts,
        l4: Option<dns_pins::L4Packet>,
    },
}

/// Whether `datagram` is a question the gate records: within [`dns_pins::MAX_DATAGRAM`], read
/// whole, and with the response flag clear. The operation code is not read. A recorded question
/// opens the box's table to an answer, so no other datagram is recorded. The kernel's DNS table is
/// given only a question that passes this.
fn standard_query(datagram: &[u8]) -> bool {
    datagram.len() <= dns_pins::MAX_DATAGRAM
        && datagram.get(2).is_some_and(|flags| flags & 0x80 == 0)
        && hickory_proto::op::Message::from_vec(datagram).is_ok()
}

/// Records a question the box at `src` sent in the kernel's DNS tables when it is a `standard`
/// one ([`standard_query`]), and says the lines about it for a box whose table holds names: a
/// datagram too large or unreadable for the library (only for a UDP datagram to the resolver's
/// port at the switch's address), and a question the table did not record for want of room or
/// because the row it was decided for is no longer at its address (that line names no box). Each
/// is a refusal, said whoever holds the address, and names the box only while the registry holds
/// the record the frame was decided for ([`GuestFrame::named`]).
fn say_question(
    table: &BoxTable,
    decided: &GuestFrame,
    src: [u8; 4],
    query: &dns_pins::L4Packet,
    datagram: &[u8],
    standard: bool,
    now: netcore::time::Instant,
) {
    let named = decided.named(table);
    let namespace = named.as_ref().map(|record| record.name());
    let to_resolver = query.proto == egress::IPPROTO_UDP
        && query.dst.port() == RESOLVER_PORT
        && query.dst.ip().octets() == table.gateway();
    let says = to_resolver && table.kernel_asks_names(src, decided.marked);
    if says && datagram.len() > dns_pins::MAX_DATAGRAM {
        tracing::debug!(
            switch_addr = %Ipv4Addr::from(src),
            namespace = namespace.as_deref().map(tracing::field::display),
            n = datagram.len(),
            "ignoring an oversized DNS query at the host-side admission table"
        );
    } else if says && let Err(error) = hickory_proto::op::Message::from_vec(datagram) {
        tracing::debug!(
            switch_addr = %Ipv4Addr::from(src),
            namespace = namespace.as_deref().map(tracing::field::display),
            %error,
            "passing an unparseable DNS query through unrecorded on the host"
        );
    }
    if !standard {
        return;
    }
    let Some((name, txid)) = dns_pins::question_of(datagram) else {
        return;
    };
    let asked = match table.kernel_question(
        src,
        decided.decided_for.asked(),
        decided.marked,
        query.dst.ip().octets(),
        &name,
        txid,
        query.src.port(),
        now,
    ) {
        Ok(asked) => asked,
        Err(NotRecorded::NotDecidedFor) => {
            tracing::debug!(
                switch_addr = %Ipv4Addr::from(src),
                name = %name,
                "not recorded: the row the question was decided for is no longer at its address"
            );
            return;
        }
        // The frame is the queue's by now; a lock poisoned since its
        // decision, which took the same table's, leaves the question
        // unrecorded.
        Err(NotRecorded::Poisoned) => {
            tracing::debug!("not recorded: a kernel table's lock was poisoned");
            return;
        }
    };
    if matches!(
        asked,
        Some(netcore::pins::Asked::Full | netcore::pins::Asked::NameAtQuota)
    ) {
        tracing::debug!(
            switch_addr = %Ipv4Addr::from(src),
            namespace = namespace.as_deref().map(tracing::field::display),
            name = %name,
            cap = egress::DNS_OUTSTANDING_QUERY_CAP,
            "not recording a question past the outstanding-query cap; its reply pins nothing"
        );
    }
}

/// Says that a DNS table's flows are at their capacity, once a minute for the table at most: the
/// box (the cohort's record for a marked frame from the node), the cap, and how many frames the
/// table has admitted on the window alone so far.
fn say_at_cap(decided: &GuestFrame, at_cap: AtCap, table: &BoxTable) {
    if !at_cap.say {
        return;
    }
    let Some(record) = decided.named(table) else {
        return;
    };
    tracing::info!(
        switch_addr = %record.switch_addr(),
        namespace = %record.name(),
        cap = at_cap.cap,
        admitted_at_cap = at_cap.admitted_at_cap,
        "the box's flow table is at its cap; its frames ride the admission window alone and no \
         flow is retained for them"
    );
}

fn rebind_rule(rule: netcore::rebind::Rebind) -> &'static str {
    match rule {
        netcore::rebind::Rebind::DeniedSubnet => "dns-rebinding-denied-subnet",
        netcore::rebind::Rebind::Infrastructure | netcore::rebind::Rebind::Admitted => {
            "dns-rebinding-infrastructure"
        }
    }
}

/// Says the DNS lines for one answer toward the box at `dst`, from what the kernel's DNS tables
/// made of it (`said`): an answer too large or unreadable for the library at a destination whose
/// tables hold names, each refused address under its rule, the addresses refused for want of
/// room, and the admitted ones (for the node the baseline entry's pin or re-pin line, otherwise
/// the box's first-fill line once and the window's debug line). The refusals are said whoever
/// holds the address, naming the box only while the registry holds the record whose tables took
/// the answer. The lines about the admitted ones report that box's own state and are said only
/// then.
fn say_answer(
    said: &Answered,
    table: &BoxTable,
    dst: [u8; 4],
    datagram: &[u8],
    limiter: &DropLimiter,
) {
    if !said.tables {
        return;
    }
    let node = table.subnet().daemon_ip().octets();
    let same =
        |record: &Arc<BoxRecord>, generation: Option<u64>| Some(record.generation()) == generation;
    let row_at = |at: [u8; 4]| {
        table
            .by_source(at)
            .filter(|record| same(record, said.row_generation))
    };
    let named = row_at(dst);
    let namespace = named.as_ref().map(|record| record.name());
    if datagram.len() > dns_pins::MAX_DATAGRAM {
        tracing::debug!(
            switch_addr = %Ipv4Addr::from(dst),
            namespace = namespace.as_deref().map(tracing::field::display),
            n = datagram.len(),
            "ignoring an oversized DNS reply at the host-side admission table"
        );
    } else if let Some(why) = said.unread {
        tracing::debug!(
            switch_addr = %Ipv4Addr::from(dst),
            namespace = namespace.as_deref().map(tracing::field::display),
            ?why,
            "passing a DNS reply the kernel's reader does not read through unpinned on the host"
        );
    }
    if said.cut {
        tracing::debug!(
            switch_addr = %Ipv4Addr::from(dst),
            namespace = namespace.as_deref().map(tracing::field::display),
            "a DNS reply holds more addresses or aliases than the kernel's reader keeps; \
             the rest are not admitted on the host"
        );
    }
    for taken in &said.taken {
        let (source, record) = match taken.whose {
            Whose::Row(at) => (at, row_at(at)),
            Whose::Node => (node, table.by_source(node)),
            Whose::Cohort => (
                node,
                table
                    .host_ip_cohort()
                    .filter(|record| same(record, said.cohort_generation)),
            ),
        };
        let namespace = record.as_ref().map(|record| record.name());
        let name = taken.name.as_str();
        // Only an answer to the box's own question is checked, so only its
        // addresses are said as refused.
        let netcore::answer::Answer::Fates(fates, _) = &taken.answer else {
            continue;
        };
        for (addr, rule) in &taken.floored {
            limiter.warn_dns_refusal(source, name, Ipv4Addr::from(*addr), rebind_rule(*rule));
        }
        let mut admitted = Vec::new();
        let mut refreshed = 0usize;
        let mut no_room = Vec::new();
        for ((addr, fate), before) in taken.offered.iter().zip(fates).zip(&taken.held_before) {
            let addr = Ipv4Addr::from(*addr);
            match fate {
                netcore::answer::Fate::Held { .. } => {
                    admitted.push(addr);
                    refreshed += usize::from(*before);
                }
                netcore::answer::Fate::NoRoom => no_room.push(addr),
                netcore::answer::Fate::Refused(rule) => {
                    limiter.warn_dns_refusal(source, name, addr, rebind_rule(*rule));
                }
            }
        }
        // The table's room is its names times the per-name quota, so a
        // refusal for room is always one at the name's quota, said under the
        // per-name cap's line.
        if !no_room.is_empty() {
            let over_cap = no_room;
            tracing::debug!(
                switch_addr = %Ipv4Addr::from(source),
                namespace = namespace.as_deref().map(tracing::field::display),
                name,
                ?over_cap,
                cap = egress::DNS_MAX_ADDRESSES_PER_NAME,
                "refused a resolved name's answers past the per-name cap on the host"
            );
        }
        // What follows reports the box's own state: said only for the
        // record whose tables took the answer.
        let Some(record) = record else {
            continue;
        };
        if admitted.is_empty() {
            continue;
        }
        let window_secs = egress::DNS_ADMISSION_WINDOW.as_secs();
        if let (Whose::Node, Some(entry)) = (taken.whose, &taken.entry) {
            let resolver = Ipv4Addr::from(record.egress().resolver());
            if refreshed == admitted.len() {
                tracing::info!(
                    entry = %entry,
                    name,
                    addresses = ?admitted,
                    lookup_source = %record.switch_addr(),
                    resolver = %resolver,
                    window_secs,
                    "re-pinned a node-plane baseline entry's addresses from the node's own lookup"
                );
            } else {
                tracing::info!(
                    entry = %entry,
                    name,
                    addresses = ?admitted,
                    lookup_source = %record.switch_addr(),
                    resolver = %resolver,
                    window_secs,
                    "pinned a node-plane baseline entry's addresses from the node's own lookup"
                );
            }
            continue;
        }
        if taken.first_pin {
            tracing::info!(
                switch_addr = %record.switch_addr(),
                namespace = %record.name(),
                name,
                "filled the box's host-side DNS admission table; its undeclared \
                 destinations are decided on the host, against the answers its own \
                 lookups received"
            );
        }
        tracing::debug!(
            switch_addr = %record.switch_addr(),
            namespace = %record.name(),
            name,
            addresses = ?admitted,
            window_secs,
            "admitted a resolved name's addresses for the window on the host"
        );
    }
}

/// Whether the relay delivers a frame toward a guest the kernel's tables made `said` of, saying
/// what they made of it. `at` is the frame's addressing and the box it is for, when the registry
/// holds a row at its destination and that row's tables recorded the frame. The lines name no box
/// otherwise. Dropped: the box egress proxy's opening packet toward a published port, a new flow
/// at the box's reply-table cap, and a frame recorded in the tables of another box, which the
/// kernel's choice of tables by destination never gives and which is said as an error. Everything
/// else is delivered. A record it opened is said at debug, and the box's first record and the
/// table's first fill once each. Whether the frame is delivered is the kernel's to say
/// (`ingress::delivers`): where the match here differs from it the frame is dropped
/// ([`delivery_agreed`]).
fn deliver_toward_guest(
    said: &Recorded,
    at: Option<(&dns_pins::L4Packet, Option<&BoxRecord>)>,
    limiter: &DropLimiter,
) -> bool {
    delivery_agreed(deliver_line(said, at, limiter), said.seen)
}

fn deliver_line(
    said: &Recorded,
    at: Option<(&dns_pins::L4Packet, Option<&BoxRecord>)>,
    limiter: &DropLimiter,
) -> bool {
    if let Some((_, Some(record))) = at {
        note_flows_ended(record, said.ended, "expired or closed by the client");
    }
    let named = |record: Option<&BoxRecord>| record.map(BoxRecord::name);
    match said.seen {
        Seen::ProxyOpening => {
            if let Some((pkt, record)) = at {
                limiter.warn_proxy_opening(
                    pkt.dst.ip().octets(),
                    named(record).as_deref(),
                    pkt.dst.port(),
                );
            }
            false
        }
        Seen::Flow(Inbound::TableFull) => {
            if let Some((pkt, record)) = at {
                limiter.warn_inbound_flow_refused(
                    pkt.dst.ip().octets(),
                    named(record).as_deref(),
                    *pkt.src.ip(),
                );
            }
            false
        }
        Seen::Flow(Inbound::NotThisBox) | Seen::Noted(Noted::NotThisBox) => {
            tracing::error!(
                destination = ?at.map(|(pkt, _)| *pkt.dst.ip()),
                "the network kernel's tables for the frame's destination belong to another box; \
                 the frame is dropped"
            );
            false
        }
        Seen::Flow(Inbound::Opened) => {
            if let Some((pkt, record)) = at {
                let namespace = named(record);
                tracing::debug!(
                    switch_addr = %pkt.dst.ip(),
                    namespace = namespace.as_deref().map(tracing::field::display),
                    port = pkt.dst.port(),
                    client = %pkt.src,
                    live = said.held,
                    "recorded an inbound flow at the box's published port"
                );
                if said.first_flow {
                    tracing::info!(
                        switch_addr = %pkt.dst.ip(),
                        namespace = namespace.as_deref().map(tracing::field::display),
                        port = pkt.dst.port(),
                        client = %pkt.src,
                        "recorded the box's first inbound flow at its published port"
                    );
                }
                if said.filled {
                    tracing::info!(
                        switch_addr = %pkt.dst.ip(),
                        namespace = namespace.as_deref().map(tracing::field::display),
                        cap = said.cap,
                        "the box's reply-flow table has filled; new inbound flows are refused at the cap"
                    );
                }
            }
            true
        }
        Seen::Passed
        | Seen::Noted(
            Noted::Noted | Noted::Renoted | Noted::NotAConnect | Noted::ClientAtQuota | Noted::Full,
        )
        | Seen::Flow(Inbound::Refreshed { .. } | Inbound::Ended | Inbound::Untracked) => true,
    }
}

/// What the relay reads of a frame toward a guest it delivers: the frame's
/// addressing and the row the registry holds at its destination, each `None`
/// unless the destination has tables.
type Delivered = (Option<dns_pins::L4Packet>, Option<Arc<BoxRecord>>);

/// Says what the kernel's tables made of a frame toward a guest (`toward`, from
/// [`BoxTable::kernel_ingress`]) and settles whether the relay delivers it: `None` is a drop.
/// Whether the destination has tables is read from `toward`, the reading the frame was recorded
/// under. A line names the box only while the row the registry holds at the destination is the
/// one whose tables recorded the frame, and a drop is said whether or not a row is held there.
fn settle_toward_guest(
    toward: &Toward,
    l4: Option<dns_pins::L4Packet>,
    table: &BoxTable,
    limiter: &DropLimiter,
) -> Option<Delivered> {
    let heard = l4.filter(|_| toward.observed);
    let record = heard
        .as_ref()
        .and_then(|pkt| table.by_source(pkt.dst.ip().octets()));
    if let Some(said) = &toward.recorded {
        let at = heard.as_ref().map(|pkt| {
            let named = record.as_deref().filter(|record| {
                said.generation
                    .is_none_or(|generation| generation == record.generation())
            });
            (pkt, named)
        });
        if !deliver_toward_guest(said, at, limiter) {
            return None;
        }
    }
    Some((heard, record))
}

/// The gate's decision for one frame toward a guest (`bytes`): the kernel reads it and names
/// whose tables it belongs to. Bytes that are no frame (too short for their header, an ARP packet
/// of another shape, or an IPv4 header with a bad version, header length or total length) and a
/// TCP or UDP first fragment without a whole header are dropped and recorded nowhere. A frame
/// whose destination no table holds is delivered and recorded nowhere. Anything else (an IPv6
/// frame, a VLAN tag or another EtherType among them) is delivered and recorded in the kernel's
/// tables of the box it is for. A frame that meets the configuration's lock poisoned is dropped
/// under [`INTERNAL_RULE`] and recorded nowhere.
fn toward_guest(bytes: &[u8], table: &BoxTable) -> TowardGuest {
    let Ok((heard, _, facts)) = table.ingress_first(bytes) else {
        let dst = match netcore::frame::parse_frame(bytes) {
            Facts::V4(v) => Some(v.dst.to_be_bytes()),
            Facts::Arp { .. } | Facts::Other(_) => None,
        };
        return TowardGuest::Drop {
            dst,
            rule: INTERNAL_RULE,
            cause: Some(InternalCause::Poisoned),
        };
    };
    if let Some(rule) = netcore::report::heard(heard) {
        let dst = match facts {
            Facts::V4(v) => Some(v.dst.to_be_bytes()),
            Facts::Arp { .. } | Facts::Other(_) => None,
        };
        return TowardGuest::Drop {
            dst,
            rule: rule_name(rule),
            cause: None,
        };
    }
    TowardGuest::Deliver {
        l4: kernel_facts::l4_packet(&facts),
        facts,
    }
}

/// The tracing target of [`log_marked_decision`]'s line, so a harness can
/// turn on that one debug line without the gate's other debug output.
pub(crate) const MARKED_DECISION_TARGET: &str = "minvmd::egress_gate::marked";

/// Logs at debug why the gate decided one box-marked frame: the
/// verdict, the rule, which arm decided it, and the resident `host_ip` set
/// and cohort record the decision read. Only a flow's opening frame (a TCP
/// SYN, or any frame that is not TCP) writes a line, so a long connection
/// writes one, not one per segment.
fn log_marked_decision(decided: &GuestFrame, table: &BoxTable, baseline: &NodePlaneBaseline) {
    const TCP_SYN: u8 = 0x02;
    const TCP_ACK: u8 = 0x10;
    if !tracing::enabled!(target: MARKED_DECISION_TARGET, tracing::Level::DEBUG) {
        return;
    }
    if let Some(l4) = &decided.l4
        && l4.proto == egress::IPPROTO_TCP
        && (l4.tcp_flags & (TCP_SYN | TCP_ACK)) != TCP_SYN
    {
        return;
    }
    let src = decided.src;
    let phase = baseline.phase();
    let node = baseline.node_addr();
    let arm = if phase != NodeBaselinePhase::InForce {
        "source-row: the node baseline is not in force"
    } else if src != Some(node) {
        "source-row: the source is not the node address"
    } else {
        "host-ip-boxes: the resident host_ip boxes' rules"
    };
    let resident = table.host_ip_boxes();
    let sessions: Vec<String> = resident
        .iter()
        .map(|rules| rules.session_id().to_string())
        .collect();
    let cohort = table
        .host_ip_cohort()
        .map_or_else(|| "none".to_string(), |record| record.name().to_string());
    let (verdict, rule) = match &decided.verdict {
        Ok(admit) => ("admitted", format!("{admit:?}")),
        Err(drop) => ("dropped", drop.rule().to_string()),
    };
    tracing::debug!(
        target: MARKED_DECISION_TARGET,
        source = %src.map_or_else(|| "none".to_string(), |s| Ipv4Addr::from(s).to_string()),
        destination = %decided
            .dst
            .map_or_else(|| "none".to_string(), |d| Ipv4Addr::from(d).to_string()),
        port = decided.port,
        source_port = decided.l4.as_ref().map_or(0, |l4| l4.src.port()),
        verdict,
        rule,
        arm,
        baseline_phase = ?phase,
        node_address = %Ipv4Addr::from(node),
        resident_host_ip_boxes = resident.len(),
        resident_sessions = %sessions.join(","),
        cohort = %cohort,
        "decided a box-marked frame",
    );
}

/// Why the gate dropped a frame: the shared verdict's reason, or a class the host table adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateDrop {
    /// The shared frame verdict dropped it: the namespace's own rules, its
    /// lease check, or its family.
    Verdict(DropReason),
    /// The frame's source address belongs to no published namespace and is outside the run the
    /// address plan allocates leases from, so no row will ever be keyed by it
    /// ([`UNKNOWN_SOURCE_RULE`]).
    UnknownSource { src: [u8; 4] },
    /// The source address belongs to no published namespace but sits inside the run the plan
    /// allocates leases from, a lease the guest daemon's own allocator could have minted. Dropped
    /// unconditionally, toward every destination and whatever the egress default's phase
    /// ([`UNREGISTERED_SOURCE_RULE`]). A live lease at the address drops under
    /// [`UNREGISTERED_LIVE_LEASE_RULE`] instead.
    UnregisteredSource { src: [u8; 4] },
    /// The frame named the switch's own address and was not a TCP or UDP
    /// query to the resolver's port: the switch's control surface is not a
    /// destination a box's egress rules decide ([`SWITCH_CONTROL_RULE`]).
    SwitchControlSurface { src: [u8; 4], dst_port: u16 },
    /// The destination is in the infrastructure deny set, the host and the fabric
    /// ([`INFRASTRUCTURE_RULE`]).
    Infrastructure {
        src: [u8; 4],
        dst: [u8; 4],
        dst_port: u16,
    },
    /// The frame named the host alias at a port no opening of its row
    /// covers ([`HOST_ALIAS_RULE`]).
    HostAlias {
        src: [u8; 4],
        dst_port: u16,
        row: AliasRow,
    },
    /// The frame named another box's lease, and the source's
    /// `allow_dns_hosts` names boxes but not that one, and its
    /// `allow_subnets` does not cover the lease
    /// ([`BOX_NAME_RULE`]).
    BoxName {
        src: [u8; 4],
        dst: [u8; 4],
        dst_port: u16,
    },
    /// The frame named the Box Egress Proxy's address and the lane does not admit it: the source
    /// carries no credentialed lane, or the frame is headed at another port or protocol than the
    /// declaration opened ([`PROXY_LANE_RULE`]).
    ProxyLane {
        src: [u8; 4],
        dst: [u8; 4],
        dst_port: u16,
    },
    /// The frame wore the in-VM daemon's own address under the in-force
    /// baseline and named a destination no baseline entry pinned and no
    /// other node-plane opening admits ([`NODE_PLANE_UNPINNED_RULE`]).
    NodePlaneUnpinned {
        src: [u8; 4],
        dst: [u8; 4],
        dst_port: u16,
    },
    /// The frame wore the node's own address and the box mark, and no
    /// resident `host_ip` box's rules admit it: the box mark is no proof of
    /// a box, so nothing else may ([`HOST_IP_BOXES_RULE`]).
    HostIpUnbounded {
        src: [u8; 4],
        /// The destination no resident box admits, `0.0.0.0` for a frame
        /// with none.
        dst: [u8; 4],
        dst_port: u16,
        resident: usize,
    },
    /// The kernel read no IPv4 datagram and no ARP packet in the bytes.
    NotAFrame { rule: &'static str },
    /// TCP or UDP on a first fragment without a whole header: dropped before
    /// any decision.
    ShortHeader { src: Option<[u8; 4]> },
    /// A query to the resolver from a row, or from the cohort, that declares
    /// no subnet and no DNS host, other than a whole query for names in the
    /// box zone ([`DENY_ALL_DNS_RULE`]).
    DenyAllDns { src: [u8; 4] },
    /// The same refusal for the cohort's frame (the kernel's `CohortDns`):
    /// its line names no box, since the node address it wears is shared by
    /// every member and by the VM's own namespace.
    CohortDenyAllDns { src: [u8; 4] },
    /// A UDP datagram to the resolver's port from a row that declared
    /// `egress.allow_dns_hosts`, which the kernel passed, that is not a
    /// standard query whose every question is in class IN and names a
    /// declared name or a box-zone name ([`UNMATCHED_NAME_DNS_RULE`]). Decided after the
    /// kernel's answer ([`resolver_narrowing`]).
    UnmatchedDnsName { src: [u8; 4] },
    /// A TCP segment to the resolver's port from a deny-all row or a row that
    /// declared `egress.allow_dns_hosts`, which the kernel passed: DNS over
    /// TCP is not served to such a row, under the row's DNS rule
    /// ([`DENY_ALL_DNS_RULE`] or [`UNMATCHED_NAME_DNS_RULE`]). Decided after
    /// the kernel's answer ([`resolver_narrowing`]).
    ResolverTcp { src: [u8; 4], deny_all: bool },
    /// The gate could not decide the frame on the configuration it asked
    /// ([`INTERNAL_RULE`]), for the cause named. Recorded nowhere.
    Internal {
        src: Option<[u8; 4]>,
        dst: Option<[u8; 4]>,
        cause: InternalCause,
    },
}

const MISROUTED_CAUSE: &str =
    "the finish step was handed a frame of another kind, or tables that are not its box's";

/// Why a frame [`GateDrop::Internal`] drops was not decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InternalCause {
    /// A frame to the host alias: every one of [`ALIAS_ASKS`] rounds found
    /// the configuration holding an exposure list other than the one the
    /// frame read.
    ExposuresChanged,
    /// Both of [`ROW_ASKS`] answers were made for a record other than the
    /// one the registry held when the answer was read: the row at the
    /// frame's source, or, for a marked frame from the node address, the
    /// resident `host_ip` boxes' record.
    RowChanged,
    /// A lock the frame is decided under was poisoned by a panic while it was
    /// held; nothing is decided under it.
    Poisoned,
    /// The finish step was handed a frame of another kind, or tables that
    /// are not its box's, or a row's frame met no tables: no judge was
    /// asked. A broken invariant, not a case.
    Misrouted,
    /// The gate's own match of an outcome and the kernel's function differ
    /// on whether the frame passes ([`agreed`]): the match is at fault. A
    /// broken invariant, not a case.
    Disagreed,
}

impl InternalCause {
    fn as_str(self) -> &'static str {
        match self {
            Self::ExposuresChanged => "the host exposure list changed in every round",
            Self::RowChanged => "the records the frame was decided for changed after each answer",
            Self::Poisoned => "a lock the frame is decided under was poisoned by a panic",
            Self::Misrouted => MISROUTED_CAUSE,
            Self::Disagreed => {
                "the gate's own match and the network kernel differ on whether the frame passes"
            }
        }
    }
}

impl GateDrop {
    /// The rule that dropped the frame: the rate-limit key and the warning's
    /// `rule_matched` field.
    fn rule(&self) -> &'static str {
        match self {
            Self::Verdict(reason) => reason.rule(),
            Self::Infrastructure { .. } => INFRASTRUCTURE_RULE,
            Self::HostAlias { .. } => HOST_ALIAS_RULE,
            Self::BoxName { .. } => BOX_NAME_RULE,
            Self::UnknownSource { .. } => UNKNOWN_SOURCE_RULE,
            Self::UnregisteredSource { .. } => UNREGISTERED_SOURCE_RULE,
            Self::SwitchControlSurface { .. } => SWITCH_CONTROL_RULE,
            Self::ProxyLane { .. } => PROXY_LANE_RULE,
            Self::NodePlaneUnpinned { .. } => NODE_PLANE_UNPINNED_RULE,
            Self::HostIpUnbounded { .. } => HOST_IP_BOXES_RULE,
            Self::NotAFrame { rule } => rule,
            Self::ShortHeader { .. } => rule_name(netcore::report::SHORT_HEADER_OUT),
            Self::DenyAllDns { .. }
            | Self::CohortDenyAllDns { .. }
            | Self::ResolverTcp { deny_all: true, .. } => DENY_ALL_DNS_RULE,
            Self::UnmatchedDnsName { .. }
            | Self::ResolverTcp {
                deny_all: false, ..
            } => UNMATCHED_NAME_DNS_RULE,
            Self::Internal { .. } => INTERNAL_RULE,
        }
    }
}

/// A destination port as a drop line prints it: `none` for port 0, which
/// names no listener.
fn port_text(port: u16) -> String {
    if port == 0 {
        "none".to_string()
    } else {
        port.to_string()
    }
}

/// The box a dropped frame's address may resolve to, for the line that names the drop: the
/// address alone means nothing once the box is gone. The row is looked up only once the limiter
/// has said to write a line, so a flood of silenced drops takes no row lock.
#[derive(Clone, Copy)]
struct Who<'a> {
    table: &'a BoxTable,
    addr: Option<[u8; 4]>,
    /// The generation of the record the frame was decided for, when it was
    /// decided for one: the line names the box only while the row at `addr`
    /// is still that record.
    decided_for: Option<u64>,
}

impl<'a> Who<'a> {
    fn of(table: &'a BoxTable, addr: Option<[u8; 4]>) -> Self {
        Self {
            table,
            addr,
            decided_for: None,
        }
    }

    /// The box the frame a guest sent was decided for, at its source
    /// ([`GuestFrame::decided_for`]); when the row there is another one by
    /// the time the line is written, the line names no box.
    fn decided(table: &'a BoxTable, frame: &GuestFrame) -> Self {
        Self {
            table,
            addr: frame.src,
            decided_for: frame.decided_for.row.as_ref().map(|row| row.generation()),
        }
    }

    /// The row `addr` holds now, or none: for a frame with no address, for
    /// an address no row holds, and for the node address, which the
    /// `host_ip` cohort shares with the VM's own namespace, so no one box
    /// is the frame's and the node row's name would be the wrong one.
    fn resolve(self) -> Named {
        let Some(addr) = self.addr else {
            return Named(None);
        };
        if addr == self.table.subnet().daemon_ip().octets() {
            return Named(None);
        }
        let row = self.table.by_source(addr);
        Named(row.filter(|row| {
            self.decided_for
                .is_none_or(|generation| generation == row.generation())
        }))
    }
}

/// What a drop line names: the box's name and id as its row holds them now,
/// or nothing.
struct Named(Option<std::sync::Arc<crate::box_registry::BoxRecord>>);

impl Named {
    fn name(&self) -> Option<std::sync::Arc<str>> {
        self.0.as_deref().map(crate::box_registry::BoxRecord::name)
    }

    fn id(&self) -> Option<tracing::field::DisplayValue<uuid::Uuid>> {
        self.0
            .as_deref()
            .map(|record| tracing::field::display(uuid::Uuid::from_bytes(record.box_id())))
    }
}

impl DropLimiter {
    /// Emits the drop warning for one frame headed toward a guest that the gate dropped, if the rate
    /// limit allows, with a window per destination and rule. A drop under [`INTERNAL_RULE`] also says
    /// its `cause`. Returns whether a line was written.
    fn warn_toward_guest(
        &self,
        dst: Option<[u8; 4]>,
        who: Who<'_>,
        rule: &'static str,
        cause: Option<InternalCause>,
    ) -> bool {
        match self.should_warn_at(dst, rule, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                let destination =
                    dst.map_or_else(|| "none".to_string(), |dst| Ipv4Addr::from(dst).to_string());
                if let Some(cause) = cause {
                    tracing::warn!(
                        destination = %destination,
                        box = who.name().as_deref(),
                        box_id = who.id(),
                        cause = cause.as_str(),
                        rule_matched = rule,
                        "dropped a frame headed toward a guest at the host-side egress gate",
                    );
                    return true;
                }
                tracing::warn!(
                    destination = %destination,
                    box = who.name().as_deref(),
                    box_id = who.id(),
                    rule_matched = rule,
                    "dropped a frame headed toward a guest at the host-side egress gate",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = rule,
                    "dropped frames toward more distinct destination addresses than the gate \
                     keeps a window per address for; one line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the drop warning for one dropped frame if the rate limit allows: the source address
    /// (`none` when the frame carried none to read, as for an IPv6 or truncated drop) and the rule.
    /// When more distinct sources are dropping than the table keeps windows for, one line per rule
    /// names the flood instead. Returns whether a line was written.
    fn emit(&self, src: Option<[u8; 4]>, who: Who<'_>, rule: &'static str) -> bool {
        match self.should_warn_at(src, rule, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                let source =
                    src.map_or_else(|| "none".to_string(), |src| Ipv4Addr::from(src).to_string());
                tracing::warn!(
                    source = %source,
                    box = who.name().as_deref(),
                    box_id = who.id(),
                    rule_matched = rule,
                    "dropped a frame leaving the VM at the host-side egress gate",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = rule,
                    "dropped frames from more distinct source addresses than the gate \
                     keeps a window per source for; one line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the warning for one frame the switch's own address would have received, at the drops'
    /// rate limit, naming the port the frame gave the gateway. Returns whether a line was written.
    fn warn_switch_surface(&self, src: [u8; 4], who: Who<'_>, dst_port: Option<u16>) -> bool {
        match self.should_warn_at(Some(src), SWITCH_CONTROL_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    box = who.name().as_deref(),
                    box_id = who.id(),
                    port = dst_port,
                    rule_matched = SWITCH_CONTROL_RULE,
                    "dropped a frame to the switch's own address; its control surface is not \
                     a destination a box's egress rules decide, and nothing answers a box \
                     there but its resolver",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = SWITCH_CONTROL_RULE,
                    "dropped frames to the switch's own address from more distinct source \
                     addresses than the gate keeps a window per source for; one line per \
                     rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the warning for one frame dropped at the relay's queue because the far end of the
    /// direction fell behind or stopped reading, at the drops' rate limit keyed by the box's address
    /// and the direction's rule, so a stalled peer says one line per direction per interval. `addr`
    /// is the source of a frame toward the switch and the destination of one toward the guest, and
    /// `none` when the frame carries no IPv4 address. Returns whether a line was written.
    fn warn_backpressure(
        &self,
        direction: QueueDirection,
        addr: Option<[u8; 4]>,
        who: Who<'_>,
    ) -> bool {
        let rule = direction.rule();
        let toward = direction.toward();
        match self.should_warn_at(addr, rule, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                let addr = addr.map_or_else(
                    || "none".to_string(),
                    |addr| Ipv4Addr::from(addr).to_string(),
                );
                // The queue fills behind a far end that reads slower than
                // frames arrive as surely as behind one that stopped, and
                // the gate cannot tell the two apart, so the line names
                // both rather than send its reader after a dead peer.
                let message = "dropped a frame at the egress gate relay's queue; the far end of \
                               its direction is reading slower than frames arrive, or not at \
                               all, and the relay keeps draining rather than wedge the VM on it";
                match direction {
                    QueueDirection::TowardSwitch => tracing::warn!(
                        source = %addr,
                        box = who.name().as_deref(),
                        box_id = who.id(),
                        toward,
                        rule_matched = rule,
                        "{message}",
                    ),
                    QueueDirection::TowardGuest => tracing::warn!(
                        destination = %addr,
                        box = who.name().as_deref(),
                        box_id = who.id(),
                        toward,
                        rule_matched = rule,
                        "{message}",
                    ),
                }
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    toward,
                    rule_matched = rule,
                    "dropped frames at the egress gate relay's queue for more distinct \
                     addresses than the gate keeps a window per address for; one line \
                     per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the warning for one frame headed into the infrastructure deny set, at the drops' rate
    /// limit, naming the destination and the port the frame gave it. Returns whether a line was
    /// written.
    fn warn_infrastructure(
        &self,
        src: [u8; 4],
        who: Who<'_>,
        dst: [u8; 4],
        dst_port: Option<u16>,
    ) -> bool {
        match self.should_warn_at(Some(src), INFRASTRUCTURE_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    box = who.name().as_deref(),
                    box_id = who.id(),
                    destination = %Ipv4Addr::from(dst),
                    port = dst_port,
                    rule_matched = INFRASTRUCTURE_RULE,
                    "dropped a frame to an infrastructure destination; the host and the \
                     fabric are not destinations a box's egress rules admit",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = INFRASTRUCTURE_RULE,
                    "dropped frames to infrastructure destinations from more distinct \
                     source addresses than the gate keeps a window per source for; one \
                     line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the warning for one frame the gate could not decide on the configuration it asked
    /// ([`GateDrop::Internal`]), at the drops' rate limit keyed by the source and the rule. A frame
    /// whose bytes carry no source has no source field. Returns whether a line was written.
    fn warn_internal(
        &self,
        src: Option<[u8; 4]>,
        who: Who<'_>,
        dst: Option<[u8; 4]>,
        cause: InternalCause,
    ) -> bool {
        match self.should_warn_at(src, INTERNAL_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                let destination =
                    dst.map_or_else(|| "none".to_string(), |dst| Ipv4Addr::from(dst).to_string());
                let Some(src) = src else {
                    tracing::warn!(
                        box = who.name().as_deref(),
                        box_id = who.id(),
                        destination = %destination,
                        cause = cause.as_str(),
                        rule_matched = INTERNAL_RULE,
                        "dropped a frame leaving the VM at the host-side egress gate: it could not \
                         be decided on the configuration it was asked of",
                    );
                    return true;
                };
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    box = who.name().as_deref(),
                    box_id = who.id(),
                    destination = %destination,
                    cause = cause.as_str(),
                    rule_matched = INTERNAL_RULE,
                    "dropped a frame leaving the VM at the host-side egress gate: it could not \
                     be decided on the configuration it was asked of",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = INTERNAL_RULE,
                    "dropped frames from more distinct source addresses than the gate \
                     keeps a window per source for; one line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the warning for one frame to the host alias outside its row's openings, at the drops'
    /// rate limit, naming the row and the port. Returns whether a line was written.
    fn warn_host_alias(
        &self,
        src: [u8; 4],
        who: Who<'_>,
        dst_port: Option<u16>,
        row: AliasRow,
    ) -> bool {
        match self.should_warn_at(Some(src), HOST_ALIAS_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    box = who.name().as_deref(),
                    box_id = who.id(),
                    row = row.as_str(),
                    port = dst_port,
                    rule_matched = HOST_ALIAS_RULE,
                    "dropped a frame to host.min.internal at a port that no host exposure \
                     opens for this row",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = HOST_ALIAS_RULE,
                    "dropped frames to host.min.internal from more distinct source addresses \
                     than the gate keeps a window per source for; one line per rule covers \
                     the rest",
                );
                true
            }
        }
    }

    /// Emits the warning for one frame to another box's lease that the source's name rules refuse, at
    /// the drops' rate limit. Both rows are read only for a line the limiter lets through. Returns
    /// whether a line was written.
    fn warn_box_name(
        &self,
        src: [u8; 4],
        who: Who<'_>,
        dst: [u8; 4],
        target: Who<'_>,
        dst_port: Option<u16>,
    ) -> bool {
        match self.should_warn_at(Some(src), BOX_NAME_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                let target = target.resolve();
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    destination = %Ipv4Addr::from(dst),
                    port = dst_port,
                    box = who.name().as_deref(),
                    box_id = who.id(),
                    target = target.name().as_deref(),
                    rule_matched = BOX_NAME_RULE,
                    "dropped a frame to another box; this box's allow_dns_hosts does not \
                     name that box, and its allow_subnets does not cover the address",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = BOX_NAME_RULE,
                    "dropped frames to other boxes from more distinct source addresses \
                     than the gate keeps a window per source for; one line per rule \
                     covers the rest",
                );
                true
            }
        }
    }

    /// Emits the warning for one frame headed to the Box Egress Proxy's address that the lane does
    /// not admit, at the drops' rate limit, naming the destination, the port and the box when a row
    /// holds the source. Returns whether a line was written.
    fn warn_proxy_lane(
        &self,
        src: [u8; 4],
        who: Who<'_>,
        dst: [u8; 4],
        dst_port: Option<u16>,
    ) -> bool {
        match self.should_warn_at(Some(src), PROXY_LANE_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    destination = %Ipv4Addr::from(dst),
                    port = dst_port,
                    box = who.name().as_deref(),
                    box_id = who.id(),
                    rule_matched = PROXY_LANE_RULE,
                    "dropped a frame to the box egress proxy's address; the proxy's \
                     listener is a credentialed lane's infrastructure, and this box's \
                     declaration did not admit this frame",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = PROXY_LANE_RULE,
                    "dropped frames to the box egress proxy's address from more distinct \
                     source addresses than the gate keeps a window per source for; one line \
                     per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the drop's line for one frame whose source is an in-plan address no published namespace
    /// holds, at the drops' rate limit: a source no row holds drops on every frame it sends, and the
    /// point of the line is that a host can see the drop, not that it can be flooded by it. Returns
    /// whether a line was written.
    fn warn_unregistered(&self, src: [u8; 4]) -> bool {
        match self.should_warn_at(Some(src), UNREGISTERED_SOURCE_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    rule_matched = UNREGISTERED_SOURCE_RULE,
                    "dropped a frame leaving the VM from an in-plan address no published \
                     namespace holds; nothing on the host bounds the reach a frame from \
                     it would carry",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = UNREGISTERED_SOURCE_RULE,
                    "dropped frames from more distinct unregistered addresses than the \
                     gate keeps a window per source for; one line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the drop's line for one live lease no published namespace holds: a source an applied
    /// switch request named as a box's own ([`PublishedForwards::lease_live_at`]) while no row is
    /// keyed by it, so its box predates host registration. The line names the lease and the remedy,
    /// where the generic line ([`Self::warn_unregistered`]) names only the address. It has its own
    /// rule key, so one address's two lines say their own things. Returns whether a line was written.
    fn warn_live_lease(&self, src: [u8; 4]) -> bool {
        match self.should_warn_at(Some(src), UNREGISTERED_LIVE_LEASE_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    rule_matched = UNREGISTERED_LIVE_LEASE_RULE,
                    "dropped a frame leaving the VM from a live lease no published \
                     namespace holds; the box predates host registration, so restarting \
                     it registers it (T66, #1711)",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = UNREGISTERED_LIVE_LEASE_RULE,
                    "dropped frames from more distinct live leases than the gate keeps a \
                     window per source for; one line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the drop's line for one box-marked frame from the node address that no resident
    /// `host_ip` box admits ([`HOST_IP_BOXES_RULE`]), at the drops' rate limit. It names how many
    /// `host_ip` boxes were resident, so a reader can tell a frame no box admits from one sent while
    /// no `host_ip` box ran. Returns whether a line was written.
    fn warn_host_ip_unbounded(
        &self,
        src: [u8; 4],
        dst: [u8; 4],
        dst_port: Option<u16>,
        resident: usize,
    ) -> bool {
        match self.should_warn_at(Some(src), HOST_IP_BOXES_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named if resident == 0 => {
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    destination = %Ipv4Addr::from(dst),
                    port = dst_port.map(port_text).map(tracing::field::display),
                    resident_host_ip_boxes = resident,
                    rule_matched = HOST_IP_BOXES_RULE,
                    "dropped a box-marked frame from the node address: no host_ip box is \
                     resident, so no box's rules admit it",
                );
                true
            }
            WarnDecision::Named => {
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    destination = %Ipv4Addr::from(dst),
                    port = dst_port.map(port_text).map(tracing::field::display),
                    resident_host_ip_boxes = resident,
                    rule_matched = HOST_IP_BOXES_RULE,
                    "dropped a box-marked frame from the node address toward a destination \
                     no resident host_ip box's rules admit",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = HOST_IP_BOXES_RULE,
                    "dropped box-marked frames from more distinct source addresses than the \
                     gate keeps a window per source for; one line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the drop's line for one node-plane frame refused for want of a pin
    /// ([`NODE_PLANE_UNPINNED_RULE`]), at the drops' rate limit, so a reader learns which reach was
    /// refused and that no baseline entry's lookup had pinned it. Returns whether a line was
    /// written.
    fn warn_node_plane_unpinned(&self, src: [u8; 4], dst: [u8; 4], dst_port: Option<u16>) -> bool {
        match self.should_warn_at(Some(src), NODE_PLANE_UNPINNED_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    destination = %Ipv4Addr::from(dst),
                    port = dst_port.map(port_text).map(tracing::field::display),
                    rule_matched = NODE_PLANE_UNPINNED_RULE,
                    "dropped a node-plane frame leaving the VM toward an address no baseline \
                     entry pinned, or toward a pinned address at a port other than TCP 443; \
                     the node plane reaches the registry and the cache at TCP 443 on the \
                     addresses its own lookups resolved them to",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = NODE_PLANE_UNPINNED_RULE,
                    "dropped node-plane frames toward unpinned addresses from more distinct \
                     source addresses than the gate keeps a window per source for; one line \
                     per rule covers the rest",
                );
                true
            }
        }
    }

    /// Emits the drop's line for one frame the row's own rules refused toward an undeclared subnet,
    /// at the drops' rate limit, naming the destination address and the port beside the source and
    /// the rule. Returns whether a line was written.
    fn warn_undeclared_subnet(
        &self,
        src: Option<[u8; 4]>,
        who: Who<'_>,
        dst: [u8; 4],
        dst_port: Option<u16>,
        rule: &'static str,
    ) -> bool {
        match self.should_warn_at(src, rule, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                let source =
                    src.map_or_else(|| "none".to_string(), |src| Ipv4Addr::from(src).to_string());
                tracing::warn!(
                    source = %source,
                    box = who.name().as_deref(),
                    box_id = who.id(),
                    destination = %Ipv4Addr::from(dst),
                    // The frame summary reads 0 when the protocol carries no
                    // L4 port (ICMP, say): name that rather than a port 0.
                    port = dst_port.map(port_text).map(tracing::field::display),
                    rule_matched = rule,
                    "dropped a frame leaving the VM toward a subnet its rules do not \
                     declare",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = rule,
                    "dropped frames toward undeclared subnets from more distinct source \
                     addresses than the gate keeps a window per source for; one line per \
                     rule covers the rest",
                );
                true
            }
        }
    }

    /// [`Self::warn_deny_all_query`] for the cohort's refusal. The window is keyed by the node
    /// address and the name, so the cohort's members share it, and the line names no namespace.
    pub(crate) fn warn_cohort_deny_all_query(
        &self,
        src: [u8; 4],
        name: &str,
        query_type: Option<hickory_proto::rr::RecordType>,
        outside_zone: bool,
    ) -> bool {
        match self.should_warn_refusal_at(src, name, DENY_ALL_DNS_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let query_type =
                    query_type.map_or_else(|| "none".to_string(), |rtype| rtype.to_string());
                if outside_zone {
                    tracing::warn!(
                        source = %Ipv4Addr::from(src),
                        name,
                        query_type,
                        rule_matched = DENY_ALL_DNS_RULE,
                        "dropped a DNS query from the host_ip boxes, none of which names \
                         anything, for something outside the box zone at the host-side egress \
                         gate",
                    );
                } else {
                    tracing::warn!(
                        source = %Ipv4Addr::from(src),
                        name,
                        query_type,
                        rule_matched = DENY_ALL_DNS_RULE,
                        "dropped a DNS query from the host_ip boxes, none of which names \
                         anything, that is not a plain question for a box-zone name at the \
                         host-side egress gate",
                    );
                }
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = DENY_ALL_DNS_RULE,
                    "dropped deny-all boxes' DNS queries for more distinct boxes and names \
                     than the gate keeps a window for; one line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Warns for one deny-all box's DNS datagram the gate dropped ([`DENY_ALL_DNS_RULE`]), keyed
    /// by the box, the rule and the name. A flood of distinct names folds into the rule's one
    /// shared line. Returns whether a line was written.
    pub(crate) fn warn_deny_all_query(&self, refusal: &dns_pins::DenyAllRefusal) -> bool {
        let src = refusal.record.switch_addr().octets();
        match self.should_warn_refusal_at(src, &refusal.name, DENY_ALL_DNS_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let query_type = refusal
                    .query_type
                    .map_or_else(|| "none".to_string(), |rtype| rtype.to_string());
                if refusal.outside_zone {
                    tracing::warn!(
                        source = %Ipv4Addr::from(src),
                        namespace = ?refusal.record.name(),
                        name = refusal.name.as_str(),
                        query_type,
                        rule_matched = DENY_ALL_DNS_RULE,
                        "dropped a deny-all box's DNS query naming something outside the box \
                         zone at the host-side egress gate",
                    );
                } else {
                    tracing::warn!(
                        source = %Ipv4Addr::from(src),
                        namespace = ?refusal.record.name(),
                        name = refusal.name.as_str(),
                        query_type,
                        rule_matched = DENY_ALL_DNS_RULE,
                        "dropped a deny-all box's DNS query that is not a plain question for a \
                         box-zone name at the host-side egress gate",
                    );
                }
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = DENY_ALL_DNS_RULE,
                    "dropped deny-all boxes' DNS queries for more distinct boxes and names \
                     than the gate keeps a window for; one line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Warns for one frame to the resolver that [`resolver_narrowing`] dropped: a UDP query
    /// naming `name` (the first question that failed, or a placeholder in angle brackets) or a
    /// TCP segment (`name` `None`). The TCP segments of one box share one key. Returns whether a
    /// line was written.
    fn warn_resolver_drop(
        &self,
        src: [u8; 4],
        who: Who<'_>,
        rule: &'static str,
        name: Option<(&str, Option<hickory_proto::rr::RecordType>)>,
    ) -> bool {
        let key = name.map_or("<tcp>", |(name, _)| name);
        match self.should_warn_refusal_at(src, key, rule, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                let who = who.resolve();
                match name {
                    Some((name, query_type)) => {
                        let query_type = query_type
                            .map_or_else(|| "none".to_string(), |rtype| rtype.to_string());
                        tracing::warn!(
                            source = %Ipv4Addr::from(src),
                            box = who.name().as_deref(),
                            box_id = who.id(),
                            name,
                            query_type,
                            rule_matched = rule,
                            "dropped a box's DNS query at the host-side egress gate: it is not a \
                             plain question for a name the box's allow_dns_hosts declares or for \
                             a box-zone name",
                        );
                    }
                    None => {
                        tracing::warn!(
                            source = %Ipv4Addr::from(src),
                            box = who.name().as_deref(),
                            box_id = who.id(),
                            rule_matched = rule,
                            "dropped a TCP segment to the box's DNS resolver at the host-side \
                             egress gate: a box whose egress restricts names is not served DNS \
                             over TCP",
                        );
                    }
                }
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = rule,
                    "dropped boxes' frames to their DNS resolver for more distinct boxes and \
                     names than the gate keeps a window for; one line per rule covers the rest",
                );
                true
            }
        }
    }

    /// Warns for one inbound flow refused at a box's reply-flow cap, keyed by the box, the client
    /// and the rule. Returns whether a line was written.
    fn warn_inbound_flow_refused(
        &self,
        src: [u8; 4],
        namespace: Option<&str>,
        client: Ipv4Addr,
    ) -> bool {
        let refused = client.to_string();
        match self.should_warn_refusal_at(src, &refused, INBOUND_FLOW_CAP_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                tracing::warn!(
                    source = %Ipv4Addr::from(src),
                    namespace,
                    client = %client,
                    rule_matched = INBOUND_FLOW_CAP_RULE,
                    "refused an inbound flow at the box's reply-flow cap; the client's \
                     connect fails rather than the box's session",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = INBOUND_FLOW_CAP_RULE,
                    "refusing inbound flows at the reply-flow cap for more distinct clients \
                     and boxes than the gate keeps a window for; one line per rule covers \
                     the rest",
                );
                true
            }
        }
    }

    /// Warns for one opening TCP packet from the box egress proxy's address toward a box's
    /// published inside port ([`PROXY_OPENING_RULE`]). The key is the box's address, because the
    /// source is always the proxy and would fold every box into one window. Returns whether a
    /// line was written.
    fn warn_proxy_opening(&self, box_addr: [u8; 4], namespace: Option<&str>, port: u16) -> bool {
        match self.should_warn_at(Some(box_addr), PROXY_OPENING_RULE, Instant::now()) {
            WarnDecision::Silent => false,
            WarnDecision::Named => {
                tracing::warn!(
                    destination = %Ipv4Addr::from(box_addr),
                    namespace,
                    port,
                    rule_matched = PROXY_OPENING_RULE,
                    "dropped an opening TCP packet from the box egress proxy's address \
                     toward a box's published port; the proxy only answers and never \
                     opens toward a box",
                );
                true
            }
            WarnDecision::Overflow => {
                tracing::warn!(
                    rule_matched = PROXY_OPENING_RULE,
                    "dropped opening TCP packets from the box egress proxy's address toward \
                     more distinct boxes than the gate keeps a window per address for; one \
                     line per rule covers the rest",
                );
                true
            }
        }
    }
}

/// Reads the head of the guest's first request through [`HEAD_END`] and returns it with any
/// bytes read past it. Those bytes belong to the protocol the head names, so the relay must not
/// lose them. Each read takes at most [`HEAD_READ_CHUNK`] bytes, so the buffer's high-water mark
/// is [`MAX_HEAD`] plus one chunk.
///
/// # Errors
///
/// Returns the I/O error if the guest closes before the head ends, or
/// [`io::ErrorKind::InvalidData`] when the head exceeds [`MAX_HEAD`] without ending.
async fn read_request_head(guest: &mut UnixStream) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut head = Vec::with_capacity(CONNECT_REQUEST.len());
    let mut chunk = [0u8; HEAD_READ_CHUNK];
    loop {
        let n = guest.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "guest closed the connection before the switch upgrade head ended",
            ));
        }
        head.extend(chunk.iter().take(n).copied());
        if let Some(end) = find_subslice(&head, HEAD_END) {
            let carry = head.split_off(end + HEAD_END.len());
            return Ok((head, carry));
        }
        if head.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("switch upgrade head exceeded {MAX_HEAD} bytes without ending"),
            ));
        }
    }
}

/// Where `needle` first appears in `hay`, if it does.
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    // An empty needle has no position, and `windows` takes a non-zero size.
    if needle.is_empty() {
        return None;
    }
    hay.windows(needle.len())
        .position(|window| window == needle)
}

/// A reader that yields `carry` first, then the wrapped stream: the bytes a single `read` returned
/// past the end of the first request head.
struct Prefixed<R> {
    carry: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> Prefixed<R> {
    fn new(carry: Vec<u8>, inner: R) -> Self {
        Self {
            carry,
            pos: 0,
            inner,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Prefixed<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.carry.len() {
            let n = (this.carry.len() - this.pos).min(buf.remaining());
            #[expect(
                clippy::indexing_slicing,
                reason = "n is the smaller of the carry's remainder and the buffer's spare capacity"
            )]
            buf.put_slice(&this.carry[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

/// A gate over a stand-in switch, with a guest end to write frames from and a switch end that
/// reads only what the gate admitted.
#[cfg(test)]
pub(crate) mod test_support {
    use std::io;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tracing_subscriber::fmt::MakeWriter;

    use super::{CONNECT_REQUEST, EgressGate, UnregisteredSourcePhase};
    use crate::box_registry::BoxRegistry;
    use crate::net::baseline::NodePlaneBaseline;

    /// The one host exposure [`gate_decides`] adopts: TCP 8080.
    pub(crate) const NC7_EXPOSURE: crate::net::host_exposures::HostExposure =
        crate::net::host_exposures::HostExposure::tcp(8080);

    /// The gate's decision for one frame a box sent, on `registry`'s table, with the built-in
    /// baseline and [`NC7_EXPOSURE`]. `Ok` is an admit and a drop answers its rule.
    pub(crate) fn gate_decides(registry: &BoxRegistry, frame: &[u8]) -> Result<(), &'static str> {
        let table = registry.table();
        let baseline =
            NodePlaneBaseline::built_in(table.subnet()).with_host_exposure(vec![NC7_EXPOSURE]);
        table.adopt_node_baseline(&baseline);
        super::guest_frame(frame, &table, &baseline, table.kernel_now())
            .verdict
            .map(|_| ())
            .map_err(|drop| drop.rule())
    }

    /// How long the harness waits for a frame or a log line before failing the test.
    pub(crate) const DEADLINE: Duration = Duration::from_secs(5);
    /// How long the switch end must stay silent for a test to call a frame dropped.
    pub(crate) const QUIET: Duration = Duration::from_millis(150);

    /// A `MakeWriter` accumulating everything written into a shared buffer.
    #[derive(Clone, Default)]
    pub(crate) struct CaptureWriter(pub(crate) Arc<Mutex<Vec<u8>>>);

    impl CaptureWriter {
        pub(crate) fn contents(&self) -> String {
            let captured = self
                .0
                .lock()
                .expect("the capture's lock is held only across this read")
                .clone();
            String::from_utf8(captured).expect("tracing writes UTF-8")
        }
    }

    impl io::Write for CaptureWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .expect("the capture's lock is held only across this append")
                .extend_from_slice(buf);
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

    /// Installs the thread-local capture of the gate's tracing output. The gate's tasks run on
    /// this thread's current-thread runtime, so the thread-local default applies to them.
    pub(crate) fn capture_log() -> (CaptureWriter, tracing::subscriber::DefaultGuard) {
        let log = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        (log, guard)
    }

    /// One gate over a stand-in switch. `guest` is the end whose frames the gate decides, and
    /// `switch` is the switch's accepted end, which reads only what the gate admitted.
    pub(crate) struct GateHarness {
        /// Declared first so it drops before the directory of the sockets.
        pub(crate) _gate: EgressGate,
        pub(crate) guest: UnixStream,
        pub(crate) switch: UnixStream,
        pub(crate) log: CaptureWriter,
        pub(crate) table: crate::box_registry::BoxTable,
        pub(crate) gate_sock: std::path::PathBuf,
        /// Kept alive so the gate's later dials have something to reach.
        pub(crate) switch_listener: UnixListener,
        pub(crate) _dir: TempDir,
        pub(crate) _guard: tracing::subscriber::DefaultGuard,
    }

    /// Brings up one gate over a stand-in switch with the guest's connection accepted and the
    /// gate's dial of the switch accepted, but the upgrade head not yet spoken.
    pub(crate) async fn gate_connected(registry: BoxRegistry) -> GateHarness {
        gate_connected_with_phase(registry, super::UNREGISTERED_SOURCE_PHASE).await
    }

    /// [`gate_connected`] with the gate's unregistered-source phase named.
    pub(crate) async fn gate_connected_with_phase(
        registry: BoxRegistry,
        phase: UnregisteredSourcePhase,
    ) -> GateHarness {
        let baseline = crate::net::baseline::NodePlaneBaseline::built_in(registry.subnet());
        gate_connected_with_node_baseline(registry, phase, baseline).await
    }

    /// [`gate_connected_with_phase`] with the node-plane baseline set named.
    pub(crate) async fn gate_connected_with_node_baseline(
        registry: BoxRegistry,
        phase: UnregisteredSourcePhase,
        baseline: NodePlaneBaseline,
    ) -> GateHarness {
        gate_connected_on(&registry, phase, baseline).await
    }

    /// [`gate_over`] on a registry the test keeps.
    pub(crate) async fn gate_over_kept(registry: &BoxRegistry) -> GateHarness {
        let baseline = crate::net::baseline::NodePlaneBaseline::built_in(registry.subnet());
        forward_upgrade_head(
            gate_connected_on(registry, super::UNREGISTERED_SOURCE_PHASE, baseline).await,
        )
        .await
    }

    async fn gate_connected_on(
        registry: &BoxRegistry,
        phase: UnregisteredSourcePhase,
        baseline: NodePlaneBaseline,
    ) -> GateHarness {
        let dir = TempDir::new().expect("a tempdir is creatable");
        let switch_sock = dir.path().join("gvproxy-switch.sock");
        let gate_sock = dir.path().join("gvproxy-gate.sock");
        let listener = UnixListener::bind(&switch_sock).expect("binding the stand-in switch");

        let (log, _guard) = capture_log();

        let gate = EgressGate::spawn_with_phase(
            gate_sock.clone(),
            switch_sock.clone(),
            registry.table(),
            baseline,
            phase,
        )
        .expect("spawning the egress gate");

        let guest = UnixStream::connect(&gate_sock)
            .await
            .expect("connecting the guest end");
        let (switch, _) = listener.accept().await.expect("accepting the gate's dial");

        GateHarness {
            _gate: gate,
            guest,
            switch,
            log,
            table: registry.table(),
            gate_sock,
            switch_listener: listener,
            _dir: dir,
            _guard,
        }
    }

    /// [`gate_connected`] on a gate built through [`EgressGate::spawn`], the production entry.
    pub(crate) async fn gate_connected_shipped(registry: BoxRegistry) -> GateHarness {
        let dir = TempDir::new().expect("a tempdir is creatable");
        let switch_sock = dir.path().join("gvproxy-switch.sock");
        let gate_sock = dir.path().join("gvproxy-gate.sock");
        let listener = UnixListener::bind(&switch_sock).expect("binding the stand-in switch");

        let (log, _guard) = capture_log();

        let baseline = crate::net::baseline::NodePlaneBaseline::built_in(registry.subnet());

        let gate = EgressGate::spawn(
            gate_sock.clone(),
            switch_sock.clone(),
            registry.table(),
            baseline,
        )
        .expect("spawning the egress gate");

        let guest = UnixStream::connect(&gate_sock)
            .await
            .expect("connecting the guest end");
        let (switch, _) = listener.accept().await.expect("accepting the gate's dial");

        GateHarness {
            _gate: gate,
            guest,
            switch,
            log,
            table: registry.table(),
            gate_sock,
            switch_listener: listener,
            _dir: dir,
            _guard,
        }
    }

    /// Brings up one gate over a stand-in switch, deciding by `registry`'s table, with the guest
    /// sending the plain upgrade head first.
    pub(crate) async fn gate_over(registry: BoxRegistry) -> GateHarness {
        forward_upgrade_head(
            gate_connected_with_phase(registry, super::UNREGISTERED_SOURCE_PHASE).await,
        )
        .await
    }

    /// [`gate_connected_shipped`] with the upgrade completed.
    pub(crate) async fn gate_over_shipped(registry: BoxRegistry) -> GateHarness {
        forward_upgrade_head(gate_connected_shipped(registry).await).await
    }

    /// [`gate_over`] with the node-plane baseline set named.
    pub(crate) async fn gate_over_with_node_baseline(
        registry: BoxRegistry,
        phase: UnregisteredSourcePhase,
        baseline: NodePlaneBaseline,
    ) -> GateHarness {
        forward_upgrade_head(gate_connected_with_node_baseline(registry, phase, baseline).await)
            .await
    }

    /// Sends the upgrade head alone and reads it back off the switch end.
    async fn forward_upgrade_head(mut harness: GateHarness) -> GateHarness {
        harness
            .guest
            .write_all(CONNECT_REQUEST)
            .await
            .expect("writing the guest's first bytes");
        let mut head = vec![0u8; CONNECT_REQUEST.len()];
        harness
            .switch
            .read_exact(&mut head)
            .await
            .expect("reading the forwarded head");
        assert_eq!(
            head, CONNECT_REQUEST,
            "the gate forwards the switch upgrade head verbatim"
        );
        harness
    }

    /// [`gate_over`] with the guest's first write supplied by the caller, so a test can pipeline
    /// frames behind the upgrade head. The forwarded head is asserted verbatim.
    pub(crate) async fn gate_over_with(registry: BoxRegistry, first_write: Vec<u8>) -> GateHarness {
        let mut harness = gate_connected(registry).await;
        harness
            .guest
            .write_all(&first_write)
            .await
            .expect("writing the guest's first bytes");
        let mut head = vec![0u8; CONNECT_REQUEST.len()];
        harness
            .switch
            .read_exact(&mut head)
            .await
            .expect("reading the forwarded head");
        assert_eq!(
            head, CONNECT_REQUEST,
            "the gate forwards the switch upgrade head verbatim"
        );
        harness
    }

    /// Brings up one gate and has the guest speak an admitted control request, then reads the
    /// request back off the switch end and asserts it verbatim. A refused request writes nothing
    /// on, so its test builds on [`gate_connected`] instead.
    pub(crate) async fn gate_over_control(registry: BoxRegistry, request: Vec<u8>) -> GateHarness {
        let mut harness = gate_connected(registry).await;
        harness
            .guest
            .write_all(&request)
            .await
            .expect("writing the control request");
        let mut spoken = vec![0u8; request.len()];
        read_within(&mut harness.switch, &mut spoken).await;
        assert_eq!(
            spoken, request,
            "the gate forwards an admitted control request verbatim, head and body together"
        );
        harness
    }

    /// Builds the forwarder's expose request: `local` is the external listener the switch binds
    /// and `remote` is the box's address at the inside port its forwards dial.
    pub(crate) fn expose_request(local: &str, remote: &str, protocol: &str) -> Vec<u8> {
        let body = format!(r#"{{"local":"{local}","remote":"{remote}","protocol":"{protocol}"}}"#);
        daemon_request("/services/forwarder/expose", body.as_bytes())
    }

    /// The forwarder's retraction verb. The body carries the listener being closed and its
    /// protocol.
    pub(crate) fn unexpose_request(local: &str, protocol: &str) -> Vec<u8> {
        let body = format!(r#"{{"local":"{local}","protocol":"{protocol}"}}"#);
        daemon_request("/services/forwarder/unexpose", body.as_bytes())
    }

    /// A control request for `path` carrying `body`, spelled byte for byte as the guest daemon's
    /// own client writes it (`post_json_within`). It is written out here rather than borrowed
    /// from the gate, so the tests pin the spelling instead of echoing it.
    pub(crate) fn daemon_request(path: &str, body: &[u8]) -> Vec<u8> {
        let mut request = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
        )
        .into_bytes();
        request.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        request.extend_from_slice(body);
        request
    }

    /// Opens one more guest connection on the harness's gate and completes the upgrade on it,
    /// returning the guest's end and the switch end the gate dialed for it.
    pub(crate) async fn connect_over(harness: &GateHarness) -> (UnixStream, UnixStream) {
        let mut guest = UnixStream::connect(&harness.gate_sock)
            .await
            .expect("connecting another guest");
        let (mut switch, _) = harness
            .switch_listener
            .accept()
            .await
            .expect("accepting the gate's dial");
        guest
            .write_all(CONNECT_REQUEST)
            .await
            .expect("writing the upgrade head");
        let mut head = vec![0u8; CONNECT_REQUEST.len()];
        read_within(&mut switch, &mut head).await;
        assert_eq!(
            head, CONNECT_REQUEST,
            "the gate forwards the switch upgrade head verbatim"
        );
        (guest, switch)
    }

    /// Opens one more connection on the harness's gate for a control request, with no byte
    /// written on either end. The gate decides the request before writing any of it on, so the
    /// switch end next yields either the whole request or nothing.
    pub(crate) async fn connect_control(harness: &GateHarness) -> (UnixStream, UnixStream) {
        let guest = UnixStream::connect(&harness.gate_sock)
            .await
            .expect("connecting another guest");
        let (switch, _) = harness
            .switch_listener
            .accept()
            .await
            .expect("accepting the gate's dial");
        (guest, switch)
    }

    pub(crate) async fn send_frame(guest: &mut UnixStream, frame: &[u8]) {
        let mut framed = Vec::with_capacity(2 + frame.len());
        framed.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        framed.extend_from_slice(frame);
        guest
            .write_all(&framed)
            .await
            .expect("writing the framed frame");
    }

    /// Reads one length-framed frame from the switch end within [`DEADLINE`].
    pub(crate) async fn expect_frame(switch: &mut UnixStream) -> Vec<u8> {
        let mut len_buf = [0u8; 2];
        read_within(switch, &mut len_buf).await;
        let n = u16::from_le_bytes(len_buf) as usize;
        assert!(n > 0, "a zero-length frame claim is not a frame");
        let mut frame = vec![0u8; n];
        read_within(switch, &mut frame).await;
        frame
    }

    /// Reads exactly `buf` from `stream` within [`DEADLINE`].
    pub(crate) async fn read_within(stream: &mut UnixStream, buf: &mut [u8]) {
        match tokio::time::timeout(DEADLINE, stream.read_exact(buf)).await {
            Ok(read) => {
                read.expect("reading the stream");
            }
            Err(_) => panic!("expected the bytes to arrive within {DEADLINE:?}, got none"),
        }
    }

    /// Polls the captured log until it contains `needle`, failing once [`DEADLINE`] passes.
    pub(crate) async fn wait_for_log(log: &CaptureWriter, needle: &str) {
        let deadline = tokio::time::Instant::now() + DEADLINE;
        loop {
            let logged = log.contents();
            if logged.contains(needle) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected {needle:?} in the captured log within {DEADLINE:?}, got: {logged}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// After a marker frame has proved the gate decided everything before it, asserts nothing
    /// else arrived at the switch.
    pub(crate) async fn expect_silence(switch: &mut UnixStream) {
        let mut buf = [0u8; 1];
        match tokio::time::timeout(QUIET, switch.read(&mut buf)).await {
            Ok(Ok(0)) => panic!("the switch end closed; the gate's relay is down"),
            Ok(Ok(n)) => panic!(
                "{n} byte(s) arrived at the switch after the marker: a dropped frame slipped through"
            ),
            Ok(Err(e)) => panic!("reading the switch end failed: {e}"),
            Err(_) => {}
        }
    }

    /// Asserts the guest's side of a refused connection is down. A guest that sent only what its
    /// request declared reads clean EOF, and a guest whose bytes the gate refused to read finds
    /// the socket reset. Both are accepted.
    pub(crate) async fn expect_teardown(guest: &mut UnixStream) {
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, guest.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a refused guest to read"),
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => {}
            Ok(Err(e)) => panic!("reading the guest end failed: {e}"),
            Err(_) => panic!("the gate left the refused connection hanging"),
        }
    }

    /// An Ethernet II frame carrying a whole IPv4 `proto` packet from `src` to `dst`:`port`. `6`
    /// is a TCP header from port 40000 with ACK set and no payload, so it opens no flow and
    /// notes no connect. `17` is a UDP header from port 40000 with no payload. Any other
    /// protocol carries 8 bytes, the first four spelling ports 40000 and `port`.
    pub(crate) fn ipv4_frame(src: [u8; 4], proto: u8, dst: [u8; 4], port: u16) -> Vec<u8> {
        let mut transport = Vec::with_capacity(20);
        transport.extend_from_slice(&40000u16.to_be_bytes()); // source port
        transport.extend_from_slice(&port.to_be_bytes()); // destination port
        match proto {
            6 => transport
                .extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0]),
            17 => transport.extend_from_slice(&[0, 8, 0, 0]),
            _ => transport.extend_from_slice(&[0; 4]),
        }
        let total = u16::try_from(20 + transport.len()).expect("a test frame is short");
        let mut frame = Vec::with_capacity(14 + 20 + transport.len());
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        frame.extend_from_slice(&0x0800u16.to_be_bytes()); // EtherType: IPv4
        frame.extend_from_slice(&[0x45, 0]); // version 4, IHL 5, TOS
        frame.extend_from_slice(&total.to_be_bytes()); // total length
        frame.extend_from_slice(&[0; 4]); // id, flags+offset: 0
        frame.push(64); // TTL
        frame.push(proto); // protocol
        frame.extend_from_slice(&[0; 2]); // checksum (unchecked)
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&transport);
        frame
    }

    /// `frame` with the IPv4 DSCP field set to [`boxes::core::egress::BOX_COHORT_DSCP`].
    pub(crate) fn box_cohort_frame(mut frame: Vec<u8>) -> Vec<u8> {
        frame[15] = boxes::core::egress::BOX_COHORT_DSCP << 2;
        frame
    }

    /// An Ethernet II ARP frame with `spa` as its sender protocol address.
    pub(crate) fn arp_frame(spa: [u8; 4]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + 28);
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        frame.extend_from_slice(&0x0806u16.to_be_bytes()); // EtherType: ARP
        frame.extend_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
        frame.extend_from_slice(&0x0800u16.to_be_bytes()); // ptype: IPv4
        frame.push(6); // hlen
        frame.push(4); // plen
        frame.extend_from_slice(&1u16.to_be_bytes()); // oper: request
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x40, 0x00, 0x09]); // sender MAC
        frame.extend_from_slice(&spa); // sender protocol address
        frame.extend_from_slice(&[0; 6]); // target MAC
        frame.extend_from_slice(&[100, 64, 0, 1]); // target protocol address
        frame
    }

    /// An Ethernet II frame carrying an IPv6 payload.
    pub(crate) fn ipv6_frame() -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + 40);
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        frame.extend_from_slice(&0x86DDu16.to_be_bytes()); // EtherType: IPv6
        frame.extend_from_slice(&[0; 40]);
        frame
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::io;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tracing::Instrument as _;

    use boxes::EgressPolicy;
    use boxes::core::egress::{DropReason, Ipv4Cidr};
    use switch::SwitchSubnet;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::mpsc;

    use super::test_support::{
        CaptureWriter, DEADLINE, arp_frame, box_cohort_frame, capture_log, connect_control,
        connect_over, daemon_request, expect_frame, expect_silence, expect_teardown,
        expose_request, gate_connected, gate_connected_with_phase, gate_over, gate_over_control,
        gate_over_kept, gate_over_shipped, gate_over_with, gate_over_with_node_baseline,
        ipv4_frame, ipv6_frame, read_within, send_frame, unexpose_request, wait_for_log,
    };
    use super::{
        AcceptFailure, AliasRow, CONNECT_REQUEST, CONTROL_VERBS, ControlVerb, DropLimiter,
        EgressGate, GateAdmit, GateDrop, GuestSource, GuestSpeak, HANDSHAKE_TIMEOUT,
        HOST_IP_BOXES_RULE, InternalCause, MALFORMED_PUBLISH_RULE, MAX_HEAD, MAX_LIVE_RELAYS,
        MAX_NAMED_TARGET, PublishedForwards, Record, UNDECLARED_PUBLISH_RECORD_RULE,
        UNDECLARED_RETRACT_RULE, UNKNOWN_PUBLISH_ADDRESS_RULE, UNREGISTERED_LIVE_LEASE_RULE,
        UNREGISTERED_PUBLISH_RULE, UNREGISTERED_SOURCE_PHASE, UNREGISTERED_SOURCE_RULE,
        UnregisteredSourcePhase, WarnDecision, Who, accept_loop, dns_pins, max_frame,
        render_record, serve_connection,
    };
    use crate::box_registry::{BoxRegistration, BoxRegistry, BoxTable};
    use crate::net::baseline::{NodeBaselinePhase, NodePlaneBaseline};
    use crate::net::drop_limiter::{DROP_WARN_MAX_TRACKED_PAIRS, DROP_WARN_MIN_INTERVAL};

    const SUBNET: SwitchSubnet = switch::DEFAULT_SUBNET;

    /// A frame's bytes as the relay hands them to the gate.
    fn sent(frame: &[u8]) -> Vec<u8> {
        frame.to_vec()
    }

    /// The frame's TCP or UDP addressing, from the kernel's reading of it.
    fn parse_l4(frame: &[u8]) -> Option<dns_pins::L4Packet> {
        crate::net::kernel_facts::l4_packet(&netcore::frame::parse_frame(frame))
    }

    /// The live reply records the kernel's tables hold for the box at
    /// `addr`: the node's at the node's address, else the row's; `None` for
    /// an address no table holds.
    fn kernel_records(h: &super::test_support::GateHarness, addr: [u8; 4]) -> Option<usize> {
        let now = h.table.kernel_now();
        h.table
            .kernel_for_tests()
            .with_tables_at(addr, |t| t.flows.live_count(now))
    }

    /// The gate's decision for `frame`'s bytes, [`super::guest_frame`] called whole as the relay
    /// calls it. `_l4` is not read, because the gate takes the addressing from the kernel's
    /// reading of the frame.
    fn guest_verdict(
        frame: &[u8],
        _l4: Option<&dns_pins::L4Packet>,
        table: &BoxTable,
        baseline: &NodePlaneBaseline,
    ) -> Result<GateAdmit, GateDrop> {
        table.adopt_node_baseline(baseline);
        super::guest_frame(frame, table, baseline, table.kernel_now()).verdict
    }

    /// [`guest_verdict`] on the baseline the kernel's configuration already
    /// holds: for a test whose node pins a re-adoption would empty.
    fn guest_verdict_adopted(
        frame: &[u8],
        table: &BoxTable,
        baseline: &NodePlaneBaseline,
    ) -> Result<GateAdmit, GateDrop> {
        super::guest_frame(frame, table, baseline, table.kernel_now()).verdict
    }

    /// One of the node plane's own lookups in the kernel's tables, by the calls the relay makes:
    /// the node's question to the resolver and the resolver's answer naming `answers`. The
    /// kernel's configuration must already hold `baseline`, because adopting a baseline gives
    /// the node a new, empty DNS table.
    fn kernel_node_resolves(
        table: &BoxTable,
        baseline: &NodePlaneBaseline,
        name: &str,
        answers: &[Ipv4Addr],
    ) {
        let node = Ipv4Addr::from(baseline.node_addr());
        let now = table.kernel_now();
        let query = query_from(node, 40000, name);
        let facts = netcore::frame::parse_frame(&query);
        let (pkt, datagram) = crate::net::kernel_facts::udp_datagram(&query, &facts)
            .expect("the query is a whole datagram");
        if let Some((asked, txid)) = dns_pins::question_of(datagram) {
            let _asked = table.kernel_question(
                node.octets(),
                table.asked_now(node.octets()),
                false,
                pkt.dst.ip().octets(),
                &asked,
                txid,
                pkt.src.port(),
                now,
            );
        }
        let reply = dns_pins::tests::udp_payload_frame(
            SUBNET.dns_server(),
            53,
            node,
            40000,
            &dns_pins::tests::dns_response(name, answers),
        );
        let facts = netcore::frame::parse_frame(&reply);
        let (pkt, datagram) = crate::net::kernel_facts::udp_datagram(&reply, &facts)
            .expect("the reply is a whole datagram");
        let _answered = table.kernel_answer_said(
            pkt.src,
            pkt.dst.ip().octets(),
            pkt.dst.port(),
            datagram,
            now,
        );
    }

    /// The first dropped opening packet is logged once per rule and source address. Every
    /// `host_ip` box leaves from the node address, so a second `host_ip` box's opening under the
    /// same rule writes no line.
    #[test]
    fn first_opening_drop_is_logged_once_per_rule_and_source() {
        use super::{FirstOpeningDrops, NODE_PLANE_UNPINNED_RULE};
        let (log, _guard) = capture_log();
        let mut drops = FirstOpeningDrops::default();
        let node = [192, 168, 127, 2];
        let google = [142, 250, 80, 4];
        let cloudflare = [1, 1, 1, 1];

        assert!(!drops.note(NODE_PLANE_UNPINNED_RULE, node, google, Some(443), false));
        assert!(drops.note(NODE_PLANE_UNPINNED_RULE, node, google, Some(443), true));
        assert!(!drops.note(NODE_PLANE_UNPINNED_RULE, node, cloudflare, Some(443), true));
        assert!(drops.note(HOST_IP_BOXES_RULE, node, cloudflare, Some(443), true));
        assert!(!drops.note(HOST_IP_BOXES_RULE, node, google, Some(443), true));

        let lines: Vec<String> = log
            .contents()
            .lines()
            .filter(|line| line.contains("dropped the first opening packet"))
            .map(str::to_string)
            .collect();
        assert_eq!(lines.len(), 2, "one line per rule and source: {lines:#?}");
        assert!(lines[0].contains("source=192.168.127.2"), "{}", lines[0]);
        assert!(
            lines[0].contains("destination=142.250.80.4"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("port=443"), "{}", lines[0]);
        assert!(lines[0].contains(NODE_PLANE_UNPINNED_RULE), "{}", lines[0]);
        assert!(lines[1].contains("source=192.168.127.2"), "{}", lines[1]);
        assert!(lines[1].contains(HOST_IP_BOXES_RULE), "{}", lines[1]);
        assert!(lines[1].contains("destination=1.1.1.1"), "{}", lines[1]);
        assert!(lines[1].contains("port=443"), "{}", lines[1]);
    }

    const LEASE: [u8; 4] = [100, 64, 0, 9];

    /// A box that may reach `10.0.0.0/8` over TCP and nothing else.
    fn tcp_lan_box(registry: &BoxRegistry, lease: [u8; 4]) {
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(lease), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
    }

    /// A drop line names the box its address resolves to, and none for the node address, which
    /// every `host_ip` box shares with the VM's own namespace.
    #[test]
    fn a_drop_line_names_the_rows_box_and_never_the_node_row() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        tcp_lan_box(&registry, LEASE);
        let table = registry.table();

        let named = Who::of(&table, Some(LEASE)).resolve();
        assert_eq!(named.name().as_deref(), Some("web"));
        assert!(named.id().is_some(), "the row's box has an id");

        let node = Who::of(&table, Some(SUBNET.daemon_ip().octets())).resolve();
        assert!(
            node.name().is_none() && node.id().is_none(),
            "the node address names no box: {:?}",
            node.name()
        );
        assert!(Who::of(&table, None).resolve().name().is_none());
        assert!(
            Who::of(&table, Some([100, 64, 0, 250]))
                .resolve()
                .name()
                .is_none()
        );
    }

    #[tokio::test]
    async fn host_side_rules_applied_outside_vm() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        let declared = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &declared).await;
        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(
            seen, declared,
            "a declared frame reaches the switch as it was sent"
        );

        let undeclared = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        let marker = ipv4_frame(LEASE, 6, [10, 9, 9, 9], 80);
        send_frame(&mut h.guest, &undeclared).await;
        send_frame(&mut h.guest, &marker).await;
        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(
            seen, marker,
            "the undeclared frame never reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;

        wait_for_log(&h.log, "egress-undeclared-subnet").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("source=100.64.0.9"),
            "the drop line carries the source address, got: {logged}"
        );
        assert!(
            logged.contains("rule_matched=\"egress-undeclared-subnet\""),
            "the drop line carries the rule, got: {logged}"
        );

        let second = ipv4_frame(LEASE, 6, [203, 0, 113, 8], 443);
        send_frame(&mut h.guest, &second).await;
        send_frame(&mut h.guest, &marker).await;
        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(
            seen, marker,
            "the marker still arrives; the drop is not a reset"
        );
        expect_silence(&mut h.switch).await;
        assert_eq!(
            h.log.contents().matches("egress-undeclared-subnet").count(),
            1,
            "one drop line per source address per rule per interval, got: {}",
            h.log.contents()
        );
    }

    /// The switch's own address is a control surface, not a destination a box's egress rules
    /// decide. gvproxy's API listens on the gateway address, so the refusal is keyed to the
    /// address and every port but the resolver's. The test's port stands for any port the API
    /// could be probed on.
    #[tokio::test]
    async fn box_cannot_reach_switch_api() {
        let registry = BoxRegistry::new(SUBNET);
        let bare = [100, 64, 0, 9];
        let open = [100, 64, 0, 10];
        let unregistered = [100, 64, 0, 99];
        registry.register(
            BoxRegistration::new("bare", Ipv4Addr::from(bare), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        registry.register(
            BoxRegistration::new("open", Ipv4Addr::from(open), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([9999])
                .with_egress_policy(EgressPolicy::default()),
        );
        let mut h = gate_over(registry).await;

        let api_port = 443;
        let bare_probe = ipv4_frame(bare, 6, SUBNET.gateway().octets(), api_port);
        let open_probe = ipv4_frame(open, 6, SUBNET.gateway().octets(), api_port);
        let unregistered_probe = ipv4_frame(unregistered, 6, SUBNET.gateway().octets(), api_port);
        let marker = ipv4_frame(bare, 6, [10, 9, 9, 9], 80);
        send_frame(&mut h.guest, &bare_probe).await;
        send_frame(&mut h.guest, &open_probe).await;
        send_frame(&mut h.guest, &unregistered_probe).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the marker arrives; the three gateway probes do not"
        );
        expect_silence(&mut h.switch).await;

        let bare_dns = ipv4_frame(bare, 17, SUBNET.gateway().octets(), 53);
        let open_dns = ipv4_frame(open, 17, SUBNET.gateway().octets(), 53);
        let bare_dns_tcp = ipv4_frame(bare, 6, SUBNET.gateway().octets(), 53);
        let open_dns_tcp = ipv4_frame(open, 6, SUBNET.gateway().octets(), 53);
        send_frame(&mut h.guest, &bare_dns).await;
        send_frame(&mut h.guest, &open_dns).await;
        send_frame(&mut h.guest, &bare_dns_tcp).await;
        send_frame(&mut h.guest, &open_dns_tcp).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            bare_dns,
            "the no-egress-section box's resolver frame reaches the switch"
        );
        assert_eq!(
            expect_frame(&mut h.switch).await,
            open_dns,
            "the allow-all box's resolver frame reaches the switch"
        );
        assert_eq!(
            expect_frame(&mut h.switch).await,
            bare_dns_tcp,
            "the no-egress-section box's TCP resolver frame reaches the switch"
        );
        assert_eq!(
            expect_frame(&mut h.switch).await,
            open_dns_tcp,
            "the allow-all box's TCP resolver frame reaches the switch"
        );

        let icmp_probe = ipv4_frame(bare, 1, SUBNET.gateway().octets(), 0);
        send_frame(&mut h.guest, &icmp_probe).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the ICMP probe at the gateway is refused"
        );
        expect_silence(&mut h.switch).await;

        wait_for_log(&h.log, "egress-switch-control-surface").await;
        let logged = h.log.contents();
        for source in ["100.64.0.9", "100.64.0.10", "100.64.0.99"] {
            assert!(
                logged.contains(&format!("source={source}")),
                "the drop line carries {source}'s address, got: {logged}"
            );
        }
        assert!(
            logged.contains("port=443"),
            "the drop line carries the port the frame named, got: {logged}"
        );
    }

    #[tokio::test]
    async fn dns_box_undeclared_destination_decided_on_host() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: Some(vec!["198.51.100.0/24".to_string()]),
                }),
        );
        // A name list declared empty can never pin, so its undeclared frames are refused like a
        // no-names row's.
        let empty = [100, 64, 0, 10];
        registry.register(
            BoxRegistration::new("closed-names", Ipv4Addr::from(empty), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(Vec::new()),
                    deny_subnets: None,
                }),
        );
        let mut h = gate_over(registry).await;

        let resolved = ipv4_frame(LEASE, 6, [93, 184, 216, 34], 443);
        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        send_frame(&mut h.guest, &resolved).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "with no pin yet, the undeclared destination is the host's drop; the marker did"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, "egress-undeclared-subnet").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("source=100.64.0.9")
                && logged.contains("rule_matched=\"egress-undeclared-subnet\""),
            "the drop is the host's own, named under its rule: {logged}"
        );

        let query = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the box's own query reaches the switch, byte for byte"
        );
        let reply = answer_toward(
            Ipv4Addr::from(LEASE),
            40000,
            "example.com",
            Ipv4Addr::new(93, 184, 216, 34),
        );
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the box in full, read on its way and held back by nothing"
        );

        wait_for_log(&h.log, "filled the box's host-side DNS admission table").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("switch_addr=100.64.0.9")
                && logged.contains("namespace=weather")
                && logged.contains("name=\"example.com\""),
            "the first-fill line names the box and the name, got: {logged}"
        );
        assert_eq!(
            logged
                .matches("filled the box's host-side DNS admission table")
                .count(),
            1,
            "one line per box, not one per answer or per lookup: {logged}"
        );

        send_frame(&mut h.guest, &resolved).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            resolved,
            "the destination the box's own answer named reaches the switch now"
        );

        let sibling = ipv4_frame(LEASE, 6, [93, 184, 216, 36], 443);
        send_frame(&mut h.guest, &sibling).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the sibling the answer did not name never reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;

        let denied = ipv4_frame(LEASE, 6, [198, 51, 100, 9], 443);
        send_frame(&mut h.guest, &denied).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the denied range is the host's own drop, pin or no pin; the marker did"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, "egress-denied-subnet").await;

        let undeclared = ipv4_frame(empty, 6, [93, 184, 216, 34], 443);
        let empty_marker = ipv4_frame(empty, 6, [203, 0, 113, 7], 443);
        send_frame(&mut h.guest, &undeclared).await;
        send_frame(&mut h.guest, &empty_marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            empty_marker,
            "an empty name list is no grant: the undeclared frame is the host's drop"
        );
        expect_silence(&mut h.switch).await;

        // The gate decides on the kernel's table, so the daemon's pin counters count no decision.
        assert!(
            kernel_admits(&h, LEASE, [93, 184, 216, 34]),
            "the kernel's DNS table admits the address the answer named"
        );
        assert!(
            !kernel_admits(&h, LEASE, [93, 184, 216, 36]),
            "the kernel's DNS table does not admit the address's sibling"
        );
    }

    #[tokio::test]
    async fn a_row_that_resolves_names_still_takes_every_other_drop_on_the_host() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: Some(vec!["198.51.100.0/24".to_string()]),
                }),
        );
        let mut h = gate_over(registry).await;

        let query = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the box's own query reaches the switch, byte for byte"
        );
        let reply = answer_toward(
            Ipv4Addr::from(LEASE),
            40000,
            "example.com",
            Ipv4Addr::new(93, 184, 216, 34),
        );
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the box in full"
        );
        wait_for_log(&h.log, "filled the box's host-side DNS admission table").await;

        let pinned = ipv4_frame(LEASE, 6, [93, 184, 216, 34], 443);
        send_frame(&mut h.guest, &pinned).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            pinned,
            "the pinned destination is admitted over TCP"
        );

        let denied = ipv4_frame(LEASE, 6, [198, 51, 100, 9], 443);
        let gateway = SUBNET.dns_server().octets();
        let switch_api = ipv4_frame(LEASE, 6, gateway, 443);
        let udp_to_pinned = ipv4_frame(LEASE, 17, [93, 184, 216, 34], 443);
        let stranger = [203, 0, 113, 7];
        let from_stranger = ipv4_frame(stranger, 6, [93, 184, 216, 34], 443);
        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        for frame in [&denied, &switch_api, &udp_to_pinned, &from_stranger] {
            send_frame(&mut h.guest, frame).await;
        }
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the four frames never reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;

        for rule in [
            "egress-denied-subnet",
            "egress-switch-control-surface",
            "egress-undeclared-protocol",
            "egress-unknown-source",
        ] {
            wait_for_log(&h.log, rule).await;
        }
        let logged = h.log.contents();
        assert!(
            logged.contains("source=100.64.0.9") && logged.contains("source=203.0.113.7"),
            "the drop lines name the row's address and the stranger's, got: {logged}"
        );
    }

    /// A reply-shaped frame on the guest-to-switch leg pins nothing. The forged source is the
    /// gateway, which no row holds, so the gate drops it before the switch sees it.
    #[tokio::test]
    async fn a_reply_forged_on_the_guest_side_pins_nothing() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        let mut h = gate_over(registry).await;

        let query = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the box's own query reaches the switch, byte for byte"
        );
        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let reply = answer_toward(Ipv4Addr::from(LEASE), 40000, "example.com", answer);
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the box in full"
        );
        wait_for_log(&h.log, "filled the box's host-side DNS admission table").await;

        let forged_answer = Ipv4Addr::new(192, 0, 2, 50);
        let forged = answer_toward(Ipv4Addr::from(LEASE), 40000, "example.com", forged_answer);
        send_frame(&mut h.guest, &forged).await;
        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the forged reply never reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, "egress-unknown-source").await;

        let to_forged = ipv4_frame(LEASE, 6, forged_answer.octets(), 443);
        send_frame(&mut h.guest, &to_forged).await;
        let second_marker = ipv4_frame(LEASE, 6, [203, 0, 113, 8], 443);
        send_frame(&mut h.guest, &second_marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            second_marker,
            "the address the forged reply named stays the host's drop; the \
             second marker did"
        );
        wait_for_log(&h.log, "egress-undeclared-subnet").await;
        // The gate decides on the kernel's table, so the daemon's pin counters count no decision.
        assert!(
            !kernel_admits(&h, LEASE, forged_answer.octets()),
            "no pin was ever written for the forged answer's address"
        );
    }

    #[tokio::test]
    async fn hostile_relay_reaches_only_the_pinned_answers() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: Some(vec!["198.51.100.0/24".to_string()]),
                }),
        );
        let mut h = gate_over(registry).await;

        let query = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the box's own query reaches the switch, byte for byte"
        );
        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let reply = answer_toward(Ipv4Addr::from(LEASE), 40000, "example.com", answer);
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the box in full"
        );
        wait_for_log(&h.log, "filled the box's host-side DNS admission table").await;

        // A reply pins only as the answer to an outstanding question, and the first reply
        // consumed the first one.
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the box's retransmitted query reaches the switch too"
        );

        let hostile_reply = dns_pins::tests::udp_payload_frame(
            SUBNET.dns_server(),
            53,
            Ipv4Addr::from(LEASE),
            40000,
            &dns_pins::tests::dns_response(
                "example.com",
                &[
                    Ipv4Addr::new(198, 51, 100, 50),
                    Ipv4Addr::new(169, 254, 169, 254),
                ],
            ),
        );
        send_frame(&mut h.switch, &hostile_reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            hostile_reply,
            "a reply whose answers were refused still reaches the box in full"
        );
        wait_for_log(&h.log, "an allowed name resolved into a refused range").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("rule_matched=\"dns-rebinding-denied-subnet\"")
                && logged.contains("rule_matched=\"dns-rebinding-infrastructure\"")
                && logged.contains("name=\"example.com\"")
                && logged.contains("answer=198.51.100.50")
                && logged.contains("answer=169.254.169.254"),
            "each refused answer says so in the shared refusal format, got: {logged}"
        );

        let pinned = ipv4_frame(LEASE, 6, answer.octets(), 443);
        send_frame(&mut h.guest, &pinned).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            pinned,
            "the pinned destination is the one that reaches the switch"
        );

        let sibling = ipv4_frame(LEASE, 6, [93, 184, 216, 36], 443);
        let private = ipv4_frame(LEASE, 6, [10, 9, 9, 9], 443);
        let metadata = ipv4_frame(LEASE, 6, [169, 254, 169, 254], 443);
        let denied = ipv4_frame(LEASE, 6, [198, 51, 100, 9], 443);
        let other_public = ipv4_frame(LEASE, 6, [192, 0, 2, 99], 443);
        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        for frame in [&sibling, &private, &metadata, &denied, &other_public] {
            send_frame(&mut h.guest, frame).await;
        }
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "none of the hostile frames reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;

        for rule in [
            "egress-undeclared-subnet",
            "egress-infrastructure-destination",
            "egress-denied-subnet",
        ] {
            wait_for_log(&h.log, rule).await;
        }
        let logged = h.log.contents();
        assert_eq!(
            logged.matches("egress-undeclared-subnet").count(),
            1,
            "one rate-limited line for the two frames no pin names: {logged}"
        );
        assert_eq!(
            logged.matches("egress-infrastructure-destination").count(),
            1,
            "one rate-limited line for the two infrastructure destinations: {logged}"
        );

        // The gate decides on the kernel's table, so the daemon's pin counters count no decision.
        assert!(
            kernel_admits(&h, LEASE, answer.octets()),
            "the kernel's DNS table admits the answered address: {logged}"
        );
        for unnamed in [[93, 184, 216, 36], [192, 0, 2, 99]] {
            assert!(
                !kernel_admits(&h, LEASE, unnamed),
                "the kernel's DNS table admits no address the answers did not name: {logged}"
            );
        }
    }

    #[tokio::test]
    async fn allowed_xn_name_resolves_and_connects_outside_vm() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(Vec::new()),
                    allow_dns_hosts: Some(vec!["xn--bcher-kva.example".to_string()]),
                    deny_subnets: None,
                }),
        );
        let mut h = gate_over(registry).await;

        let query = query_from(Ipv4Addr::from(LEASE), 40000, "XN--Bcher-kva.Example.");
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the query for the allowed xn-- name reaches the switch, byte for byte"
        );
        let answer = Ipv4Addr::new(93, 184, 216, 44);
        let reply = answer_toward(
            Ipv4Addr::from(LEASE),
            40000,
            "xn--bcher-kva.example.",
            answer,
        );
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the box in full"
        );
        wait_for_log(&h.log, "filled the box's host-side DNS admission table").await;
        let logged = h.log.contents();
        assert!(
            kernel_admits(&h, LEASE, answer.octets()),
            "the kernel's DNS table admits the address answered for the xn-- name: {logged}"
        );

        let connect = ipv4_frame(LEASE, 6, answer.octets(), 443);
        send_frame(&mut h.guest, &connect).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            connect,
            "the box's connection to the answered address reaches the switch"
        );

        let unanswered = ipv4_frame(LEASE, 6, [93, 184, 216, 45], 443);
        send_frame(&mut h.guest, &unanswered).await;
        expect_silence(&mut h.switch).await;
    }

    #[tokio::test]
    async fn a_closed_relay_connection_retires_the_pins_it_filled() {
        let registry = BoxRegistry::new(SUBNET);
        let weather_box =
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                });
        registry.register(weather_box.clone());
        // No drainer runs, so the row stays published once the connection ends.
        let reports = registry
            .take_withdrawal_reports()
            .expect("the withdrawal reports' receiver is taken once");
        let mut h = gate_over(registry.clone()).await;

        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the box's declared frame reaches the switch"
        );
        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let lookup = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        let reply = answer_toward(Ipv4Addr::from(LEASE), 40000, "example.com", answer);
        send_frame(&mut h.guest, &lookup).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            lookup,
            "the box's own query reaches the switch, byte for byte"
        );
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the box in full"
        );
        wait_for_log(&h.log, "filled the box's host-side DNS admission table").await;
        let pinned = ipv4_frame(LEASE, 6, answer.octets(), 443);
        send_frame(&mut h.guest, &pinned).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            pinned,
            "the pinned destination is admitted while the connection lives"
        );

        assert!(
            kernel_admits(&h, LEASE, answer.octets()),
            "before the retire, the box's own answer admits for its row"
        );
        h.table.kernel_retire_dns_for_tests(Ipv4Addr::from(LEASE));
        assert!(
            !kernel_admits(&h, LEASE, answer.octets()),
            "the retire leaves the pinned address refused for the same row"
        );

        send_frame(&mut h.guest, &lookup).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            lookup,
            "the box's second lookup reaches the switch"
        );
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the second reply reaches the box in full"
        );
        send_frame(&mut h.guest, &pinned).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            pinned,
            "the re-pinned destination is admitted while the connection lives"
        );
        h.guest.shutdown().await.expect("closing the guest's side");

        // The report is filed after the retire, so waiting for it is waiting for the retire.
        let deadline = tokio::time::Instant::now() + DEADLINE;
        let report = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the withdrawal report is not filed within {DEADLINE:?}"
            );
            match reports.try_recv() {
                Ok(report) => break report,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    panic!("the withdrawal channel is down; nothing will file a report")
                }
            }
        };
        assert_eq!(
            report.iter().map(|&(addr, _, _)| addr).collect::<Vec<_>>(),
            vec![LEASE],
            "the closed relay's report names the box whose traffic it carried"
        );

        let (mut guest, mut switch) = connect_over(&h).await;
        send_frame(&mut guest, &pinned).await;
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "the closed connection's pins retired with it: the pinned address \
             is refused for the very row it was pinned for; the marker did"
        );
        expect_silence(&mut switch).await;

        registry.register(weather_box);
        send_frame(&mut guest, &pinned).await;
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "the re-registered row inherits nothing: fail-closed until its \
             own lookups pin again; the marker did"
        );
        expect_silence(&mut switch).await;

        send_frame(&mut guest, &lookup).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            lookup,
            "the re-registered row's own lookup reaches the switch"
        );
        send_frame(&mut switch, &reply).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            reply,
            "its reply reaches the box in full"
        );
        send_frame(&mut guest, &pinned).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            pinned,
            "the re-registered row's own answer pins its destination again"
        );
    }

    #[tokio::test]
    async fn host_gate_passes_replies_on_admitted_inbound_flows() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080, 8081])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let tcp_publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let udp_publish = expose_request("127.0.0.1:8081", "100.64.0.9:18081", "udp");
        let h = gate_over_control(registry, tcp_publish).await;
        let (mut control_guest, mut control_switch) = connect_control(&h).await;
        control_guest
            .write_all(&udp_publish)
            .await
            .expect("writing the UDP mapping's publish");
        let mut spoken = vec![0u8; udp_publish.len()];
        read_within(&mut control_switch, &mut spoken).await;
        assert_eq!(
            spoken, udp_publish,
            "the gate forwards the UDP mapping's publish verbatim"
        );

        let (mut guest, mut switch) = connect_over(&h).await;

        h.table.kernel_shrink_reply_cap_for_tests(LEASE, 2);

        let forwarder = SUBNET.gateway();
        let sibling = Ipv4Addr::new(100, 64, 0, 10);

        let dial = dns_pins::tests::tcp_frame(
            forwarder,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &dial).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            dial,
            "the gate delivers the forwarder's dial toward the box's published port"
        );
        wait_for_log(
            &h.log,
            "recorded the box's first inbound flow at its published port",
        )
        .await;
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(1),
            "the delivered dial is the one flow the box holds a record for"
        );

        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut guest, &answer).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            answer,
            "the box's answer to the forwarder passes the host gate, byte for byte"
        );

        let query = dns_pins::tests::udp_payload_frame(
            sibling,
            40001,
            Ipv4Addr::from(LEASE),
            18081,
            b"knock knock",
        );
        send_frame(&mut switch, &query).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            query,
            "the gate delivers the sibling's datagram toward the other published port"
        );
        let reply = dns_pins::tests::udp_payload_frame(
            Ipv4Addr::from(LEASE),
            18081,
            sibling,
            40001,
            b"who is there",
        );
        send_frame(&mut guest, &reply).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            reply,
            "the box's datagram answer passes the same shared reverse-tuple decision"
        );
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(2),
            "one record per admitted inbound flow, TCP and UDP alike"
        );

        let external_client = Ipv4Addr::new(100, 64, 0, 12);
        let external_dial = dns_pins::tests::tcp_frame(
            external_client,
            40003,
            Ipv4Addr::from(LEASE),
            8080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &external_dial).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            external_dial,
            "the gate delivers the external-end dial like any ingress frame"
        );
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(2),
            "a dial at the mapping's external end opens no record: no publish dials it"
        );

        let unopened = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            sibling,
            40002,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        let from_external = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            8080,
            external_client,
            40003,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        let own_connect = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            40000,
            sibling,
            443,
            boxes::core::egress::TCP_SYN,
        );
        for frame in [&unopened, &from_external, &own_connect] {
            send_frame(&mut guest, frame).await;
        }
        let marker = arp_frame(LEASE);
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "no frame a recorded flow reverses reached the switch; the marker did"
        );
        expect_silence(&mut switch).await;
        wait_for_log(&h.log, "egress-undeclared-subnet").await;

        let flood = dns_pins::tests::tcp_frame(
            Ipv4Addr::new(100, 64, 0, 11),
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &flood).await;
        let noise = arp_frame(forwarder.octets());
        send_frame(&mut switch, &noise).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            noise,
            "the refused dial never reached the box; the frame behind it did"
        );
        wait_for_log(
            &h.log,
            "refused an inbound flow at the box's reply-flow cap",
        )
        .await;
        assert_eq!(
            h.table.kernel_for_tests().refused_at_cap_of(LEASE),
            Some(1),
            "the refusal at the cap is the per-box counter a status surface reads"
        );
        send_frame(&mut switch, &query).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            query,
            "a recorded flow's inbound traffic still refreshes at the cap"
        );
        send_frame(&mut guest, &reply).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            reply,
            "a recorded flow's answer still passes at the cap"
        );
    }

    #[tokio::test]
    async fn the_first_inbound_flow_line_names_the_box_as_an_unquoted_namespace() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry, publish).await;
        let (mut guest, mut switch) = connect_over(&h).await;
        let dial = dns_pins::tests::tcp_frame(
            SUBNET.gateway(),
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &dial).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            dial,
            "the dial reaches the box"
        );
        let first = "recorded the box's first inbound flow at its published port";
        wait_for_log(&h.log, first).await;
        let logged = h.log.contents();
        let line = logged
            .lines()
            .find(|line| line.contains(first))
            .expect("the first-inbound-flow line was written");
        assert!(
            line.contains("namespace=web ") && !line.contains("namespace=\""),
            "the box is named as namespace=web, unquoted: {line}"
        );
    }

    #[tokio::test]
    async fn host_gate_reply_record_never_opened_by_the_box() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:8080", "tcp");
        let h = gate_over_control(registry, publish).await;
        let (mut guest, mut switch) = connect_over(&h).await;
        // Outside the plan's address block, so a frame the box sends wearing it is an unknown
        // source's.
        let client = Ipv4Addr::new(203, 0, 113, 50);

        let forged = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            8080,
            client,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        let self_connect = dns_pins::tests::tcp_frame(
            client,
            40000,
            Ipv4Addr::from(LEASE),
            8080,
            boxes::core::egress::TCP_SYN,
        );
        for frame in [&forged, &self_connect] {
            send_frame(&mut guest, frame).await;
        }
        let marker = arp_frame(LEASE);
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "neither the forged answer nor the self-connect reached the switch; the marker did"
        );
        expect_silence(&mut switch).await;
        // No record held, not no entry: a box's tables exist from its registration.
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(0),
            "nothing the box sent opened a record: the egress leg's lookup is read-only"
        );

        let midstream = dns_pins::tests::tcp_frame(
            client,
            40000,
            Ipv4Addr::from(LEASE),
            8080,
            boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut switch, &midstream).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            midstream,
            "the mid-stream segment is delivered like any other inbound frame"
        );
        let unpublished = dns_pins::tests::tcp_frame(
            client,
            40000,
            Ipv4Addr::from(LEASE),
            9999,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &unpublished).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            unpublished,
            "the gate delivers a SYN at an unpublished port; the box's ingress is its own"
        );
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(0),
            "the delivered frames minted the box's entry and opened no flow: only an \
             opening packet at a port a publish dials records"
        );

        let from_unpublished = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            9999,
            client,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        for frame in [&forged, &from_unpublished] {
            send_frame(&mut guest, frame).await;
        }
        let marker = arp_frame(LEASE);
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "the box's answers to the flows nothing recorded still drop; the marker passed"
        );
        expect_silence(&mut switch).await;

        let connect = dns_pins::tests::tcp_frame(
            client,
            40000,
            Ipv4Addr::from(LEASE),
            8080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &connect).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            connect,
            "the gate delivers the client's connect at the published port"
        );
        wait_for_log(
            &h.log,
            "recorded the box's first inbound flow at its published port",
        )
        .await;
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(1),
            "the delivered opening packet is the one thing that records"
        );

        send_frame(&mut guest, &forged).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            forged,
            "the same answer passes once the flow it reverses was recorded"
        );
    }

    /// The switch's forwarder dials arrive NAT'd from the gateway, so a box's answer names the
    /// gateway. The reply-flow record is consulted before every other egress check.
    #[test]
    fn a_reply_to_the_gateway_is_admitted_before_the_control_surface_refuses() {
        let registry = BoxRegistry::new(SUBNET);
        let web = || {
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                })
        };
        registry.register(web());
        let forwards = PublishedForwards::new();
        forwards
            .note_published(
                ([127, 0, 0, 1], 8080),
                LEASE,
                18080,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row,
            )
            .expect("an empty ledger has room for one publish");
        assert!(
            forwards.inside_published(LEASE, 18080),
            "the mapping's inside port is the port the recording is bounded by"
        );

        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let bare = BoxRegistry::new(SUBNET);
        bare.register(web());
        let bare_table = bare.table();

        let decide = |frame: &[u8]| {
            let l4 = parse_l4(frame).expect("the frame builder's IPv4 header always parses");
            guest_verdict(frame, Some(&l4), &table, &baseline)
        };

        let forwarder = SUBNET.gateway();
        let dial = dns_pins::tests::tcp_frame(
            forwarder,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        assert_eq!(
            table.kernel_toward_guest(&dial, true, table.kernel_now()),
            Some(netcore::ingress::Seen::Flow(netcore::flow::Inbound::Opened)),
            "the kernel records the forwarder's opening dial"
        );

        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        assert_eq!(
            decide(&answer),
            Ok(GateAdmit::Row),
            "the record admits the box's answer to the forwarder ahead of \
             every other check, as a row's admit"
        );

        assert_eq!(
            guest_verdict(&answer, None, &bare_table, &baseline),
            Err(GateDrop::SwitchControlSurface {
                src: LEASE,
                dst_port: 40000
            }),
            "without the record the same answer is refused at the switch's \
             own address, before the row's deny-all is ever read"
        );

        let unopened = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            39999,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        assert_eq!(
            decide(&unopened),
            Err(GateDrop::SwitchControlSurface {
                src: LEASE,
                dst_port: 39999
            }),
            "an answer to a client port no recorded flow opened is not the \
             record's reverse"
        );
        let from_external = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            8080,
            forwarder,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        assert_eq!(
            decide(&from_external),
            Err(GateDrop::SwitchControlSurface {
                src: LEASE,
                dst_port: 40000
            }),
            "an answer from the mapping's external end reverses no recorded \
             flow: no publish dials that port"
        );
    }

    /// A sibling's bare SYN with its sequence number set, the way a kernel
    /// opens: the TCP header is the frame builder's last twenty bytes.
    fn sibling_syn(src: [u8; 4], dst: [u8; 4], dst_port: u16, seq: u32) -> Vec<u8> {
        let mut syn = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(src),
            40000,
            Ipv4Addr::from(dst),
            dst_port,
            boxes::core::egress::TCP_SYN,
        );
        let at = syn.len() - 20 + 4;
        syn[at..at + 4].copy_from_slice(&seq.to_be_bytes());
        syn
    }

    /// The reset the in-VM relay's gate refuses `syn` with: the
    /// shared builder's bytes, so the gate is tested against the refusal
    /// the guest actually writes.
    fn refusal_of(syn: &[u8]) -> Vec<u8> {
        let segment = switch::refusal::classify(syn).expect("the SYN parses as the relay reads it");
        switch::refusal::refused_tcp_reset(syn, &segment)
            .expect("a bare SYN is refused with a reset")
    }

    /// The in-VM relay answers a SYN at an unpublished port with a reset sourced from the box.
    /// The ingress leg's note of the delivered SYN admits exactly one reset in a kernel
    /// refusal's shape past a deny-all row, so the sibling's connect is refused, not timed out.
    #[test]
    fn gate_verdict_admits_deny_all_box_refusal_of_sibling_connect() {
        const SIBLING: [u8; 4] = [100, 64, 0, 10];
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        registry.register(
            BoxRegistration::new("peer", Ipv4Addr::from(SIBLING), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["100.64.0.0/10".to_string()]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let decide = |frame: &[u8]| {
            let l4 = parse_l4(frame).expect("the frame builder's IPv4 header always parses");
            guest_verdict(frame, Some(&l4), &table, &baseline)
        };
        let note = |frame: &[u8]| {
            let _seen = table.kernel_toward_guest(frame, false, table.kernel_now());
        };

        let syn = sibling_syn(SIBLING, LEASE, 18121, 1000);
        let reset = refusal_of(&syn);
        assert!(
            decide(&reset).is_err(),
            "a reset no delivered SYN asked for is the deny-all row's to drop"
        );

        note(&syn);
        let syn_ack = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18121,
            Ipv4Addr::from(SIBLING),
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        assert!(
            decide(&syn_ack).is_err(),
            "the note admits a refusal, never an accept at the unpublished port"
        );
        let other_numbers = refusal_of(&sibling_syn(SIBLING, LEASE, 18121, 5000));
        assert!(
            decide(&other_numbers).is_err(),
            "a reset that does not acknowledge the noted SYN is not its refusal"
        );
        assert_eq!(
            decide(&reset),
            Ok(GateAdmit::Row),
            "the refusal of the delivered SYN reaches the sibling: refused, not timed out"
        );
        assert!(
            decide(&reset).is_err(),
            "one delivered SYN buys one refusal"
        );

        note(&syn);
        let initiated = sibling_syn(LEASE, SIBLING, 18118, 7);
        assert!(
            decide(&initiated).is_err(),
            "the deny-all box's own SYN to its sibling still drops"
        );

        let fresh = sibling_syn(SIBLING, LEASE, 18122, 1000);
        note(&fresh);
        let window = u64::try_from(super::REFUSAL_WINDOW.as_millis()).unwrap_or(u64::MAX);
        let past_the_window = netcore::time::Instant {
            ms: table.kernel_now().ms + window + 1,
        };
        table.adopt_node_baseline(&baseline);
        assert!(
            super::guest_frame(&refusal_of(&fresh), &table, &baseline, past_the_window)
                .verdict
                .is_err(),
            "a refusal after the window drops like any frame the row refuses"
        );
    }

    #[test]
    fn one_source_cannot_take_every_refusal_note() {
        const FLOODER: [u8; 4] = [100, 64, 0, 10];
        const OTHER: [u8; 4] = [100, 64, 0, 11];
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let decide = |frame: &[u8]| {
            let l4 = parse_l4(frame).expect("the frame builder's IPv4 header always parses");
            guest_verdict(frame, Some(&l4), &table, &baseline)
        };
        let note = |frame: &[u8]| {
            let _seen = table.kernel_toward_guest(frame, false, table.kernel_now());
        };

        let share = u16::try_from(super::REFUSAL_NOTES_PER_SOURCE).expect("the share is small");
        for port in 0..share {
            note(&sibling_syn(FLOODER, LEASE, 20000 + port, 1000));
        }
        let past_share = sibling_syn(FLOODER, LEASE, 20000 + share, 1000);
        note(&past_share);
        assert!(
            decide(&refusal_of(&past_share)).is_err(),
            "a source at its share notes no more: its connect times out"
        );
        let other = sibling_syn(OTHER, LEASE, 20000, 1000);
        note(&other);
        assert_eq!(
            decide(&refusal_of(&other)),
            Ok(GateAdmit::Row),
            "another source's connect is still refused, not timed out"
        );
        assert_eq!(
            decide(&refusal_of(&sibling_syn(FLOODER, LEASE, 20000, 1000))),
            Ok(GateAdmit::Row),
            "the flooder's noted connects within its share are refused"
        );
    }

    #[tokio::test]
    async fn host_gate_delivers_deny_all_box_refusal_of_unpublished_port() {
        const SIBLING: [u8; 4] = [100, 64, 0, 10];
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:8080", "tcp");
        let h = gate_over_control(registry, publish).await;
        let (mut guest, mut switch) = connect_over(&h).await;

        let initiated = sibling_syn(LEASE, SIBLING, 18118, 7);
        send_frame(&mut guest, &initiated).await;
        let marker = arp_frame(LEASE);
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "the deny-all box's own SYN to its sibling dropped; the marker passed"
        );
        expect_silence(&mut switch).await;

        let syn = sibling_syn(SIBLING, LEASE, 18121, 1000);
        send_frame(&mut switch, &syn).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            syn,
            "the sibling's SYN at the unpublished port is delivered to the box's side"
        );
        let reset = refusal_of(&syn);
        send_frame(&mut guest, &reset).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            reset,
            "the refusal reaches the sibling through the deny-all box's gate (NET-014)"
        );
    }

    /// A proxy-sourced opening packet at a published port has no legitimate origin, because the
    /// proxy only answers. The ingress leg declines it before the record, so no reply flow is
    /// opened for the box to reverse-answer.
    #[test]
    fn proxy_sourced_dial_records_no_reply_flow() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let forwards = PublishedForwards::new();
        forwards
            .note_published(
                ([127, 0, 0, 1], 8080),
                LEASE,
                18080,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row,
            )
            .expect("an empty ledger has room for one publish");
        assert!(
            forwards.inside_published(LEASE, 18080),
            "the mapping's inside port is the port the recording is bounded by"
        );

        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let decide = |frame: &[u8]| {
            let l4 = parse_l4(frame).expect("the frame builder's IPv4 header always parses");
            guest_verdict(frame, Some(&l4), &table, &baseline)
        };

        let proxy = SUBNET.box_egress_proxy_address();
        let dial = dns_pins::tests::tcp_frame(
            proxy,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        assert_eq!(
            table.kernel_toward_guest(&dial, true, table.kernel_now()),
            Some(netcore::ingress::Seen::ProxyOpening),
            "a proxy-sourced dial at a published port is the proxy's opening, and records nothing"
        );
        let now = table.kernel_now();
        assert_eq!(
            table
                .kernel_for_tests()
                .with_tables_at(LEASE, |t| t.flows.live_count(now)),
            Some(0),
            "no record is minted for the box"
        );

        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            proxy,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        assert_eq!(
            decide(&answer),
            Err(GateDrop::ProxyLane {
                src: LEASE,
                dst: proxy.octets(),
                dst_port: 40000
            }),
            "the box's answer to the proxy is the proxy-lane refusal, no \
             record notwithstanding"
        );
    }

    #[test]
    fn gate_verdict_refuses_gateway_dial_from_admitted_port_without_inbound_flow() {
        let registry = BoxRegistry::new(SUBNET);
        let node = registry.register_node_namespace(7654);
        let node_addr = node.switch_addr().octets();
        let forwards = PublishedForwards::new();
        forwards
            .note_published(
                ([127, 0, 0, 1], 7654),
                node_addr,
                7654,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row,
            )
            .expect("an empty ledger has room for one publish");
        assert!(
            forwards.inside_published(node_addr, 7654),
            "the proxy port is the port the node's recording is bounded by"
        );

        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let decide = |frame: &[u8]| {
            let l4 = parse_l4(frame).expect("the frame builder's IPv4 header always parses");
            guest_verdict(frame, Some(&l4), &table, &baseline)
        };

        let own_connect = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(node_addr),
            7654,
            SUBNET.gateway(),
            50000,
            boxes::core::egress::TCP_SYN,
        );
        assert_eq!(
            decide(&own_connect),
            Err(GateDrop::SwitchControlSurface {
                src: node_addr,
                dst_port: 50000
            }),
            "the node's own connect to the gateway is refused, no record \
             notwithstanding"
        );
        let now = table.kernel_now();
        assert_eq!(
            table
                .kernel_for_tests()
                .with_tables_at(node_addr, |t| t.flows.live_count(now)),
            Some(0),
            "a box's own egress records nothing: only the ingress leg records"
        );

        let dial = dns_pins::tests::tcp_frame(
            SUBNET.gateway(),
            51000,
            Ipv4Addr::from(node_addr),
            7654,
            boxes::core::egress::TCP_SYN,
        );
        assert_eq!(
            table.kernel_toward_guest(&dial, true, table.kernel_now()),
            Some(netcore::ingress::Seen::Flow(netcore::flow::Inbound::Opened)),
            "the kernel records the forwarder's dial at the proxy port"
        );
        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(node_addr),
            7654,
            SUBNET.gateway(),
            51000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        assert_eq!(
            decide(&answer),
            Ok(GateAdmit::Row),
            "the node proxy's answer to the forwarder is the record's admit, \
             flat past the row's own allow-all"
        );

        let fresh_connect = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(node_addr),
            7654,
            SUBNET.gateway(),
            50001,
            boxes::core::egress::TCP_SYN,
        );
        assert_eq!(
            decide(&fresh_connect),
            Err(GateDrop::SwitchControlSurface {
                src: node_addr,
                dst_port: 50001
            }),
            "the record does not license the node's own reaches to other ports"
        );
        let from_answerer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(node_addr),
            7656,
            SUBNET.gateway(),
            51000,
            boxes::core::egress::TCP_ACK,
        );
        assert_eq!(
            decide(&from_answerer),
            Err(GateDrop::SwitchControlSurface {
                src: node_addr,
                dst_port: 51000
            }),
            "the answerer port is not the record's reverse: the record's \
             tuple names the proxy port"
        );

        let query = dns_pins::tests::udp_payload_frame(
            Ipv4Addr::from(node_addr),
            40000,
            SUBNET.gateway(),
            53,
            b"resolve this",
        );
        assert_eq!(
            decide(&query),
            Ok(GateAdmit::Baseline),
            "the resolver carve-out falls through to the node-plane baseline set's rules"
        );
    }

    #[test]
    fn forwarder_flow_expires_and_table_is_bounded() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let forwards = PublishedForwards::new();
        forwards
            .note_published(
                ([127, 0, 0, 1], 8080),
                LEASE,
                18080,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row,
            )
            .expect("an empty ledger has room for one publish");
        assert!(
            forwards.inside_published(LEASE, 18080),
            "the mapping's inside port is the port the recording is bounded by"
        );

        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        // The gate's own decision reads the real clock, so this decides through the kernel's
        // tables at instants the test chooses.
        table.adopt_node_baseline(&baseline);
        let decide_at = |frame: &[u8], at: netcore::time::Instant| {
            super::guest_frame(frame, &table, &baseline, at).verdict
        };
        let k0 = table.kernel_now();

        let forwarder = SUBNET.gateway();
        let dial = dns_pins::tests::tcp_frame(
            forwarder,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        assert_eq!(
            table.kernel_toward_guest(&dial, true, k0),
            Some(netcore::ingress::Seen::Flow(netcore::flow::Inbound::Opened)),
            "the kernel records the forwarder's dial"
        );

        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        assert_eq!(
            decide_at(&answer, k0),
            Ok(GateAdmit::Row),
            "the answer admits and refreshes the record"
        );

        let idle =
            u64::try_from(boxes::core::egress::REPLY_TCP_IDLE_CAP.as_millis()).unwrap_or(u64::MAX);
        let later = netcore::time::Instant {
            ms: k0.ms + idle + 1_000,
        };
        assert_eq!(
            decide_at(&answer, later),
            Err(GateDrop::SwitchControlSurface {
                src: LEASE,
                dst_port: 40000
            }),
            "the same answer is the control-surface refusal once its record \
             has expired"
        );

        let second_dial = dns_pins::tests::tcp_frame(
            forwarder,
            40001,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        assert_eq!(
            table.kernel_toward_guest(&second_dial, true, later),
            Some(netcore::ingress::Seen::Flow(netcore::flow::Inbound::Opened)),
            "the kernel records the fresh dial"
        );
        let second_answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40001,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        assert_eq!(
            decide_at(&second_answer, later),
            Ok(GateAdmit::Row),
            "the forwarder's next conversation answers as the first did"
        );

        let mut carried = crate::box_registry::RelayCarry::default();
        let row = table.by_source(LEASE).expect("the box's row is held");
        table.carry(LEASE, row.generation(), &mut carried);
        table.report_withdrawals(carried.into_report());
        let now = table.kernel_now();
        assert_eq!(
            table
                .kernel_for_tests()
                .with_tables_at(LEASE, |t| t.flows.live_count(now)),
            Some(0),
            "after the relay ends the kernel holds no record for the flow"
        );
    }

    #[tokio::test]
    async fn forwarder_flow_table_full_refuses_new_flow() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry, publish).await;
        let (mut guest, mut switch) = connect_over(&h).await;

        h.table.kernel_shrink_reply_cap_for_tests(LEASE, 1);

        let forwarder = SUBNET.gateway();
        let first = dns_pins::tests::tcp_frame(
            forwarder,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &first).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            first,
            "the gate delivers the first forwarder dial toward the box's \
             published port"
        );
        wait_for_log(&h.log, "the box's reply-flow table has filled").await;
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(1),
            "the one flow the cap holds is the first forwarder's"
        );
        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut guest, &answer).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            answer,
            "the box's answer to the recorded flow passes at the cap"
        );

        let second = dns_pins::tests::tcp_frame(
            forwarder,
            40001,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &second).await;
        let noise = arp_frame(forwarder.octets());
        send_frame(&mut switch, &noise).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            noise,
            "the refused dial never reached the box; the frame behind it did"
        );
        wait_for_log(
            &h.log,
            "refused an inbound flow at the box's reply-flow cap",
        )
        .await;
        assert_eq!(
            h.table.kernel_for_tests().refused_at_cap_of(LEASE),
            Some(1),
            "the refusal at the cap is the per-box counter a status surface \
             reads"
        );
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(1),
            "the live record is kept, not evicted for the refused flow — the \
             cap fails closed"
        );

        let refused_answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40001,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut guest, &refused_answer).await;
        send_frame(&mut guest, &answer).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            answer,
            "the refused flow's answer never arrived; the live flow's did"
        );
        expect_silence(&mut switch).await;
    }

    #[tokio::test]
    async fn forwarder_reply_dropped_after_admitted_port_withdrawn() {
        let registry = BoxRegistry::new(SUBNET);
        let node = registry.register_node_namespace(7654);
        let node_addr = node.switch_addr().octets();
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(boxes::DynamicIngress::Allow, Some((8080, 8081)))
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        // A retraction applies only to the row's runtime-published set, and a declared port's
        // is refused.
        for port in [8080, 8081] {
            registry
                .admit_runtime_port(
                    Ipv4Addr::from(LEASE),
                    port,
                    boxes::IpProto::Tcp,
                    std::time::Instant::now(),
                )
                .expect("the report is inside the grant the row holds");
        }
        let first_publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry, first_publish).await;
        let (mut control_guest, mut control_switch) = connect_control(&h).await;
        let second_publish = expose_request("127.0.0.1:8081", "100.64.0.9:18081", "tcp");
        control_guest
            .write_all(&second_publish)
            .await
            .expect("writing the second mapping's publish");
        let mut spoken = vec![0u8; second_publish.len()];
        read_within(&mut control_switch, &mut spoken).await;
        assert_eq!(
            spoken, second_publish,
            "the gate forwards the second mapping's publish verbatim"
        );

        let (mut guest, mut switch) = connect_over(&h).await;

        let forwarder = SUBNET.gateway();
        let first_dial = dns_pins::tests::tcp_frame(
            forwarder,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        let second_dial = dns_pins::tests::tcp_frame(
            forwarder,
            40001,
            Ipv4Addr::from(LEASE),
            18081,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &first_dial).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            first_dial,
            "the gate delivers the first mapping's dial"
        );
        send_frame(&mut switch, &second_dial).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            second_dial,
            "the gate delivers the second mapping's dial"
        );
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(2),
            "one record per published mapping the forwarder dialed"
        );
        let first_answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        let second_answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18081,
            forwarder,
            40001,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut guest, &first_answer).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            first_answer,
            "the first mapping's answer passes while its publication stands"
        );
        send_frame(&mut guest, &second_answer).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            second_answer,
            "the second mapping's answer passes while its publication stands"
        );

        let (mut retract_guest, mut retract_switch) = connect_control(&h).await;
        let retraction = unexpose_request("127.0.0.1:8080", "tcp");
        retract_guest
            .write_all(&retraction)
            .await
            .expect("writing the first mapping's retraction");
        let mut spoken = vec![0u8; retraction.len()];
        read_within(&mut retract_switch, &mut spoken).await;
        assert_eq!(
            spoken, retraction,
            "the gate forwards the applied retraction verbatim"
        );

        tokio::time::timeout(DEADLINE, async {
            while kernel_records(&h, LEASE) != Some(1) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect(
            "the retraction ended the records its publication earned, and \
             retained the other mapping's",
        );

        send_frame(&mut guest, &first_answer).await;
        let marker = arp_frame(node_addr);
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "the answer on the retracted port never arrived; the marker did"
        );
        expect_silence(&mut switch).await;
    }

    #[tokio::test]
    async fn declared_forward_unbound_and_its_connections_reset_at_row_withdrawal() {
        let registry = BoxRegistry::new(SUBNET);
        let handle = registry.clone();
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry, publish).await;

        let (mut guest, mut switch) = connect_over(&h).await;
        let forwarder = SUBNET.gateway();
        let dial = dns_pins::tests::tcp_frame(
            forwarder,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &dial).await;
        assert_eq!(expect_frame(&mut guest).await, dial);
        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut guest, &answer).await;
        assert_eq!(expect_frame(&mut switch).await, answer);

        assert!(handle.withdraw(Ipv4Addr::from(LEASE)).is_some());

        let (mut unbind, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to unbind the forward")
            .expect("accepting the gate's unbind");
        let mut request = Vec::new();
        let mut chunk = [0u8; 512];
        while !String::from_utf8_lossy(&request).contains(r#""protocol":"tcp"}"#) {
            let n = tokio::time::timeout(DEADLINE, unbind.read(&mut chunk))
                .await
                .expect("the unexpose arrives within the deadline")
                .expect("reading the unexpose");
            assert!(n > 0, "the gate closed before its unexpose was whole");
            request.extend_from_slice(&chunk[..n]);
        }
        let request = String::from_utf8_lossy(&request);
        assert!(
            request.starts_with("POST /services/forwarder/unexpose HTTP/1.1\r\n"),
            "the gate asks the switch to unexpose, got: {request}"
        );
        assert!(
            request.ends_with(r#"{"local":"127.0.0.1:8080","protocol":"tcp"}"#),
            "the unexpose names the listener as the publish spelled it, got: {request}"
        );
        unbind
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("answering the unexpose");
        wait_for_log(
            &h.log,
            "unbound the box's forwarder at its row's withdrawal",
        )
        .await;

        let (mut resets, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to write the resets")
            .expect("accepting the gate's reset connection");
        tokio::time::timeout(
            DEADLINE,
            super::forward_revoke::tests::answer_the_probe(&mut resets, CONNECT_REQUEST),
        )
        .await
        .expect("the reset connection is upgraded and probed first");
        let mut frames = Vec::new();
        tokio::time::timeout(DEADLINE, resets.read_to_end(&mut frames))
            .await
            .expect("the gate closes its reset connection")
            .expect("reading the resets");
        let len = usize::from(u16::from_le_bytes([frames[0], frames[1]]));
        let reset = super::forward_revoke::parse_tcp_segment(&frames[2..2 + len])
            .expect("the first frame is a TCP segment");
        assert_eq!(
            reset.flags,
            boxes::core::egress::TCP_RST,
            "the frame is a bare reset: {reset:?}"
        );
        assert_eq!(
            (reset.src, reset.src_port, reset.dst, reset.dst_port),
            (LEASE, 18080, forwarder.octets(), 40000),
            "the reset runs from the box's port to the forwarder's"
        );
        wait_for_log(
            &h.log,
            "terminated the connections the box's forwarders carried",
        )
        .await;

        let (mut retract_guest, mut retract_switch) = connect_control(&h).await;
        retract_guest
            .write_all(&unexpose_request("127.0.0.1:8080", "tcp"))
            .await
            .expect("writing the late retraction");
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, retract_switch.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => {
                panic!("{n} byte(s) of a retraction the host already made reached the switch")
            }
            Ok(Err(error)) => panic!("reading the switch end failed: {error}"),
            Err(_) => panic!("the gate neither refused nor forwarded the late retraction"),
        }
    }

    /// A publish the switch answers with an error bound nothing, so its ledger note must come
    /// back out. Kept, it would count against the bound for the gate's lifetime, and the box's
    /// end would try to unbind a forward that was never bound.
    #[tokio::test]
    async fn a_publish_the_switch_refuses_leaves_no_ledger_entry() {
        let registry = BoxRegistry::new(SUBNET);
        let handle = registry.clone();
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let mut h = gate_over_control(registry, publish).await;

        let body = "listen tcp 127.0.0.1:8080: bind: address already in use";
        let refused = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        h.switch
            .write_all(refused.as_bytes())
            .await
            .expect("answering the expose with an error");
        let mut seen = vec![0u8; refused.len()];
        read_within(&mut h.guest, &mut seen).await;
        assert_eq!(
            seen,
            refused.as_bytes(),
            "the refusal reaches the guest verbatim"
        );
        h.guest.shutdown().await.expect("closing the guest's side");
        h.switch
            .shutdown()
            .await
            .expect("closing the switch's side");
        wait_for_log(&h.log, "the egress gate's ledger released its note").await;

        // The ledger holds nothing at the box's address, so the revocation dials nothing.
        assert!(handle.withdraw(Ipv4Addr::from(LEASE)).is_some());
        tokio::time::timeout(DEADLINE, async {
            while h.table.revocation_pending(LEASE) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the hold ends with nothing to unbind");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), h.switch_listener.accept())
                .await
                .is_err(),
            "the gate dialed the switch to unbind a forward that was never bound"
        );
    }

    /// The switch answers as gvproxy does: `200 OK` with a `Date` header and an empty body, the
    /// client closing first, then the switch.
    #[tokio::test]
    async fn a_publish_the_switch_accepts_is_unbound_and_reset_at_box_end() {
        let registry = BoxRegistry::new(SUBNET);
        let handle = registry.clone();
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let mut h = gate_over_control(registry, publish).await;

        let accepted = b"HTTP/1.1 200 OK\r\nDate: Tue, 06 Oct 2026 04:50:01 GMT\r\n\
                         Content-Length: 0\r\n\r\n";
        h.switch
            .write_all(accepted)
            .await
            .expect("answering the expose");
        let mut seen = vec![0u8; accepted.len()];
        read_within(&mut h.guest, &mut seen).await;
        assert_eq!(seen, accepted, "the answer reaches the guest verbatim");
        // The daemon's client reads `Content-Length` bytes and drops its
        // stream; gvproxy closes once the gate half-closes its side.
        h.guest.shutdown().await.expect("closing the guest's side");
        let mut rest = Vec::new();
        tokio::time::timeout(DEADLINE, h.switch.read_to_end(&mut rest))
            .await
            .expect("the gate half-closes the switch's side")
            .expect("reading the switch's side to its end");
        h.switch
            .shutdown()
            .await
            .expect("closing the switch's side");

        let (mut guest, mut switch) = connect_over(&h).await;
        let forwarder = SUBNET.gateway();
        let dial = dns_pins::tests::tcp_frame(
            forwarder,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &dial).await;
        assert_eq!(expect_frame(&mut guest).await, dial);
        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut guest, &answer).await;
        assert_eq!(expect_frame(&mut switch).await, answer);

        assert!(handle.withdraw(Ipv4Addr::from(LEASE)).is_some());
        let (mut unbind, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to unbind the accepted publish")
            .expect("accepting the gate's unbind");
        let request = read_forwarder_request(&mut unbind).await;
        assert!(
            request.ends_with(r#"{"local":"127.0.0.1:8080","protocol":"tcp"}"#),
            "the unexpose names the accepted publish's listener, got: {request}"
        );
        unbind
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("answering the unexpose");

        let (mut resets, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to write the resets")
            .expect("accepting the gate's reset connection");
        tokio::time::timeout(
            DEADLINE,
            super::forward_revoke::tests::answer_the_probe(&mut resets, CONNECT_REQUEST),
        )
        .await
        .expect("the reset connection is upgraded and probed first");
        let mut frames = Vec::new();
        tokio::time::timeout(DEADLINE, resets.read_to_end(&mut frames))
            .await
            .expect("the gate closes its reset connection")
            .expect("reading the resets");
        let len = usize::from(u16::from_le_bytes([frames[0], frames[1]]));
        let reset = super::forward_revoke::parse_tcp_segment(&frames[2..2 + len])
            .expect("the first frame is a TCP segment");
        assert_eq!(reset.flags, boxes::core::egress::TCP_RST);
        assert_eq!(
            (reset.src, reset.src_port, reset.dst, reset.dst_port),
            (LEASE, 18080, forwarder.octets(), 40000),
            "the reset runs from the box's port to the forwarder's"
        );
    }

    /// Reads one forwarder request off `stream` up to the end of its JSON
    /// body, for the tests that stand in for the switch's control surface.
    async fn read_forwarder_request(stream: &mut UnixStream) -> String {
        let mut request = Vec::new();
        let mut chunk = [0u8; 512];
        while !String::from_utf8_lossy(&request).ends_with('}') {
            let n = tokio::time::timeout(DEADLINE, stream.read(&mut chunk))
                .await
                .expect("the request arrives within the deadline")
                .expect("reading the request");
            assert!(n > 0, "the peer closed before its request was whole");
            request.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8_lossy(&request).into_owned()
    }

    #[tokio::test]
    async fn a_withdrawn_address_is_held_until_its_forwards_are_unbound() {
        let registry = BoxRegistry::new(SUBNET);
        let handle = registry.clone();
        let declare = || {
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
        };
        registry.register(declare());
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry, publish).await;

        assert!(handle.withdraw(Ipv4Addr::from(LEASE)).is_some());
        let (mut unbind, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to unbind the forward")
            .expect("accepting the gate's unbind");
        let asked = read_forwarder_request(&mut unbind).await;
        assert!(
            asked.ends_with(r#"{"local":"127.0.0.1:8080","protocol":"tcp"}"#),
            "the unbind names the old box's listener, got: {asked}"
        );

        assert_eq!(
            handle
                .try_register(declare())
                .map(|row| row.name().to_string()),
            Err(crate::box_registry::AllocationError::RevocationPending {
                addr: Ipv4Addr::from(LEASE)
            }),
        );
        let (mut guest, mut switch) = connect_control(&h).await;
        guest
            .write_all(&expose_request("127.0.0.1:8081", "100.64.0.9:18081", "tcp"))
            .await
            .expect("writing the racing publish");
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, switch.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => {
                panic!("{n} byte(s) of a publish at a revoking address reached the switch")
            }
            Ok(Err(error)) => panic!("reading the switch end failed: {error}"),
            Err(_) => panic!("the gate neither refused nor forwarded the racing publish"),
        }
        wait_for_log(&h.log, super::REVOKING_ADDRESS_RULE).await;

        unbind
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("answering the unbind");
        tokio::time::timeout(DEADLINE, async {
            while h.table.revocation_pending(LEASE) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the hold ends once the forward is unbound");
        handle
            .try_register(declare())
            .expect("the address is free once the old box's forwards are unbound");
    }

    /// Stands in for the switch's forwarder surface at `path`: answers each
    /// unexpose with the next of `answers` (status line and body), the last
    /// one repeated, and hands each request to the returned receiver. An
    /// answer with an empty status is none at all: the request is read and
    /// the connection closed.
    fn forwarder_answering(
        path: &std::path::Path,
        answers: &'static [(&'static str, &'static str)],
    ) -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::mpsc::UnboundedReceiver<String>,
    ) {
        let listener = UnixListener::bind(path).expect("binding the stand-in switch");
        let (asked, receiver) = tokio::sync::mpsc::unbounded_channel();
        let serve = async move {
            let mut answers = answers.iter().peekable();
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let request = read_forwarder_request(&mut stream).await;
                let _sent = asked.send(request);
                let (status, body) = if answers.len() > 1 {
                    *answers.next().expect("a scripted answer")
                } else {
                    **answers.peek().expect("the last answer repeats")
                };
                if status.is_empty() {
                    continue;
                }
                let answer = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _answered = stream.write_all(answer.as_bytes()).await;
            }
        };
        let server = tokio::spawn(serve.in_current_span());
        (server, receiver)
    }

    /// A ledger with one declared forward applied at `LEASE`, and the
    /// withdrawal of that box's row as the gate would receive it.
    fn withdrawn_with_one_forward() -> (
        BoxRegistry,
        Arc<PublishedForwards>,
        crate::box_registry::RowWithdrawal,
    ) {
        let registry = BoxRegistry::new(SUBNET);
        let mut withdrawn = registry.table().subscribe_row_withdrawals();
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        let forwards = Arc::new(PublishedForwards::new());
        assert_eq!(
            forwards.note_published(
                ([127, 0, 0, 1], 8080),
                LEASE,
                18080,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row
            ),
            Ok(true)
        );
        assert!(registry.withdraw(Ipv4Addr::from(LEASE)).is_some());
        let withdrawal = withdrawn.try_recv().expect("the withdrawal is delivered");
        (registry, forwards, withdrawal)
    }

    static TWO_QUICK_RETRIES: [Duration; 2] =
        [Duration::from_millis(10), Duration::from_millis(10)];

    #[tokio::test]
    async fn withdrawn_port_uses_the_shared_switch_client() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 1] = [("200 OK", "")];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (registry, forwards, withdrawal) = withdrawn_with_one_forward();

        let kept = super::revoke_box_forwards(
            sock,
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        server.abort();

        assert!(kept.is_none(), "the withdrawal unbound the forward");
        let requests = asked_so_far(&mut asked);
        let expected = switch::control::request_bytes(
            "/services/forwarder/unexpose",
            UNEXPOSE_SHARED.as_bytes(),
        );
        assert_eq!(
            requests,
            vec![String::from_utf8(expected).expect("the request is text")],
            "the unexpose is spelled by the switch crate's client"
        );
        assert!(forwards.published_at(LEASE).is_empty());
        assert!(!registry.table().revocation_pending(LEASE));

        let stalled_sock = dir.path().join("stalled.sock");
        let stalled = UnixListener::bind(&stalled_sock).expect("binding the stalled switch");
        let holder = tokio::spawn(async move {
            let held = stalled.accept().await;
            std::future::pending::<()>().await;
            drop(held);
        });
        let error = super::forward_revoke::unexpose(
            &stalled_sock,
            "127.0.0.1:8080",
            "tcp",
            Duration::from_millis(50),
        )
        .await
        .expect_err("a stalled switch fails the unexpose");
        holder.abort();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(
            error.to_string(),
            "the switch did not answer POST /services/forwarder/unexpose within 50ms"
        );
    }

    #[tokio::test]
    async fn a_failed_unbind_is_retried_and_holds_the_address_until_it_succeeds() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 2] =
            [("500 Internal Server Error", "transient"), ("200 OK", "")];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (registry, forwards, withdrawal) = withdrawn_with_one_forward();
        assert!(registry.table().revocation_pending(LEASE));

        let kept = super::revoke_box_forwards(
            sock,
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        server.abort();

        assert!(kept.is_none(), "the retry unbound the forward");
        let mut tries = 0;
        while let Ok(request) = asked.try_recv() {
            assert!(request.ends_with(r#"{"local":"127.0.0.1:8080","protocol":"tcp"}"#));
            tries += 1;
        }
        assert_eq!(tries, 2, "one failed unexpose, then one retry");
        assert!(forwards.published_at(LEASE).is_empty());
        assert!(!registry.table().revocation_pending(LEASE));
    }

    #[tokio::test]
    async fn an_unbind_that_keeps_failing_gives_up_and_keeps_the_address_held() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 1] = [("500 Internal Server Error", "stuck")];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (registry, forwards, withdrawal) = withdrawn_with_one_forward();

        let kept = super::revoke_box_forwards(
            sock,
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        server.abort();

        let mut tries = 0;
        while asked.try_recv().is_ok() {
            tries += 1;
        }
        assert_eq!(tries, 3, "the first try and one retry per backoff step");
        assert_eq!(
            forwards.published_at(LEASE).len(),
            1,
            "still bound, still the gate's"
        );
        assert!(kept.is_some(), "the withdrawal is handed back to keep");
        assert!(registry.table().revocation_pending(LEASE));
        drop(kept);
        assert!(!registry.table().revocation_pending(LEASE));
    }

    /// gvproxy answers an unexpose of a listener it holds no forward at with a 500 saying so. The
    /// box's end counts that as unbound, since an earlier try whose answer was lost would otherwise
    /// hold the address for good.
    #[tokio::test]
    async fn an_unbind_the_switch_says_was_not_bound_counts_as_done() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 1] = [("500 Internal Server Error", "proxy not found\n")];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (registry, forwards, withdrawal) = withdrawn_with_one_forward();

        let kept = super::revoke_box_forwards(
            sock,
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        server.abort();

        assert!(kept.is_none());
        let _asked_once = asked.try_recv().expect("the one unexpose was asked");
        assert_eq!(
            asked.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty),
            "no retry for a forward already gone"
        );
        assert!(forwards.published_at(LEASE).is_empty());
        assert!(!registry.table().revocation_pending(LEASE));
    }

    /// The address of a second box declaring the port `LEASE`'s box holds.
    const WAITER: [u8; 4] = [100, 64, 0, 10];

    /// The listener both boxes declare, at the address they share.
    const SHARED: super::Listener = ([127, 0, 0, 1], 8080);

    /// The unexpose of [`SHARED`], as the gate spells it.
    const UNEXPOSE_SHARED: &str = r#"{"local":"127.0.0.1:8080","protocol":"tcp"}"#;

    fn box_id(n: u8) -> crate::bep_attach::BoxId {
        [n; 16]
    }

    /// A declared publish of [`SHARED`] by the row at `addr`, toward its
    /// inside port `inside`, as the gate's control leg files it.
    fn publish_shared(
        forwards: &PublishedForwards,
        addr: [u8; 4],
        inside: u16,
        id: crate::bep_attach::BoxId,
    ) -> Result<super::Admitted, super::LedgerFull> {
        forwards.admit_publish(
            SHARED,
            addr,
            inside,
            super::egress::IPPROTO_TCP,
            boxes::core::switch_request::Applied::Row,
            Some(id),
        )
    }

    /// Every request the stand-in switch was asked so far.
    fn asked_so_far(asked: &mut tokio::sync::mpsc::UnboundedReceiver<String>) -> Vec<String> {
        let mut requests = Vec::new();
        while let Ok(request) = asked.try_recv() {
            requests.push(request);
        }
        requests
    }

    #[tokio::test]
    async fn waiting_declared_forward_bound_when_holder_row_withdrawn() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 1] = [("200 OK", "")];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (registry, forwards, withdrawal) = withdrawn_with_one_forward();
        let mut withdrawn = registry.table().subscribe_row_withdrawals();
        registry.register(
            BoxRegistration::new("api", Ipv4Addr::from(WAITER), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        assert_eq!(
            publish_shared(&forwards, WAITER, 18081, box_id(2)),
            Ok(super::Admitted::Waiting)
        );
        assert_eq!(
            forwards.address_of(SHARED),
            Some(LEASE),
            "a waiting forward takes nothing from the holder"
        );

        let kept = super::revoke_box_forwards(
            sock.clone(),
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        assert!(kept.is_none());
        let requests = asked_so_far(&mut asked);
        assert_eq!(requests.len(), 2, "one unexpose, one expose: {requests:?}");
        assert!(requests[0].starts_with("POST /services/forwarder/unexpose "));
        assert!(requests[0].ends_with(UNEXPOSE_SHARED));
        assert!(requests[1].starts_with("POST /services/forwarder/expose "));
        assert!(
            requests[1].ends_with(
                r#"{"local":"127.0.0.1:8080","remote":"100.64.0.10:18081","protocol":"tcp"}"#
            ),
            "the expose dials the waiting box, got: {}",
            requests[1]
        );
        assert_eq!(forwards.address_of(SHARED), Some(WAITER));
        assert_eq!(
            forwards.published_at(WAITER),
            vec![(SHARED, 18081, super::egress::IPPROTO_TCP)]
        );
        assert!(forwards.inside_published(WAITER, 18081));
        assert!(forwards.lock_waiting().is_empty());
        assert_eq!(*forwards.lock_handed(), vec![SHARED]);

        assert!(registry.withdraw(Ipv4Addr::from(WAITER)).is_some());
        let withdrawal = withdrawn.try_recv().expect("the withdrawal is delivered");
        let kept = super::revoke_box_forwards(
            sock,
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        server.abort();
        assert!(kept.is_none());
        let requests = asked_so_far(&mut asked);
        assert_eq!(requests.len(), 1, "one unexpose: {requests:?}");
        assert!(requests[0].ends_with(UNEXPOSE_SHARED));
        assert_eq!(forwards.address_of(SHARED), None);
        assert!(
            forwards.lock_handed().is_empty(),
            "the hand-over's mark goes with its attribution"
        );
    }

    /// The later publish replaces the earlier one whichever box id is lower, because the guest
    /// publishes a held port for the box it elected and the gate does not elect. The listener is
    /// never free in the ledger across the hand-over, so a publish arriving during it is held back
    /// instead of relayed to a switch that would bind it for nobody.
    #[tokio::test]
    async fn of_two_publishes_for_a_held_listener_the_later_one_waits_and_is_bound() {
        const LATER: [u8; 4] = [100, 64, 0, 11];
        for later_first in [true, false] {
            let dir = tempfile::TempDir::new().expect("a tempdir");
            let sock = dir.path().join("switch.sock");
            static ANSWERS: [(&str, &str); 1] = [("200 OK", "")];
            let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
            let (_registry, forwards, withdrawal) = withdrawn_with_one_forward();
            let mut publishes = [(LATER, 18082, box_id(7)), (WAITER, 18081, box_id(3))];
            if !later_first {
                publishes.reverse();
            }
            for (addr, inside, id) in publishes {
                assert_eq!(
                    publish_shared(&forwards, addr, inside, id),
                    Ok(super::Admitted::Waiting)
                );
            }
            let (chosen, _, _) = publishes[1];
            assert_eq!(
                forwards
                    .lock_waiting()
                    .iter()
                    .map(|waiting| waiting.addr)
                    .collect::<Vec<_>>(),
                vec![chosen],
                "the later publish replaced the earlier one"
            );

            // The step that drops the holder's attribution names the next
            // one: a publish decided right after it finds the listener held.
            let (dropped, next) = forwards.hand_over_at(SHARED, LEASE);
            assert!(dropped);
            let next = next.expect("the ledger has room");
            assert_eq!(next.map(|next| next.addr), Some(chosen));
            assert_eq!(
                forwards.admit_publish(
                    SHARED,
                    [100, 64, 0, 12],
                    18083,
                    super::egress::IPPROTO_TCP,
                    boxes::core::switch_request::Applied::Row,
                    None,
                ),
                Ok(super::Admitted::HeldElsewhere),
                "a publish arriving in the hand-over is not relayed"
            );
            assert!(forwards.release_claim(&next.expect("the claim")));
            assert_eq!(
                forwards.note_published(
                    SHARED,
                    LEASE,
                    18080,
                    super::egress::IPPROTO_TCP,
                    boxes::core::switch_request::Applied::Row
                ),
                Ok(true)
            );

            let kept = super::revoke_box_forwards(
                sock,
                Arc::clone(&forwards),
                crate::box_registry::KernelPorts::unattached(),
                withdrawal,
                &TWO_QUICK_RETRIES,
            )
            .await;
            server.abort();
            assert!(kept.is_none());
            let requests = asked_so_far(&mut asked);
            let exposes: Vec<_> = requests
                .iter()
                .filter(|request| request.starts_with("POST /services/forwarder/expose "))
                .collect();
            assert_eq!(exposes.len(), 1, "exactly one waiting forward is bound");
            let remote = if later_first {
                r#""remote":"100.64.0.10:18081""#
            } else {
                r#""remote":"100.64.0.11:18082""#
            };
            assert!(exposes[0].contains(remote), "{exposes:?}");
            assert_eq!(forwards.address_of(SHARED), Some(chosen));
            assert!(forwards.lock_waiting().is_empty(), "nothing still waits");
        }
    }

    #[tokio::test]
    async fn a_waiting_forward_is_dropped_when_its_own_row_is_withdrawn() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 1] = [("200 OK", "")];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let registry = BoxRegistry::new(SUBNET);
        let mut withdrawn = registry.table().subscribe_row_withdrawals();
        for (name, addr) in [("web", LEASE), ("api", WAITER)] {
            registry.register(
                BoxRegistration::new(name, Ipv4Addr::from(addr), Ipv4Addr::LOCALHOST)
                    .with_admitted_ports([8080]),
            );
        }
        let forwards = Arc::new(PublishedForwards::new());
        assert_eq!(
            publish_shared(&forwards, LEASE, 18080, box_id(1)),
            Ok(super::Admitted::Noted)
        );
        assert_eq!(
            publish_shared(&forwards, WAITER, 18081, box_id(2)),
            Ok(super::Admitted::Waiting)
        );

        for addr in [WAITER, LEASE] {
            assert!(registry.withdraw(Ipv4Addr::from(addr)).is_some());
            let withdrawal = withdrawn.try_recv().expect("the withdrawal is delivered");
            let kept = super::revoke_box_forwards(
                sock.clone(),
                Arc::clone(&forwards),
                crate::box_registry::KernelPorts::unattached(),
                withdrawal,
                &TWO_QUICK_RETRIES,
            )
            .await;
            assert!(kept.is_none());
        }
        server.abort();

        let requests = asked_so_far(&mut asked);
        assert_eq!(
            requests.len(),
            1,
            "the holder's unexpose alone: {requests:?}"
        );
        assert!(requests[0].ends_with(UNEXPOSE_SHARED));
        assert_eq!(forwards.address_of(SHARED), None);
        assert!(forwards.lock_waiting().is_empty());
    }

    /// A row withdrawn while the gate's expose for it is in flight leaves the listener alone,
    /// because the unbind and the expose could reach the switch in either order. The unbind runs
    /// once the expose has settled.
    #[tokio::test]
    async fn a_hand_over_in_flight_is_unbound_only_after_it_settles() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 1] = [("200 OK", "")];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (_registry, forwards, _withdrawal) = withdrawn_with_one_forward();
        assert_eq!(
            publish_shared(&forwards, WAITER, 18081, box_id(2)),
            Ok(super::Admitted::Waiting)
        );
        let (_, next) = forwards.hand_over_at(SHARED, LEASE);
        let next = next
            .expect("the ledger has room")
            .expect("the waiting forward is claimed");

        forwards.drop_waiting_at(WAITER);
        let owed = super::unbind_pass(
            &sock,
            &forwards,
            &crate::box_registry::KernelPorts::unattached(),
            WAITER,
            1,
        )
        .await;
        assert!(owed.is_empty());
        assert!(asked_so_far(&mut asked).is_empty(), "no unbind beside it");
        assert_eq!(
            forwards.published_at(WAITER).len(),
            1,
            "still in the ledger, so the withdrawal's next pass unbinds it"
        );

        forwards.settle_claim(&next);
        let _owed = super::unbind_pass(
            &sock,
            &forwards,
            &crate::box_registry::KernelPorts::unattached(),
            WAITER,
            2,
        )
        .await;
        server.abort();
        let requests = asked_so_far(&mut asked);
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(requests[0].ends_with(UNEXPOSE_SHARED));
        assert_eq!(forwards.address_of(SHARED), None);
    }

    #[test]
    fn waiting_forwards_are_refused_past_the_ledger_bound() {
        use boxes::core::switch_request::Applied;
        const OTHER: [u8; 4] = [100, 64, 0, 11];
        let forwards = PublishedForwards::new();
        let listener = |n: usize| -> super::Listener {
            let n = u16::try_from(n).expect("the bound fits sixteen bits");
            ([127, 0, 0, 1], 10_000 + n)
        };
        let publish = |n: usize, addr: [u8; 4], inside: u16, by: Applied, id| {
            forwards.admit_publish(
                listener(n),
                addr,
                inside,
                super::egress::IPPROTO_TCP,
                by,
                id,
            )
        };
        // Every row-held slot holds a listener and the interim holds one more, so there is one
        // more listener to wait on than the bound.
        for n in 0..super::PUBLISHED_FORWARDS_TRACKED {
            assert_eq!(
                publish(n, LEASE, 18080, Applied::Row, Some(box_id(1))),
                Ok(super::Admitted::Noted)
            );
        }
        let past = super::PUBLISHED_FORWARDS_TRACKED;
        assert_eq!(
            publish(past, LEASE, 18080, Applied::Interim, None),
            Ok(super::Admitted::Noted)
        );
        for n in 0..super::PUBLISHED_FORWARDS_TRACKED {
            assert_eq!(
                publish(n, WAITER, 18081, Applied::Row, Some(box_id(2))),
                Ok(super::Admitted::Waiting)
            );
        }
        assert_eq!(
            publish(past, WAITER, 18081, Applied::Row, Some(box_id(2))),
            Err(super::LedgerFull),
            "the waiting forward past the bound is refused"
        );
        assert_eq!(
            publish(0, OTHER, 18099, Applied::Row, Some(box_id(3))),
            Ok(super::Admitted::Waiting),
            "a later publish replaces the forward waiting on its listener"
        );
        let waiting = forwards.lock_waiting();
        assert_eq!(waiting.len(), super::PUBLISHED_FORWARDS_TRACKED);
        let on_first: Vec<_> = waiting
            .iter()
            .filter(|forward| forward.listener == listener(0))
            .map(|forward| (forward.addr, forward.inside))
            .collect();
        assert_eq!(on_first, vec![(OTHER, 18099)]);
        drop(waiting);
        assert_eq!(
            forwards.address_of(listener(0)),
            Some(LEASE),
            "the holder's attribution is never evicted for a waiting forward"
        );
    }

    #[tokio::test]
    async fn a_failed_hand_over_expose_leaves_no_attribution() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 2] = [
            ("200 OK", ""),
            (
                "500 Internal Server Error",
                "listen tcp 127.0.0.1:8080: bind failed\n",
            ),
        ];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (registry, forwards, withdrawal) = withdrawn_with_one_forward();
        assert_eq!(
            publish_shared(&forwards, WAITER, 18081, box_id(2)),
            Ok(super::Admitted::Waiting)
        );

        let kept = super::revoke_box_forwards(
            sock,
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        server.abort();

        assert!(kept.is_none(), "the old box's forward is unbound");
        assert!(!registry.table().revocation_pending(LEASE));
        let requests = asked_so_far(&mut asked);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST /services/forwarder/expose "))
                .count(),
            3,
            "the first expose and one retry per backoff step: {requests:?}"
        );
        assert_eq!(requests.len(), 4, "and the one unexpose: {requests:?}");
        assert_eq!(forwards.address_of(SHARED), None);
        assert!(forwards.published_at(WAITER).is_empty());
        assert!(!forwards.inside_published(WAITER, 18081));
        assert_eq!(forwards.lock_waiting().len(), 1, "the forward still waits");
    }

    #[tokio::test]
    async fn a_failed_hand_over_expose_is_retried_until_it_binds() {
        static BINDS: [(&str, &str); 3] = [
            ("200 OK", ""),
            ("500 Internal Server Error", "transient"),
            ("200 OK", ""),
        ];
        static ALREADY: [(&str, &str); 3] = [
            ("200 OK", ""),
            ("500 Internal Server Error", "transient"),
            ("500 Internal Server Error", "proxy already running\n"),
        ];
        for answers in [&BINDS, &ALREADY] {
            let dir = tempfile::TempDir::new().expect("a tempdir");
            let sock = dir.path().join("switch.sock");
            let (server, mut asked) = forwarder_answering(&sock, answers);
            let (_registry, forwards, withdrawal) = withdrawn_with_one_forward();
            assert_eq!(
                publish_shared(&forwards, WAITER, 18081, box_id(2)),
                Ok(super::Admitted::Waiting)
            );

            let kept = super::revoke_box_forwards(
                sock,
                Arc::clone(&forwards),
                crate::box_registry::KernelPorts::unattached(),
                withdrawal,
                &TWO_QUICK_RETRIES,
            )
            .await;
            server.abort();

            assert!(kept.is_none());
            assert_eq!(asked_so_far(&mut asked).len(), 3);
            assert_eq!(forwards.address_of(SHARED), Some(WAITER));
            assert!(forwards.lock_waiting().is_empty());
        }
    }

    /// A switch that reads a request and closes without answering it.
    const NO_ANSWER: (&str, &str) = ("", "");

    /// An unanswered expose may have been bound by the switch, so the attribution stays.
    #[tokio::test]
    async fn an_unanswered_hand_over_expose_keeps_its_attribution() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 5] = [
            ("200 OK", ""),
            NO_ANSWER,
            NO_ANSWER,
            NO_ANSWER,
            ("200 OK", ""),
        ];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (registry, forwards, withdrawal) = withdrawn_with_one_forward();
        let mut withdrawn = registry.table().subscribe_row_withdrawals();
        registry.register(
            BoxRegistration::new("api", Ipv4Addr::from(WAITER), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        assert_eq!(
            publish_shared(&forwards, WAITER, 18081, box_id(2)),
            Ok(super::Admitted::Waiting)
        );

        let kept = super::revoke_box_forwards(
            sock.clone(),
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        assert!(kept.is_none(), "the old box's forward is unbound");
        let requests = asked_so_far(&mut asked);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST /services/forwarder/expose "))
                .count(),
            3,
            "the first expose and one retry per backoff step: {requests:?}"
        );
        assert_eq!(
            forwards.address_of(SHARED),
            Some(WAITER),
            "the switch may have bound it: the waiting box holds it in the ledger"
        );
        assert!(!forwards.claim_in_flight(SHARED));
        assert_eq!(
            forwards.admit_publish(
                SHARED,
                [100, 64, 0, 12],
                18083,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row,
                None,
            ),
            Ok(super::Admitted::HeldElsewhere),
            "another box's publish for it is not relayed"
        );

        assert!(registry.withdraw(Ipv4Addr::from(WAITER)).is_some());
        let withdrawal = withdrawn.try_recv().expect("the withdrawal is delivered");
        let kept = super::revoke_box_forwards(
            sock,
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        server.abort();
        assert!(kept.is_none());
        let requests = asked_so_far(&mut asked);
        assert_eq!(requests.len(), 1, "one unexpose: {requests:?}");
        assert!(requests[0].ends_with(UNEXPOSE_SHARED));
        assert_eq!(forwards.address_of(SHARED), None);
        assert!(forwards.lock_waiting().is_empty());
    }

    #[tokio::test]
    async fn an_unanswered_hand_over_expose_is_retried_until_it_is_answered() {
        static BINDS: [(&str, &str); 3] = [("200 OK", ""), NO_ANSWER, ("200 OK", "")];
        static ALREADY: [(&str, &str); 3] = [
            ("200 OK", ""),
            NO_ANSWER,
            ("500 Internal Server Error", "proxy already running\n"),
        ];
        static REFUSED: [(&str, &str); 3] = [
            ("200 OK", ""),
            NO_ANSWER,
            ("500 Internal Server Error", "bind failed\n"),
        ];
        for (answers, holder) in [
            (&BINDS, Some(WAITER)),
            (&ALREADY, Some(WAITER)),
            (&REFUSED, None),
        ] {
            let dir = tempfile::TempDir::new().expect("a tempdir");
            let sock = dir.path().join("switch.sock");
            let (server, mut asked) = forwarder_answering(&sock, answers);
            let (_registry, forwards, withdrawal) = withdrawn_with_one_forward();
            assert_eq!(
                publish_shared(&forwards, WAITER, 18081, box_id(2)),
                Ok(super::Admitted::Waiting)
            );

            let kept = super::revoke_box_forwards(
                sock,
                Arc::clone(&forwards),
                crate::box_registry::KernelPorts::unattached(),
                withdrawal,
                &TWO_QUICK_RETRIES,
            )
            .await;
            server.abort();

            assert!(kept.is_none());
            let requests = asked_so_far(&mut asked);
            assert!(
                requests[2].ends_with(
                    r#"{"local":"127.0.0.1:8080","remote":"100.64.0.10:18081","protocol":"tcp"}"#
                ),
                "the retry repeats the waiting box's expose, got: {}",
                requests[2]
            );
            assert_eq!(forwards.address_of(SHARED), holder);
            assert!(!forwards.claim_in_flight(SHARED));
            assert_eq!(
                forwards.lock_waiting().len(),
                usize::from(holder.is_none()),
                "a settled forward stops waiting, a refused one keeps waiting"
            );
        }
    }

    #[tokio::test]
    async fn an_unanswered_hand_over_is_unbound_by_its_withdrawn_row() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 2] = [NO_ANSWER, ("200 OK", "")];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (_registry, forwards, _withdrawal) = withdrawn_with_one_forward();
        assert_eq!(
            publish_shared(&forwards, WAITER, 18081, box_id(2)),
            Ok(super::Admitted::Waiting)
        );
        let (_, next) = forwards.hand_over_at(SHARED, LEASE);
        let next = next
            .expect("the ledger has room")
            .expect("the waiting forward is claimed");

        forwards.drop_waiting_at(WAITER);
        assert!(
            !super::apply_waiting(
                &sock,
                &forwards,
                &crate::box_registry::KernelPorts::unattached(),
                next
            )
            .await
        );
        assert_eq!(forwards.address_of(SHARED), Some(WAITER));
        assert_eq!(
            forwards.claim_waiting(SHARED),
            Ok(None),
            "nothing waits any more, so nothing is exposed again"
        );

        let owed = super::unbind_pass(
            &sock,
            &forwards,
            &crate::box_registry::KernelPorts::unattached(),
            WAITER,
            1,
        )
        .await;
        server.abort();
        assert!(owed.is_empty());
        let requests = asked_so_far(&mut asked);
        assert_eq!(
            requests.len(),
            2,
            "the expose, then the unexpose: {requests:?}"
        );
        assert!(requests[1].ends_with(UNEXPOSE_SHARED));
        assert_eq!(forwards.address_of(SHARED), None);
    }

    #[tokio::test]
    async fn a_hand_over_at_the_ledger_bound_is_owed_a_retry() {
        use boxes::core::switch_request::Applied;
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        static ANSWERS: [(&str, &str); 1] = [("200 OK", "")];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let forwards = PublishedForwards::new();
        let tcp = super::egress::IPPROTO_TCP;
        // The holder's publish is the interim's, so dropping it frees no
        // row-held slot.
        assert_eq!(
            forwards.note_published(SHARED, LEASE, 18080, tcp, Applied::Interim),
            Ok(true)
        );
        let other = |n: usize| -> super::Listener {
            let n = u16::try_from(n).expect("the bound fits sixteen bits");
            ([127, 0, 0, 1], 20000 + n)
        };
        for n in 0..super::PUBLISHED_FORWARDS_TRACKED {
            assert_eq!(
                forwards.note_published(other(n), [100, 64, 0, 20], 3000, tcp, Applied::Row),
                Ok(true)
            );
        }
        assert_eq!(
            publish_shared(&forwards, WAITER, 18081, box_id(2)),
            Ok(super::Admitted::Waiting)
        );

        let kernel = crate::box_registry::KernelPorts::unattached();
        let owed = super::unbind_pass(&sock, &forwards, &kernel, LEASE, 1).await;
        assert_eq!(owed, vec![SHARED], "the hand-over is owed");
        assert_eq!(forwards.address_of(SHARED), None);
        assert_eq!(forwards.lock_waiting().len(), 1, "the forward still waits");
        let owed = super::hand_over_owed(&sock, &forwards, &kernel, owed).await;
        assert_eq!(owed, vec![SHARED], "still owed while the ledger is full");
        assert_eq!(asked_so_far(&mut asked).len(), 1, "the unexpose alone");

        assert!(forwards.note_retracted(other(0)).is_some());
        let owed = super::hand_over_owed(&sock, &forwards, &kernel, owed).await;
        server.abort();
        assert!(owed.is_empty());
        assert_eq!(forwards.address_of(SHARED), Some(WAITER));
        assert!(forwards.lock_waiting().is_empty());
    }

    #[tokio::test]
    async fn a_declared_publish_during_the_holders_unbind_waits_and_is_bound_by_the_gate() {
        let registry = BoxRegistry::new(SUBNET);
        let handle = registry.clone();
        for (name, addr) in [("web", LEASE), ("api", WAITER)] {
            registry.register(
                BoxRegistration::new(name, Ipv4Addr::from(addr), Ipv4Addr::LOCALHOST)
                    .with_admitted_ports([8080]),
            );
        }
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry, publish).await;

        assert!(handle.withdraw(Ipv4Addr::from(LEASE)).is_some());
        let (mut unbind, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to unbind the holder's forward")
            .expect("accepting the gate's unbind");
        let asked = read_forwarder_request(&mut unbind).await;
        assert!(asked.ends_with(UNEXPOSE_SHARED), "got: {asked}");

        let (mut guest, mut switch) = connect_control(&h).await;
        guest
            .write_all(&expose_request(
                "127.0.0.1:8080",
                "100.64.0.10:18081",
                "tcp",
            ))
            .await
            .expect("writing the waiting box's publish");
        let expected = super::forward_revoke::held_answer();
        let mut answer = vec![0u8; expected.len()];
        tokio::time::timeout(DEADLINE, guest.read_exact(&mut answer))
            .await
            .expect("the gate answers the held publish")
            .expect("reading the gate's answer");
        assert_eq!(
            String::from_utf8_lossy(&answer),
            String::from_utf8_lossy(&expected)
        );
        assert!(
            answer.starts_with(b"HTTP/1.1 500 ") && answer.ends_with(b"proxy already running\n"),
            "the guest reads the switch's own answer for a held listener"
        );
        drop(guest);
        expect_switch_closed(&mut switch, "a held publish").await;
        wait_for_log(&h.log, super::LISTENER_HELD_RULE).await;

        unbind
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("answering the unbind");
        let (mut bind, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to bind the waiting forward")
            .expect("accepting the gate's bind");
        let asked = read_forwarder_request(&mut bind).await;
        assert!(asked.starts_with("POST /services/forwarder/expose "));
        assert!(
            asked.ends_with(
                r#"{"local":"127.0.0.1:8080","remote":"100.64.0.10:18081","protocol":"tcp"}"#
            ),
            "the gate's expose is the waiting box's own publish, got: {asked}"
        );
        bind.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("answering the bind");

        tokio::time::timeout(DEADLINE, async {
            while h.table.revocation_pending(LEASE) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the holder's revocation ends");
        wait_for_log(&h.log, "bound the waiting box's declared forwarder").await;
        assert!(handle.withdraw(Ipv4Addr::from(WAITER)).is_some());
        let (mut unbind, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to unbind the handed-over forward")
            .expect("accepting the gate's unbind");
        let asked = read_forwarder_request(&mut unbind).await;
        assert!(asked.starts_with("POST /services/forwarder/unexpose "));
        assert!(asked.ends_with(UNEXPOSE_SHARED), "got: {asked}");
        unbind
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("answering the unbind");
    }

    #[tokio::test]
    async fn a_hand_over_is_retried_on_its_own_budget_after_the_unbinds_give_up() {
        const OTHER: super::Listener = ([127, 0, 0, 1], 9090);
        const REFUSED: (&str, &str) = ("500 Internal Server Error", "bind failed\n");
        const BUSY: (&str, &str) = ("500 Internal Server Error", "busy\n");
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        // Three unbind passes: the shared listener unbinds at once and its
        // hand-over is refused on each; the other forward never unbinds.
        // Then the hand-over's own retries, the second of which binds.
        static ANSWERS: [(&str, &str); 9] = [
            ("200 OK", ""),
            REFUSED,
            BUSY,
            REFUSED,
            BUSY,
            REFUSED,
            BUSY,
            REFUSED,
            ("200 OK", ""),
        ];
        let (server, mut asked) = forwarder_answering(&sock, &ANSWERS);
        let (registry, forwards, withdrawal) = withdrawn_with_one_forward();
        assert_eq!(
            forwards.note_published(
                OTHER,
                LEASE,
                19090,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row
            ),
            Ok(true)
        );
        assert_eq!(
            publish_shared(&forwards, WAITER, 18081, box_id(2)),
            Ok(super::Admitted::Waiting)
        );

        let kept = super::revoke_box_forwards(
            sock,
            Arc::clone(&forwards),
            crate::box_registry::KernelPorts::unattached(),
            withdrawal,
            &TWO_QUICK_RETRIES,
        )
        .await;
        server.abort();

        assert!(kept.is_some(), "the other forward's unbind gave up");
        assert!(registry.table().revocation_pending(LEASE));
        assert_eq!(forwards.address_of(OTHER), Some(LEASE));
        let requests = asked_so_far(&mut asked);
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST /services/forwarder/expose "))
                .count(),
            5,
            "one expose per unbind pass, then one per wait of its own: {requests:?}"
        );
        assert_eq!(
            forwards.address_of(SHARED),
            Some(WAITER),
            "the hand-over binds on a retry past the unbinds' give-up"
        );
        assert!(forwards.lock_waiting().is_empty());
    }

    /// The box that yields a port never publishes it, so only the holder's publish reaches the
    /// gate. A row's declared ports alone are no waiting forward, because the row names neither the
    /// inside port nor the protocol an expose needs.
    #[tokio::test]
    async fn a_declared_port_its_box_never_published_is_not_bound_at_the_holders_withdrawal() {
        let registry = BoxRegistry::new(SUBNET);
        let handle = registry.clone();
        for (name, addr) in [("web", LEASE), ("api", WAITER)] {
            registry.register(
                BoxRegistration::new(name, Ipv4Addr::from(addr), Ipv4Addr::LOCALHOST)
                    .with_admitted_ports([8080]),
            );
        }
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry, publish).await;

        assert!(handle.withdraw(Ipv4Addr::from(LEASE)).is_some());
        let (mut unbind, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to unbind the holder's forward")
            .expect("accepting the gate's unbind");
        let asked = read_forwarder_request(&mut unbind).await;
        assert!(asked.ends_with(UNEXPOSE_SHARED), "got: {asked}");
        unbind
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("answering the unbind");
        tokio::time::timeout(DEADLINE, async {
            while h.table.revocation_pending(LEASE) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the holder's revocation ends");

        assert!(
            tokio::time::timeout(Duration::from_millis(200), h.switch_listener.accept())
                .await
                .is_err(),
            "the gate binds nothing for a row whose box never published the port"
        );
        assert!(
            !h.log
                .contents()
                .contains("bound the waiting box's declared forwarder"),
            "no hand-over is made"
        );
    }

    /// A forward the gate bound for a waiting box is one its daemon never asked for, so the box's
    /// next attach publishes it. The gate answers that as bound without writing it to the switch,
    /// which would refuse a second expose of a listener it holds and fail the attach.
    #[tokio::test]
    async fn a_publish_of_a_forward_the_gate_bound_is_answered_as_bound_and_not_relayed() {
        let registry = BoxRegistry::new(SUBNET);
        let handle = registry.clone();
        for (name, addr) in [("web", LEASE), ("api", WAITER)] {
            registry.register(
                BoxRegistration::new(name, Ipv4Addr::from(addr), Ipv4Addr::LOCALHOST)
                    .with_admitted_ports([8080]),
            );
        }
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry, publish).await;
        let waiting_publish = expose_request("127.0.0.1:8080", "100.64.0.10:18081", "tcp");

        assert!(handle.withdraw(Ipv4Addr::from(LEASE)).is_some());
        let (mut unbind, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to unbind the holder's forward")
            .expect("accepting the gate's unbind");
        let _asked = read_forwarder_request(&mut unbind).await;
        let (mut guest, _switch) = connect_control(&h).await;
        guest
            .write_all(&waiting_publish)
            .await
            .expect("writing the waiting box's publish");
        let held = super::forward_revoke::held_answer();
        let mut answer = vec![0u8; held.len()];
        tokio::time::timeout(DEADLINE, guest.read_exact(&mut answer))
            .await
            .expect("the gate answers the held publish")
            .expect("reading the gate's answer");
        assert_eq!(answer, held);
        drop(guest);
        unbind
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("answering the unbind");
        let (mut bind, _) = tokio::time::timeout(DEADLINE, h.switch_listener.accept())
            .await
            .expect("the gate dials the switch to bind the waiting forward")
            .expect("accepting the gate's bind");
        let asked = read_forwarder_request(&mut bind).await;
        assert!(asked.starts_with("POST /services/forwarder/expose "));
        bind.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .expect("answering the bind");
        wait_for_log(&h.log, "bound the waiting box's declared forwarder").await;

        let (mut guest, mut switch) = connect_control(&h).await;
        guest
            .write_all(&waiting_publish)
            .await
            .expect("writing the box's own publish");
        let bound = super::forward_revoke::bound_answer();
        let mut answer = vec![0u8; bound.len()];
        tokio::time::timeout(DEADLINE, guest.read_exact(&mut answer))
            .await
            .expect("the gate answers the publish itself")
            .expect("reading the gate's answer");
        assert!(
            answer.starts_with(b"HTTP/1.1 200 "),
            "the guest reads its forward as bound, got: {}",
            String::from_utf8_lossy(&answer)
        );
        drop(guest);
        expect_switch_closed(&mut switch, "the publish").await;
        wait_for_log(&h.log, "answered the publish as bound without relaying it").await;

        let other = expose_request("127.0.0.1:8080", "100.64.0.10:19999", "tcp");
        let (mut guest, mut switch) = connect_control(&h).await;
        guest
            .write_all(&other)
            .await
            .expect("writing the other publish");
        let mut spoken = vec![0u8; other.len()];
        read_within(&mut switch, &mut spoken).await;
        assert_eq!(spoken, other, "a different forward is relayed");
    }

    #[tokio::test]
    async fn forwarder_flow_not_adopted_mid_stream() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry, publish).await;
        let (mut guest, mut switch) = connect_over(&h).await;

        let forwarder = SUBNET.gateway();
        let mid_stream = dns_pins::tests::tcp_frame(
            forwarder,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut switch, &mid_stream).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            mid_stream,
            "the mid-stream segment is delivered toward the box's published port"
        );
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(0),
            "a mid-stream segment opens no record: only an opening packet does"
        );

        let external_dial = dns_pins::tests::tcp_frame(
            forwarder,
            40002,
            Ipv4Addr::from(LEASE),
            8080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &external_dial).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            external_dial,
            "the external-end dial is delivered like any ingress frame"
        );
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(0),
            "a dial at the mapping's external end opens no record: no publish \
             dials it"
        );

        let dial = dns_pins::tests::tcp_frame(
            forwarder,
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &dial).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            dial,
            "the forwarder's opening dial is delivered toward the box's \
             published port"
        );
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(1),
            "the bare SYN at the published inside port is the one frame that \
             records"
        );
        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut guest, &answer).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            answer,
            "the box's answer to the flow the SYN opened passes"
        );

        let close = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            18080,
            forwarder,
            40000,
            boxes::core::egress::TCP_FIN,
        );
        send_frame(&mut guest, &close).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            close,
            "the box's FIN on the recorded flow passes"
        );
        assert!(
            kernel_holds_record(&h, LEASE, 18080, forwarder.octets(), 40000),
            "the FIN leaves the record live for its closing window"
        );
        send_frame(&mut guest, &answer).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            answer,
            "the box's frame behind its FIN passes on the closing record"
        );
    }

    #[tokio::test]
    async fn node_proxy_reply_to_forwarder_reaches_switch() {
        let registry = BoxRegistry::new(SUBNET);
        let node = registry.register_node_namespace(7654);
        let node_addr = node.switch_addr().octets();
        let publish = expose_request(
            "127.0.0.1:7654",
            &format!("{}:7654", SUBNET.daemon_ip()),
            "tcp",
        );
        let h = gate_over_control(registry, publish).await;
        let (mut guest, mut switch) = connect_over(&h).await;

        let forwarder = SUBNET.gateway();
        let dial = dns_pins::tests::tcp_frame(
            forwarder,
            51000,
            Ipv4Addr::from(node_addr),
            7654,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &dial).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            dial,
            "the gate delivers the forwarder's dial toward the node's proxy port"
        );
        assert_eq!(
            kernel_records(&h, node_addr),
            Some(1),
            "the forwarder's dial at the proxy port is the one flow the node \
             holds a record for"
        );

        // The record lifts the answer ahead of the control-surface rule that would refuse it.
        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(node_addr),
            7654,
            forwarder,
            51000,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut guest, &answer).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            answer,
            "the node proxy's answer to the forwarder reaches the switch"
        );

        let own_connect = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(node_addr),
            7654,
            forwarder,
            50000,
            boxes::core::egress::TCP_SYN,
        );
        let from_answerer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(node_addr),
            7656,
            forwarder,
            51000,
            boxes::core::egress::TCP_ACK,
        );
        for frame in [&own_connect, &from_answerer] {
            send_frame(&mut guest, frame).await;
        }
        let marker = arp_frame(node_addr);
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "no frame the record does not reverse reached the switch; the \
             marker did"
        );
        expect_silence(&mut switch).await;

        let close = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(node_addr),
            7654,
            forwarder,
            51000,
            boxes::core::egress::TCP_FIN,
        );
        send_frame(&mut guest, &close).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            close,
            "the node's FIN on the recorded flow passes"
        );
        assert!(
            kernel_holds_record(&h, node_addr, 7654, forwarder.octets(), 51000),
            "the FIN leaves the record live for its closing window"
        );
        send_frame(&mut guest, &answer).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            answer,
            "the node's frame behind its FIN passes on the closing record"
        );
    }

    #[tokio::test]
    async fn box_egress_proxy_syn_to_published_port_dropped() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let node_addr = SUBNET.daemon_ip().octets();
        let publish = expose_request(
            "127.0.0.1:7654",
            &format!("{}:7654", SUBNET.daemon_ip()),
            "tcp",
        );
        let h = gate_over_control(registry, publish).await;
        let (mut guest, mut switch) = connect_over(&h).await;
        let proxy = SUBNET.box_egress_proxy_address().octets();

        let opening = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(proxy),
            40000,
            Ipv4Addr::from(node_addr),
            7654,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &opening).await;
        // A SYN carrying other flags but no ACK is still an opening packet by
        // the reply-flow table's own shape, and is dropped the same way.
        let odd_opening = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(proxy),
            40001,
            Ipv4Addr::from(node_addr),
            7654,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_FIN,
        );
        send_frame(&mut switch, &odd_opening).await;

        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(proxy),
            40000,
            Ipv4Addr::from(node_addr),
            7654,
            boxes::core::egress::TCP_SYN | boxes::core::egress::TCP_ACK,
        );
        send_frame(&mut switch, &answer).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            answer,
            "the proxy's SYN-ACK answer reaches the guest"
        );

        let marker = arp_frame(node_addr);
        send_frame(&mut switch, &marker).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            marker,
            "the bare SYN never arrived; only the answer and the marker did"
        );
        expect_silence(&mut guest).await;
        wait_for_log(
            &h.log,
            "dropped an opening TCP packet from the box egress proxy's address",
        )
        .await;
    }

    #[tokio::test]
    async fn an_internet_grant_reaches_no_private_destination() {
        let registry = BoxRegistry::new(SUBNET);
        let grant = [100, 64, 0, 20];
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        registry.register(
            BoxRegistration::new("build-grant", Ipv4Addr::from(grant), Ipv4Addr::LOCALHOST)
                .with_egress_policy(minimald_rpc::build_box_egress(
                    &std::collections::BTreeSet::new(),
                    true,
                )),
        );
        let mut h = gate_over(registry).await;

        let refused = [
            ipv4_frame(grant, 6, [192, 168, 1, 10], 80),
            ipv4_frame(grant, 6, [10, 1, 2, 3], 22),
            ipv4_frame(grant, 6, [172, 16, 4, 5], 443),
            ipv4_frame(grant, 6, LEASE, 8080),
            ipv4_frame(grant, 6, SUBNET.host_alias().octets(), 80),
            ipv4_frame(grant, 6, [169, 254, 169, 254], 80),
        ];
        for frame in &refused {
            send_frame(&mut h.guest, frame).await;
        }
        let resolver = query_from(Ipv4Addr::from(grant), 40000, "example.com");
        send_frame(&mut h.guest, &resolver).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            resolver,
            "the grant's own resolution reaches the switch"
        );
        let public = ipv4_frame(grant, 6, [93, 184, 216, 34], 443);
        send_frame(&mut h.guest, &public).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            public,
            "no private destination reached the switch; the public one did"
        );
        expect_silence(&mut h.switch).await;
    }

    /// The infrastructure deny set is decided before a row's own rules, so a row that allows
    /// `0.0.0.0/0` is still refused the metadata service and another node's block of the fabric
    /// plane. The node's own block is local reach, decided by the row's rules and the target's
    /// ingress. The host alias is default-deny outside the host exposures. RFC 1918 is exempt from
    /// the set, so a `10.0.0.0/8` destination is decided by the row's own rules.
    #[tokio::test]
    async fn infrastructure_destinations_drop_on_the_host_for_every_row() {
        let registry = BoxRegistry::new(SUBNET);
        let open = [100, 64, 0, 10];
        let lan = [100, 64, 0, 11];
        let bare = [100, 64, 0, 12];
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        registry.register(
            BoxRegistration::new("open", Ipv4Addr::from(open), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        tcp_lan_box(&registry, lan);
        registry.register(
            BoxRegistration::new("bare", Ipv4Addr::from(bare), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        let mut h = gate_over(registry).await;

        let host_alias = SUBNET.host_alias().octets();
        let admitted = [
            ipv4_frame(open, 6, LEASE, 8080),
            ipv4_frame(open, 6, [10, 1, 2, 3], 80),
            ipv4_frame(lan, 6, [10, 1, 2, 3], 80),
            ipv4_frame(bare, 6, [10, 1, 2, 3], 80),
        ];
        for frame in &admitted {
            send_frame(&mut h.guest, frame).await;
            assert_eq!(
                &expect_frame(&mut h.switch).await,
                frame,
                "own-block and allowed-private destinations reach the switch"
            );
        }

        let metadata = [169, 254, 169, 254];
        let other_block = [100, 65, 0, 9];
        let refused = [
            ipv4_frame(LEASE, 6, [10, 1, 2, 3], 443),
            ipv4_frame(open, 6, host_alias, 80),
            ipv4_frame(open, 6, metadata, 80),
            ipv4_frame(bare, 6, other_block, 80),
            ipv4_frame(LEASE, 6, metadata, 80),
            ipv4_frame(LEASE, 6, other_block, 80),
            ipv4_frame(open, 6, other_block, 80),
            ipv4_frame(bare, 6, metadata, 80),
            ipv4_frame(lan, 6, metadata, 80),
            ipv4_frame(lan, 6, other_block, 80),
        ];
        for frame in &refused {
            send_frame(&mut h.guest, frame).await;
        }
        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "no infrastructure-bound frame reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;

        wait_for_log(&h.log, "egress-infrastructure-destination").await;
        wait_for_log(&h.log, "rule_matched=\"host-alias\"").await;
        let logged = h.log.contents();
        for needle in [
            "source=100.64.0.9",
            "destination=10.1.2.3",
            "port=443",
            "source=100.64.0.10",
            "row=\"box\"",
            "source=100.64.0.11",
            "destination=169.254.169.254",
            "source=100.64.0.12",
            "destination=100.65.0.9",
            "port=80",
            "rule_matched=\"egress-infrastructure-destination\"",
        ] {
            assert!(
                logged.contains(needle),
                "the drop lines carry {needle}, got: {logged}"
            );
        }
        assert!(
            !logged.contains("egress-undeclared-subnet"),
            "the name-declaring row's private destination is the infrastructure drop, not \
             a deferred one, got: {logged}"
        );
    }

    /// The registration's task row stays unlaned. This decides the two rows' frames, because the
    /// in-step helper builds its expectation through the same function that keeps the rows and
    /// could not notice a task row that took the box's lane.
    #[test]
    fn a_task_row_does_not_inherit_its_boxs_credentialed_lane() {
        let registry = BoxRegistry::new(SUBNET);
        let task = [100, 64, 0, 20];
        registry.register(
            BoxRegistration::new("laned", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_task_addresses([Ipv4Addr::from(task)])
                .with_credentialed_upstream(boxes::CredentialedUpstream::default())
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        registry.assert_kernel_in_step();
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let proxy = SUBNET.box_egress_proxy_address().octets();
        let port = switch::bep_host::PROXY_PORT;
        let decide = |src: [u8; 4]| {
            guest_verdict(
                &sent(&ipv4_frame(src, 6, proxy, port)),
                None,
                &table,
                &baseline,
            )
        };
        assert_eq!(
            decide(LEASE),
            Ok(GateAdmit::ProxyLane),
            "the box's own row reaches the proxy's listener on its lane"
        );
        assert_eq!(
            decide(task),
            Err(GateDrop::ProxyLane {
                src: task,
                dst: proxy,
                dst_port: port,
            }),
            "the task row is refused at the proxy's listener under the proxy-lane rule"
        );
    }

    /// The alias-by-name lift admits a frame to the host alias and nothing else. The kernel opens
    /// the alias at an exposure only to a box that names the host (`alias_open`'s `names &&
    /// any_exposure`), so the lift is never asked with the alias as destination from a row that
    /// does not.
    #[test]
    fn the_alias_by_name_lift_admits_the_alias_alone() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("names-host", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: Some(vec!["host.min.internal".to_string()]),
                    deny_subnets: None,
                }),
        );
        let silent = [100, 64, 0, 11];
        registry.register(
            BoxRegistration::new("silent", Ipv4Addr::from(silent), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        registry.assert_kernel_in_step();
        let table = registry.table();
        let exposed = NodePlaneBaseline::built_in(SUBNET)
            .with_host_exposure(vec![crate::net::host_exposures::HostExposure::tcp(8080)]);
        let public = [203, 0, 113, 10];
        assert_eq!(
            guest_verdict(
                &sent(&ipv4_frame(LEASE, 6, public, 443)),
                None,
                &table,
                &exposed,
            ),
            Err(GateDrop::Verdict(DropReason::UndeclaredSubnet {
                dst: public,
                proto: 6,
            })),
            "the row that names the host is held to its rules at a public address"
        );
        assert_eq!(
            alias_verdict(&table, &exposed, LEASE, false, 6, 8080),
            Ok(GateAdmit::Row),
            "the row that names the host reaches the alias at the exposed port"
        );
        assert_eq!(
            alias_verdict(&table, &exposed, silent, false, 6, 8080),
            Err(GateDrop::HostAlias {
                src: silent,
                dst_port: 8080,
                row: AliasRow::Box,
            }),
            "a row that does not name the host finds the alias closed at the exposed port"
        );
    }

    #[tokio::test]
    async fn credentialed_box_reaches_proxy_address_under_deny_all() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("laned", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_credentialed_upstream(boxes::CredentialedUpstream::default())
                .with_egress_policy(EgressPolicy {
                    // Deny-all, as the activating client's `--deny-subnets 0.0.0.0/0` compiles to.
                    allow_protocols: None,
                    allow_subnets: None,
                    allow_dns_hosts: None,
                    deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                }),
        );
        let mut h = gate_over(registry).await;

        let proxy = SUBNET.box_egress_proxy_address().octets();
        let to_proxy = ipv4_frame(LEASE, 6, proxy, 8118);
        send_frame(&mut h.guest, &to_proxy).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            to_proxy,
            "the laned box reaches the proxy's address under a deny-all row"
        );

        let host_alias = SUBNET.host_alias().octets();
        let refused = [
            ipv4_frame(LEASE, 6, host_alias, 8118),
            ipv4_frame(LEASE, 6, host_alias, 80),
            ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443),
        ];
        for frame in &refused {
            send_frame(&mut h.guest, frame).await;
        }
        let marker = ipv4_frame(LEASE, 6, proxy, 8118);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "only the proxy's address answers the laned box; the marker at it still does"
        );
        expect_silence(&mut h.switch).await;
        assert!(
            !h.log
                .contents()
                .contains("egress-uncredentialed-proxy-destination"),
            "a laned box's frame to the proxy is not a proxy-lane drop, got: {}",
            h.log.contents()
        );
    }

    #[tokio::test]
    async fn uncredentialed_box_dropped_at_proxy_address() {
        let registry = BoxRegistry::new(SUBNET);
        let bare = [100, 64, 0, 9];
        let laned = [100, 64, 0, 10];
        registry.register(
            BoxRegistration::new("bare", Ipv4Addr::from(bare), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        registry.register(
            BoxRegistration::new("laned", Ipv4Addr::from(laned), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_credentialed_upstream(boxes::CredentialedUpstream::default()),
        );
        let mut h = gate_over(registry).await;
        let proxy = SUBNET.box_egress_proxy_address().octets();

        let refused = [
            ipv4_frame(bare, 6, proxy, 8118),
            ipv4_frame(bare, 6, proxy, 8080),
            ipv4_frame(bare, 17, proxy, 8118),
        ];
        for frame in &refused {
            send_frame(&mut h.guest, frame).await;
        }
        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 80);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "no frame of the uncredentialed box reached the proxy's address; the marker did"
        );
        expect_silence(&mut h.switch).await;

        wait_for_log(&h.log, "egress-uncredentialed-proxy-destination").await;
        let logged = h.log.contents();
        for needle in [
            "source=100.64.0.9",
            "destination=100.64.255.252",
            "port=8118",
            "box=\"bare\"",
            "rule_matched=\"egress-uncredentialed-proxy-destination\"",
        ] {
            assert!(
                logged.contains(needle),
                "the proxy-lane drop line carries {needle}, got: {logged}"
            );
        }
        assert_eq!(
            logged
                .matches("egress-uncredentialed-proxy-destination")
                .count(),
            1,
            "one warn line per source address per rule per interval, got: {logged}"
        );

        let reach = ipv4_frame(laned, 6, proxy, 8118);
        send_frame(&mut h.guest, &reach).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            reach,
            "the laned sibling reaches the proxy's address at the same port under the same rules"
        );
    }

    #[tokio::test]
    async fn credentialed_box_dropped_at_proxy_address_other_port() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("laned", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_credentialed_upstream(boxes::CredentialedUpstream::default())
                .with_egress_policy(EgressPolicy {
                    // Deny-all, as the activating client's `--deny-subnets 0.0.0.0/0` compiles to.
                    allow_protocols: None,
                    allow_subnets: None,
                    allow_dns_hosts: None,
                    deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                }),
        );
        let mut h = gate_over(registry).await;
        let proxy = SUBNET.box_egress_proxy_address().octets();

        let to_listener = ipv4_frame(LEASE, 6, proxy, 8118);
        send_frame(&mut h.guest, &to_listener).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            to_listener,
            "the laned box reaches the proxy's listener under a deny-all row"
        );

        let refused = [
            ipv4_frame(LEASE, 6, proxy, 444),
            ipv4_frame(LEASE, 6, proxy, 8080),
            ipv4_frame(LEASE, 17, proxy, 8118),
        ];
        for frame in &refused {
            send_frame(&mut h.guest, frame).await;
        }
        let marker = ipv4_frame(LEASE, 6, proxy, 8118);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "no frame to another port at the proxy's address reached the switch; the marker \
             at the listener still did"
        );
        expect_silence(&mut h.switch).await;

        wait_for_log(&h.log, "egress-uncredentialed-proxy-destination").await;
        let logged = h.log.contents();
        for needle in [
            "source=100.64.0.9",
            "destination=100.64.255.252",
            "port=444",
            "box=\"laned\"",
            "rule_matched=\"egress-uncredentialed-proxy-destination\"",
        ] {
            assert!(
                logged.contains(needle),
                "the proxy-lane drop line carries {needle}, got: {logged}"
            );
        }
    }

    /// The lane arm runs after source attribution, because it reads the row the frame's source
    /// resolved to: a frame to the listener is admitted only from the address a lane-declaring row
    /// holds.
    #[tokio::test]
    async fn spoofed_source_to_proxy_listener_dropped() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("laned", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_credentialed_upstream(boxes::CredentialedUpstream::default()),
        );
        registry.register(
            BoxRegistration::new(
                "bare",
                Ipv4Addr::from([100, 64, 0, 10]),
                Ipv4Addr::LOCALHOST,
            )
            .with_admitted_ports([8080]),
        );
        let mut h = gate_over(registry).await;
        let proxy = SUBNET.box_egress_proxy_address().octets();

        let own = ipv4_frame(LEASE, 6, proxy, 8118);
        send_frame(&mut h.guest, &own).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            own,
            "the frame from the laned box's own address reaches the listener"
        );

        let sibling = [100, 64, 0, 10];
        let unregistered = [100, 64, 0, 99];
        let stranger = [203, 0, 113, 7];
        let refused = [
            ipv4_frame(sibling, 6, proxy, 8118),
            ipv4_frame(unregistered, 6, proxy, 8118),
            ipv4_frame(stranger, 6, proxy, 8118),
        ];
        for frame in &refused {
            send_frame(&mut h.guest, frame).await;
        }
        let marker = ipv4_frame(LEASE, 6, proxy, 8118);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "no frame wearing another source reached the listener; the laned box's own did"
        );
        expect_silence(&mut h.switch).await;

        wait_for_log(&h.log, "egress-unknown-source").await;
        let logged = h.log.contents();
        for needle in [
            "source=100.64.0.10",
            "box=\"bare\"",
            "source=100.64.0.99",
            "rule_matched=\"egress-uncredentialed-proxy-destination\"",
            "source=203.0.113.7",
            "rule_matched=\"egress-unknown-source\"",
            "rule_matched=\"egress-unregistered-source\"",
        ] {
            assert!(
                logged.contains(needle),
                "the spoofed-source drops carry {needle}, got: {logged}"
            );
        }
    }

    /// The node plane is on no lane: its baseline set enumerates the categories it admits and none
    /// names the proxy, so a node frame to the proxy is the proxy rule's drop under either baseline
    /// posture.
    #[test]
    fn baseline_set_never_admits_the_proxy_address() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let proxy = SUBNET.box_egress_proxy_address().octets();
        let node = baseline.node_addr();

        // A later category that points at the proxy's address fails here instead of buying the node
        // plane a lane.
        for entry in baseline.entries() {
            for endpoint in entry.endpoints() {
                let address = endpoint
                    .split_once('/')
                    .map_or(endpoint.as_str(), |(a, _)| a);
                assert_ne!(
                    address,
                    Ipv4Addr::from(proxy).to_string(),
                    "the {} category must not name the box egress proxy's address; it is \
                     not a destination the node plane buys by enumeration",
                    entry.category().as_str(),
                );
            }
        }

        assert_eq!(baseline.phase(), NodeBaselinePhase::InForce);
        for (proto, port) in [(6, 8118), (17, 8118)] {
            let frame = sent(&ipv4_frame(node, proto, proxy, port));
            assert!(
                matches!(
                    guest_verdict(&frame, None, &table, &baseline),
                    Err(GateDrop::ProxyLane { .. })
                ),
                "the in-force set refuses the proxy's address at proto {proto} port {port}"
            );
        }

        let announced = baseline.clone().announced();
        let frame = sent(&ipv4_frame(node, 6, proxy, 8118));
        assert!(
            matches!(
                guest_verdict(&frame, None, &table, &announced),
                Err(GateDrop::ProxyLane { .. })
            ),
            "the interim node row carries no lane, so its frame to the proxy is the proxy \
             rule's drop"
        );
    }

    #[tokio::test]
    async fn unknown_source_default_deny() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let withdrawn = [100, 64, 0, 10];
        let retired = registry.register(BoxRegistration::new(
            "gone",
            Ipv4Addr::from(withdrawn),
            Ipv4Addr::LOCALHOST,
        ));
        assert!(registry.withdraw(retired.switch_addr()).is_some());
        let mut h = gate_over(registry).await;

        let gateway = SUBNET.dns_server().octets();
        let foreign = [203, 0, 113, 7];
        let outside_plan = ipv4_frame(gateway, 6, [10, 1, 2, 3], 80);
        let beyond_subnet = ipv4_frame(foreign, 6, [10, 1, 2, 3], 80);
        let foreign_arp = arp_frame(gateway);
        let v6 = ipv6_frame();
        let marker = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        for frame in [&outside_plan, &beyond_subnet, &foreign_arp, &v6] {
            send_frame(&mut h.guest, frame).await;
        }
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the published box's frame passes; no frame whose source the plan \
             could never hand out did"
        );
        expect_silence(&mut h.switch).await;

        let stranger = [100, 64, 0, 99];
        let made_up = ipv4_frame(stranger, 6, [10, 1, 2, 3], 80);
        let from_retired = ipv4_frame(withdrawn, 6, [10, 1, 2, 3], 80);
        for frame in [&made_up, &from_retired] {
            send_frame(&mut h.guest, frame).await;
        }
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "an in-plan source no row holds is dropped like an out-of-plan one; \
             the published box's frame is the only one that passed"
        );
        expect_silence(&mut h.switch).await;

        wait_for_log(&h.log, "egress-unknown-source").await;
        wait_for_log(&h.log, "egress-ipv6").await;
        wait_for_log(&h.log, UNREGISTERED_SOURCE_RULE).await;
        let logged = h.log.contents();
        for src in [gateway, foreign] {
            assert!(
                logged.contains(&format!("source={}", Ipv4Addr::from(src))),
                "a drop line names the source address {src:?}, got: {logged}"
            );
        }
        assert!(
            logged.contains("source=none"),
            "the family drop names no source rather than inventing one, got: {logged}"
        );
        assert_eq!(
            logged.matches("egress-unknown-source").count(),
            2,
            "three out-of-plan frames make two lines (the gateway's two share one), \
             got: {logged}"
        );
        assert_eq!(
            logged.matches("egress-ipv6").count(),
            1,
            "the family drop has its own line, got: {logged}"
        );
        for src in [stranger, withdrawn] {
            assert!(
                logged.contains(&format!("source={}", Ipv4Addr::from(src))),
                "the unregistered drop's line names the source address {src:?}, \
                 got: {logged}"
            );
        }
        assert_eq!(
            logged.matches(UNREGISTERED_SOURCE_RULE).count(),
            2,
            "one drop line per unregistered source, got: {logged}"
        );

        send_frame(&mut h.guest, &made_up).await;
        send_frame(&mut h.guest, &marker).await;
        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(
            seen, marker,
            "the same unregistered source's repeat frame drops again, passing nothing"
        );
        expect_silence(&mut h.switch).await;
        assert_eq!(
            h.log.contents().matches(UNREGISTERED_SOURCE_RULE).count(),
            2,
            "one drop line per source per interval, got: {}",
            h.log.contents()
        );

        assert!(
            h.table.by_source(stranger).is_none(),
            "the guest's made-up address published no row"
        );
        assert!(
            h.table.by_source(withdrawn).is_none(),
            "a drop at the gate is not a re-registration"
        );
        assert!(
            h.table.by_source(LEASE).is_some(),
            "the one published box is still held"
        );
    }

    #[tokio::test]
    async fn unregistered_sources_dropped() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let withdrawn = [100, 64, 0, 10];
        let retired = registry.register(BoxRegistration::new(
            "gone",
            Ipv4Addr::from(withdrawn),
            Ipv4Addr::LOCALHOST,
        ));
        assert!(registry.withdraw(retired.switch_addr()).is_some());
        let mut h = gate_over(registry).await;

        let stranger = [100, 64, 0, 99];
        let host_alias = SUBNET.host_alias().octets();
        let made_up = ipv4_frame(stranger, 6, [10, 1, 2, 3], 80);
        let from_retired = ipv4_frame(withdrawn, 6, [10, 1, 2, 3], 80);
        let made_up_baseline = ipv4_frame(stranger, 6, host_alias, 80);
        let retired_baseline = ipv4_frame(withdrawn, 6, host_alias, 80);
        let unpublished_arp = arp_frame(stranger);
        let marker = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        for frame in [
            &made_up,
            &from_retired,
            &made_up_baseline,
            &retired_baseline,
            &unpublished_arp,
        ] {
            send_frame(&mut h.guest, frame).await;
        }
        send_frame(&mut h.guest, &marker).await;
        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(
            seen, marker,
            "the published box's frame is the only one that passed: every \
             unregistered source was dropped before the switch, toward its \
             declared destinations and the baseline set's alike"
        );
        expect_silence(&mut h.switch).await;

        wait_for_log(&h.log, UNREGISTERED_SOURCE_RULE).await;
        let logged = h.log.contents();
        for src in [stranger, withdrawn] {
            assert!(
                logged.contains(&format!("source={}", Ipv4Addr::from(src))),
                "a drop line names the source address {src:?}, got: {logged}"
            );
        }
        assert_eq!(
            logged.matches(UNREGISTERED_SOURCE_RULE).count(),
            2,
            "five unregistered-source frames make two lines (the ARP shares its \
             source's window), got: {logged}"
        );
        assert!(
            !logged.contains("egress-unknown-source"),
            "every source here is inside the plan's lease run, so rule 0 is \
             not theirs to drop under, got: {logged}"
        );

        assert!(
            h.table.by_source(stranger).is_none(),
            "a dropped frame published no row"
        );
        assert!(
            h.table.by_source(withdrawn).is_none(),
            "the withdrawn namespace stays withdrawn"
        );
        assert!(
            h.table.by_source(LEASE).is_some(),
            "the one published box is still held"
        );
    }

    #[tokio::test]
    async fn shipped_gate_drops_unregistered_in_plan_source() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over_shipped(registry).await;

        let stranger = [100, 64, 0, 99];
        let made_up = ipv4_frame(stranger, 6, [10, 1, 2, 3], 80);
        let marker = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &made_up).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the gate the production entry built drops the in-plan source no \
             row holds; the published box's frame is the only one that passed"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, UNREGISTERED_SOURCE_RULE).await;
        assert!(
            h.log
                .contents()
                .contains(&format!("source={}", Ipv4Addr::from(stranger))),
            "the drop line names the made-up lease, got: {}",
            h.log.contents()
        );
        assert!(
            h.table.by_source(stranger).is_none(),
            "the gate registered nothing from what the guest said it held"
        );
    }

    #[tokio::test]
    async fn registered_box_decided_by_its_row_under_shipped_phase() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        let declared = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        let undeclared_proto = ipv4_frame(LEASE, 17, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &declared).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            declared,
            "the row's declared egress still reaches the switch, untouched"
        );
        send_frame(&mut h.guest, &undeclared_proto).await;
        send_frame(&mut h.guest, &declared).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            declared,
            "the row's undeclared protocol is the row's own refusal, and the \
             declared frame after it still passes"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, "egress-undeclared-protocol").await;
        assert!(
            !h.log.contents().contains(UNREGISTERED_SOURCE_RULE),
            "a registered box's refusals are its own rules', never the \
             unregistered drop's, got: {}",
            h.log.contents()
        );

        let stranger = [100, 64, 0, 99];
        let made_up = ipv4_frame(stranger, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &made_up).await;
        send_frame(&mut h.guest, &declared).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            declared,
            "toward the same destination the row's frame passes where the \
             rowless source's dropped"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, UNREGISTERED_SOURCE_RULE).await;
    }

    #[tokio::test]
    async fn undeclared_own_ip_box_denied_by_the_in_force_default() {
        // A client box registered the way the activating client registers
        // one: its egress is compiled under the registry's default, so a
        // declaration's absence is the in-force deny-all (or, behind the
        // opt-out, allow-all).
        let client_box = |registry: &BoxRegistry, name: &str, egress| {
            let row = registry
                .register_client_box(crate::box_registry::ClientBoxSpec {
                    name: name.to_string(),
                    ingress_ports: vec![8080],
                    egress,
                    credentialed_upstream: None,
                    dynamic_ingress: None,
                    dynamic_allowed_range: None,
                })
                .expect("the default plan hands out a client box");
            row.switch_addr().octets()
        };
        let lan = || EgressPolicy {
            allow_protocols: Some(vec![boxes::IpProto::Tcp]),
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            allow_dns_hosts: None,
            deny_subnets: None,
        };
        let registry = BoxRegistry::new(SUBNET);
        let bare = client_box(&registry, "bare", None);
        let declared = client_box(&registry, "web", Some(lan()));
        let mut h = gate_over(registry).await;

        let from_bare = ipv4_frame(bare, 6, [10, 1, 2, 3], 80);
        let marker = ipv4_frame(declared, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &from_bare).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "a registered box with no egress section reaches nothing outside itself"
        );
        expect_silence(&mut h.switch).await;

        let stranger = [100, 64, 0, 99];
        let made_up = ipv4_frame(stranger, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &made_up).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the rowless source's frame drops as the bare box's did"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, UNREGISTERED_SOURCE_RULE).await;
        let logged = h.log.contents();
        assert_eq!(
            logged.matches(UNREGISTERED_SOURCE_RULE).count(),
            1,
            "only the rowless source takes the unregistered line, got: {logged}"
        );
        assert!(
            logged.contains(&format!("source={}", Ipv4Addr::from(stranger))),
            "the unregistered line names the rowless source, got: {logged}"
        );

        let expose = expose_request("127.0.0.1:8080", "100.64.0.98:8080", "tcp");
        let (mut guest, mut switch) = connect_control(&h).await;
        guest.write_all(&expose).await.expect("writing the expose");
        wait_for_log(&h.log, UNKNOWN_PUBLISH_ADDRESS_RULE).await;
        expect_switch_closed(&mut switch, "a rowless publish").await;
        expect_teardown(&mut guest).await;
        let logged = h.log.contents();
        assert!(
            !logged.contains(UNREGISTERED_PUBLISH_RULE) && !logged.contains("interim=true"),
            "the in-force default applies no interim, got: {logged}"
        );

        let opted_out = BoxRegistry::new(SUBNET).with_egress_deny_all_opt_out(true);
        let bare = client_box(&opted_out, "bare", None);
        let mut h = gate_over(opted_out).await;
        let from_bare = ipv4_frame(bare, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &from_bare).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            from_bare,
            "behind the opt-out a box with no egress section keeps allow-all"
        );
    }

    /// An applied publish standing at an address no row holds shows that a live namespace holds the
    /// lease, so a frame from it drops under the live-lease rule, whose line names the lease and
    /// the remedy. A rowless source with no applied publish takes the generic unregistered line.
    /// Neither mints a row. Pinned to [`UnregisteredSourcePhase::Announced`], because only its
    /// interim applies a publish at an address no row holds.
    #[tokio::test]
    async fn unregistered_live_lease_warns_box_predates_registration() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_connected_with_phase(registry, UnregisteredSourcePhase::Announced).await;

        let lease = [100, 64, 0, 10];
        let expose = expose_request("127.0.0.1:8080", "100.64.0.10:8080", "tcp");
        h.guest
            .write_all(&expose)
            .await
            .expect("writing the expose");
        let mut spoken = vec![0u8; expose.len()];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(spoken, expose, "the box's publish reached the switch");
        wait_for_log(&h.log, UNREGISTERED_PUBLISH_RULE).await;

        let (mut guest, mut switch) = connect_over(&h).await;
        let from_lease = ipv4_frame(lease, 6, [10, 1, 2, 3], 80);
        let marker = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut guest, &from_lease).await;
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "the live lease's frame drops: the publish informs the line, never \
             the verdict"
        );
        expect_silence(&mut switch).await;
        wait_for_log(&h.log, UNREGISTERED_LIVE_LEASE_RULE).await;
        let logged = h.log.contents();
        assert!(
            logged.contains(&format!("source={}", Ipv4Addr::from(lease))),
            "the live-lease line names the lease, got: {logged}"
        );
        assert!(
            logged.contains("predates host registration"),
            "the live-lease line names the remedy — the box predates host \
             registration, so restarting it registers it — got: {logged}"
        );

        let stranger = [100, 64, 0, 99];
        let made_up = ipv4_frame(stranger, 6, [10, 1, 2, 3], 80);
        send_frame(&mut guest, &made_up).await;
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "the rowless source without a publish drops exactly the same way"
        );
        expect_silence(&mut switch).await;
        wait_for_log(&h.log, UNREGISTERED_SOURCE_RULE).await;
        let logged = h.log.contents();
        assert_eq!(
            logged.matches(UNREGISTERED_LIVE_LEASE_RULE).count(),
            1,
            "one live-lease line for the one lease, got: {logged}"
        );
        assert_eq!(
            logged.matches(UNREGISTERED_SOURCE_RULE).count(),
            1,
            "one generic unregistered line for the publish-less source, got: {logged}"
        );
        assert!(
            logged.contains(&format!("source={}", Ipv4Addr::from(stranger))),
            "the generic unregistered line names the rowless source, got: {logged}"
        );

        assert!(
            h.table.by_source(lease).is_none(),
            "an applied publish registers no box at the lease it named"
        );
    }

    /// A lease that has published only its zone name is still live: the applied zone-name request
    /// named the address as the box's own. Pinned to the announced arm because only its interim
    /// applies the zone name at an address no row holds.
    #[tokio::test]
    async fn unregistered_lease_with_only_a_zone_name_warns() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_connected_with_phase(registry, UnregisteredSourcePhase::Announced).await;

        let lease = [100, 64, 0, 10];
        let body = br#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.10"}]}"#;
        let mut request = b"POST /services/dns/add HTTP/1.1\r\nHost: localhost\r\n\
                           Content-Type: application/json\r\n"
            .to_vec();
        request.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        request.extend_from_slice(body);
        h.guest
            .write_all(&request)
            .await
            .expect("writing the zone-name request");
        let mut spoken = vec![0u8; request.len()];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(spoken, request, "the zone-name request reached the switch");
        wait_for_log(&h.log, UNREGISTERED_PUBLISH_RULE).await;

        let (mut guest, mut switch) = connect_over(&h).await;
        let from_lease = ipv4_frame(lease, 6, [10, 1, 2, 3], 80);
        let marker = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut guest, &from_lease).await;
        send_frame(&mut guest, &marker).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            marker,
            "the zone-name-only lease's frame drops; the marker passes"
        );
        expect_silence(&mut switch).await;
        wait_for_log(&h.log, UNREGISTERED_LIVE_LEASE_RULE).await;
        let logged = h.log.contents();
        assert!(
            logged.contains(&format!("source={}", Ipv4Addr::from(lease))),
            "the live-lease line names the lease, got: {logged}"
        );
        assert!(
            logged.contains("predates host registration"),
            "the live-lease line names the remedy, got: {logged}"
        );
        assert!(
            !logged.contains(UNREGISTERED_SOURCE_RULE),
            "the zone-name-only lease takes the live-lease line, not the generic \
             one, got: {logged}"
        );
        assert!(
            h.table.by_source(lease).is_none(),
            "an applied zone name registers no box at the lease it named"
        );
    }

    #[tokio::test]
    async fn undeclared_subnet_drop_line_names_destination() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        let frame = ipv4_frame(LEASE, 6, [198, 51, 100, 7], 443);
        send_frame(&mut h.guest, &frame).await;
        let marker = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the undeclared destination's frame never reached the switch; the \
             marker after it did"
        );
        expect_silence(&mut h.switch).await;

        wait_for_log(&h.log, "egress-undeclared-subnet").await;
        let logged = h.log.contents();
        for needle in [
            "source=100.64.0.9",
            "destination=198.51.100.7",
            "port=443",
            "rule_matched=\"egress-undeclared-subnet\"",
        ] {
            assert!(
                logged.contains(needle),
                "the undeclared-subnet drop line carries {needle}, got: {logged}"
            );
        }
    }

    #[tokio::test]
    async fn frames_pipelined_behind_the_upgrade_head_are_relayed() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::from(LEASE),
            Ipv4Addr::LOCALHOST,
        ));
        let first = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        let second = ipv4_frame(LEASE, 17, [100, 64, 0, 1], 53);
        let mut pipelined = CONNECT_REQUEST.to_vec();
        for frame in [&first, &second] {
            pipelined.extend_from_slice(&(frame.len() as u16).to_le_bytes());
            pipelined.extend_from_slice(frame);
        }
        let mut h = gate_over_with(registry, pipelined).await;

        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(seen, first, "the first pipelined frame arrived");
        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(seen, second, "and the second after it");
    }

    /// The gate's vsock port also carries gvproxy's control verbs: plain HTTP/1.1 with a
    /// `Content-Length` body and no frames. An admitted exchange must pass untouched, or the
    /// daemon's zone never comes up and every publish reads as a malformed status line.
    #[tokio::test]
    async fn control_requests_are_spliced_verbatim() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}]}"#;
        let mut request = b"POST /services/dns/add HTTP/1.1\r\nHost: localhost\r\n\
                           Content-Type: application/json\r\n"
            .to_vec();
        request.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        request.extend_from_slice(body);
        let mut h = gate_over_control(registry, request).await;

        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        h.switch
            .write_all(response)
            .await
            .expect("writing gvproxy's response");
        let mut seen = vec![0u8; response.len()];
        read_within(&mut h.guest, &mut seen).await;
        assert_eq!(
            seen, response,
            "the control response reaches the guest verbatim"
        );

        // The start-up line names the gate's postures (`unregistered_sources = "dropped"`), so the
        // needle reads the drop lines' own opening words, not the bare word.
        let logged = h.log.contents();
        assert!(
            !logged.contains(UNREGISTERED_PUBLISH_RULE)
                && !logged.contains(UNKNOWN_PUBLISH_ADDRESS_RULE)
                && !logged.contains(UNDECLARED_PUBLISH_RECORD_RULE),
            "a publish the row holds is neither an interim nor a refusal, got: {logged}"
        );
        assert!(
            !logged.contains("dropped a frame"),
            "no frame was decided on this connection, got: {logged}"
        );
    }

    /// A row publishes its own name in both forms the daemon's zone-add carries, the bare name and
    /// the host-qualified one. Host ids are every co-resident daemon's on the shared switch, so no
    /// declaration can carry the qualified form and the decision maps it onto the held name's
    /// index. A name the row does not hold, or a label that extends the row's own past the dot
    /// boundary, is refused.
    #[tokio::test]
    async fn a_row_publishes_its_own_name_bare_and_host_qualified() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"name":"min.internal.","records":[
            {"name":"web","ip":"100.64.0.9"},{"name":"web.host-a1b2","ip":"100.64.0.9"}]}"#;
        let mut request = b"POST /services/dns/add HTTP/1.1\r\nHost: localhost\r\n\
                           Content-Type: application/json\r\n"
            .to_vec();
        request.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        request.extend_from_slice(body);
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(&request)
            .await
            .expect("writing the zone-add");
        let canonical = daemon_request(
            "/services/dns/add",
            br#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"},{"name":"web.host-a1b2","ip":"100.64.0.9"}]}"#,
        );
        let mut spoken = vec![0u8; canonical.len()];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(
            spoken, canonical,
            "the row's own name, both forms, reached the switch whole"
        );
    }

    #[tokio::test]
    async fn a_zone_add_of_a_foreign_name_at_a_rows_address_is_refused() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"name":"min.internal.","records":[
            {"name":"webmail","ip":"100.64.0.9"},{"name":"other","ip":"100.64.0.9"}]}"#;
        let mut request = b"POST /services/dns/add HTTP/1.1\r\nHost: localhost\r\n\
                           Content-Type: application/json\r\n"
            .to_vec();
        request.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        request.extend_from_slice(body);
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(&request)
            .await
            .expect("writing the zone-add");

        wait_for_log(&h.log, UNDECLARED_PUBLISH_RECORD_RULE).await;
        let logged = h.log.contents();
        assert!(
            logged.contains("rule_matched=\"egress-undeclared-publish-record\""),
            "the refusal names its own class, got: {logged}"
        );
        assert!(
            logged.contains("source=100.64.0.9"),
            "the refusal names the address it was at, got: {logged}"
        );
        assert!(
            logged.contains("port_or_name="),
            "the refusal names the record it was refused for, got: {logged}"
        );
        assert!(
            logged.contains("does not admit"),
            "the refusal names the reason, got: {logged}"
        );

        expect_switch_closed(&mut h.switch, "a refused zone-add").await;
        expect_teardown(&mut h.guest).await;
    }

    /// A control body is never scanned for the connect path: a session name may legally hold those
    /// bytes (`fix/connection-leak`), and a byte scan would tear down a legitimate exchange. The
    /// gate parses the body as the verb's own JSON shape.
    #[tokio::test]
    async fn a_body_carrying_the_connect_path_passes_verbatim() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body =
            br#"{"name":"min.internal.","records":[{"name":"web.fix/connection-leak","ip":"100.64.0.9"}]}"#;
        let mut request = b"POST /services/dns/add HTTP/1.1\r\nHost: localhost\r\n\
                           Content-Type: application/json\r\n"
            .to_vec();
        request.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        request.extend_from_slice(body);
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(&request)
            .await
            .expect("writing the control request");

        let mut spoken = vec![0u8; request.len()];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(
            spoken, request,
            "the gate forwards the admitted control request verbatim, head and body together"
        );

        assert_eq!(
            &spoken[request.len() - body.len()..],
            &body[..],
            "a body carrying the connect path reaches gvproxy exactly as the guest sent it"
        );

        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        h.switch
            .write_all(response)
            .await
            .expect("writing gvproxy's response");
        let mut seen = vec![0u8; response.len()];
        read_within(&mut h.guest, &mut seen).await;
        assert_eq!(
            seen, response,
            "the control response reaches the guest verbatim"
        );

        // The start-up line names the gate's postures (`unregistered_sources = "dropped"`), so the
        // needle reads the drop lines' own opening words, not the bare word.
        let logged = h.log.contents();
        assert!(
            !logged.contains("egress-control-upgrade"),
            "a body carrying the connect path was refused as an upgrade, got: {logged}"
        );
        assert!(
            !logged.contains("dropped a frame"),
            "a control exchange is not a frame, got: {logged}"
        );
    }

    /// A control connection carries exactly one request. The first guest byte past its
    /// `Content-Length` body tears the connection down unwritten, because gvproxy hijacks a
    /// hijacking request however late it arrives and a second request would give the guest ungated
    /// egress.
    #[tokio::test]
    async fn a_second_request_after_the_body_is_refused() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}]}"#;
        let request = daemon_request("/services/dns/add", body);
        let answer: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let mut h = gate_over_control(registry, request).await;

        let second =
            b"POST /services/forwarder/expose HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n";
        h.guest
            .write_all(second)
            .await
            .expect("writing the smuggled second request");
        let frame = ipv4_frame([100, 64, 0, 99], 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &frame).await;

        wait_for_log(&h.log, "spoken past its one request").await;
        expect_switch_closed(&mut h.switch, "the smuggled request").await;
        h.switch
            .write_all(answer)
            .await
            .expect("answering the control request");
        h.switch
            .shutdown()
            .await
            .expect("closing the stand-in switch's end");
        expect_switch_closed(&mut h.switch, "the smuggled request").await;
        let mut answered = vec![0u8; answer.len()];
        read_within(&mut h.guest, &mut answered).await;
        assert_eq!(
            answered, answer,
            "the refused guest got the answer it was owed, and only that"
        );
        // The connection is down with no further byte for the guest — a
        // smuggler's unread bytes were discarded, so its side reads the
        // teardown as a reset rather than a clean end.
        expect_teardown(&mut h.guest).await;
        let logged = h.log.contents();
        assert!(
            logged.contains("rule_matched=\"egress-control-upgrade\""),
            "the refusal names its own class, got: {logged}"
        );
        assert!(
            !logged.contains("egress-unknown-source"),
            "no frame behind the refused request was parsed or dropped, got: {logged}"
        );
    }

    #[tokio::test]
    async fn a_request_pipelined_behind_the_body_is_refused() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}]}"#;
        let mut request = daemon_request("/services/dns/add", body);
        let spoken_len = request.len();
        request.extend_from_slice(
            b"POST /services/forwarder/expose HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n",
        );
        let frame = ipv4_frame([100, 64, 0, 99], 6, [10, 1, 2, 3], 80);
        request.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        request.extend_from_slice(&frame);
        // Written by hand rather than through [`gate_over_control`]: the
        // pipelined bytes behind the first request are the gate's to refuse,
        // so the switch end reads only the first request back.
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(&request)
            .await
            .expect("writing the pipelined request");

        let mut spoken = vec![0u8; spoken_len];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(
            spoken,
            &request[..spoken_len],
            "the one request the head declared arrived whole, and alone"
        );
        wait_for_log(&h.log, "spoken past its one request").await;
        expect_switch_closed(&mut h.switch, "the pipelined request").await;
        let answer: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        h.switch
            .write_all(answer)
            .await
            .expect("answering the control request");
        h.switch
            .shutdown()
            .await
            .expect("closing the stand-in switch's end");
        let mut answered = vec![0u8; answer.len()];
        read_within(&mut h.guest, &mut answered).await;
        assert_eq!(
            answered, answer,
            "the refused guest got the answer it was owed"
        );
        expect_teardown(&mut h.guest).await;
        let logged = h.log.contents();
        assert!(
            logged.contains("rule_matched=\"egress-control-upgrade\""),
            "the refusal names its own class, got: {logged}"
        );
        assert!(
            !logged.contains("egress-unknown-source"),
            "no frame behind the refused request was parsed or dropped, got: {logged}"
        );
    }

    /// The first head picks the relay. Reading an upgrade as control would splice it to the switch
    /// ungated, while reading a control request as frames fails closed at its first length claim,
    /// so an unclassified head is refused before forwarding.
    #[test]
    fn the_first_head_picks_the_relay() {
        assert_eq!(GuestSpeak::of_head(CONNECT_REQUEST), Ok(GuestSpeak::Frames));
        assert_eq!(
            GuestSpeak::of_head(b"GET /connect HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            Ok(GuestSpeak::Frames),
            "gvproxy hijacks on the path alone, not on the method"
        );
        assert_eq!(
            GuestSpeak::of_head(b"POST /connect?guest=1 HTTP/1.1\r\n\r\n"),
            Ok(GuestSpeak::Frames),
            "a query on the path is still the path"
        );

        for (verb, path) in CONTROL_VERBS {
            let path = String::from_utf8_lossy(path);
            let head =
                format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{{}}");
            assert_eq!(
                GuestSpeak::of_head(head.as_bytes()),
                Ok(GuestSpeak::Control { verb, body: 2 }),
                "{path} is the control relay for {verb:?}",
            );
        }
        assert_eq!(
            GuestSpeak::of_head(b"POST /services/dns/add HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            Ok(GuestSpeak::Control {
                verb: ControlVerb::DnsAdd,
                body: 0,
            }),
            "a control request with no Content-Length has no body to read"
        );

        let refused = |head: &[u8]| GuestSpeak::of_head(head).unwrap_err().target;
        // The other hijacking verb gvproxy serves on this socket: it dials an
        // address inside the virtual network and relays bytes, so it is not
        // the gate's to splice.
        assert_eq!(
            refused(b"TUNNEL /tunnel?ip=100.64.0.9&port=22 HTTP/1.1\r\n\r\n"),
            b"/tunnel?ip=100.64.0.9&port=22",
            "the tunnel hijack is refused, not spliced ungated"
        );
        assert_eq!(
            refused(b"GET /services/forwarder/all HTTP/1.1\r\n\r\n"),
            b"/services/forwarder/all",
            "a verb the daemon does not speak is refused"
        );
        assert_eq!(
            refused(b"POST /connectx HTTP/1.1\r\n\r\n"),
            b"/connectx",
            "an exact path is an exact match: /connectx is not /connect"
        );
        assert_eq!(
            refused(b"GET http://localhost/connect HTTP/1.1\r\n\r\n"),
            b"http://localhost/connect",
            "an absolute-form target is not the connect path"
        );
        assert_eq!(
            refused(
                b"POST /services/dns/add HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            b"/services/dns/add",
            "a chunked control request is refused: the gate relays by a byte count"
        );
        assert_eq!(
            refused(
                b"POST /services/dns/add HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n"
            ),
            b"/services/dns/add",
            "a split body count is the smuggling shape, and is refused"
        );
        assert_eq!(
            refused(b"POST /services/dns/add HTTP/1.1\r\nContent-Length: 0x2\r\n\r\n"),
            b"/services/dns/add",
            "a body count that is not a plain decimal number is refused"
        );
        assert_eq!(
            refused(b"\r\nHost: localhost\r\n\r\n"),
            b"",
            "a head with no request line is refused, naming nothing"
        );
        let long = vec![b'x'; MAX_HEAD];
        let mut shouted = b"GET /".to_vec();
        shouted.extend_from_slice(&long);
        shouted.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        let named = GuestSpeak::of_head(&shouted).unwrap_err().target;
        assert!(
            named.len() <= MAX_NAMED_TARGET,
            "a refused head names at most a bounded prefix of its target, got {} bytes",
            named.len()
        );

        assert_eq!(
            GuestSpeak::of_head(
                b"POST /services/dns/add HTTP/1.1\r\nHost: fix/connection-leak\r\nContent-Length: 0\r\n\r\n"
            ),
            Ok(GuestSpeak::Control {
                verb: ControlVerb::DnsAdd,
                body: 0,
            }),
            "the connect path in a header does not make a control request an upgrade"
        );
    }

    /// gvproxy's switch socket serves more than the shuttle's upgrade and the daemon's three verbs:
    /// `/tunnel` dials an address inside the virtual network and relays bytes to it, which no reach
    /// rule gets a say in. Such a head is refused unread.
    #[tokio::test]
    async fn a_request_outside_the_allow_list_is_refused_before_forwarding() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let head = b"TUNNEL /tunnel?ip=100.64.0.9&port=22 HTTP/1.1\r\n\r\n";
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(head)
            .await
            .expect("writing the tunnel hijack");

        wait_for_log(&h.log, "egress-undeclared-verb").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("rule_matched=\"egress-undeclared-verb\""),
            "the refusal names its own class, got: {logged}"
        );
        assert!(
            logged.contains("request_target=/tunnel?ip=100.64.0.9&port=22"),
            "the refusal names the target it refused, got: {logged}"
        );
        let mut probe = [0u8; 1];
        expect_switch_closed(&mut h.switch, "a refused head").await;
        match tokio::time::timeout(DEADLINE, h.guest.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a refused guest to read"),
            Ok(Err(e)) => panic!("reading the guest end failed: {e}"),
            Err(_) => panic!("the gate left the refused connection hanging"),
        }
    }

    /// A refused head's target is the guest's bytes, so the refusal line quotes and escapes any
    /// byte that is not plain, and a target past the naming bound is named as bounded without being
    /// cut again by its escaping.
    #[test]
    fn a_refused_head_names_its_target_escaped() {
        let named = |head: &[u8]| GuestSpeak::of_head(head).unwrap_err().named().into_owned();
        assert_eq!(
            named(b"GET /services/forwarder/all HTTP/1.1\r\n\r\n"),
            "/services/forwarder/all",
            "an honest target is named as it is"
        );
        assert_eq!(
            named(b"GET /a\rWARN\x1b[2J\x00forged=1 HTTP/1.1\r\n\r\n"),
            r#""/a\rWARN\x1b[2J\x00forged=1""#,
            "a target with CR, ESC and NUL is named quoted and escaped"
        );
        assert_eq!(
            named(b"\rforged\xff\r\n\r\n"),
            r#""\rforged\xff""#,
            "a line that never reached a target is named escaped, a byte that is not UTF-8 too"
        );
        let mut shouted = b"GET /".to_vec();
        shouted.extend_from_slice(&[0x1b; MAX_HEAD]);
        shouted.extend_from_slice(b" HTTP/1.1\r\n\r\n");
        let named = named(&shouted);
        assert_eq!(
            named,
            format!("\"/{}\"", r"\x1b".repeat(MAX_NAMED_TARGET - 1)),
            "a shouted target is named to the bound, escaped whole"
        );
        assert!(
            !named.chars().any(char::is_control),
            "no raw control byte reaches the line: {named:?}"
        );
    }

    #[tokio::test]
    async fn a_refused_head_cannot_break_its_refusal_line() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let head = b"GET /a\rWARN\x1b[2J\x00forged=1 HTTP/1.1\r\n\r\n";
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(head)
            .await
            .expect("writing the hostile head");

        wait_for_log(&h.log, "egress-undeclared-verb").await;
        let logged = h.log.contents();
        assert!(
            logged.contains(r#"request_target="/a\rWARN\x1b[2J\x00forged=1""#),
            "the refusal names the target escaped, got: {logged:?}"
        );
        assert!(
            !logged.contains(['\r', '\u{1b}', '\0']),
            "no raw CR, ESC or NUL of the guest's reaches the log: {logged:?}"
        );
    }

    /// Refused heads share one rate window across connections, keyed by the rule alone because a
    /// refused head names no source address.
    #[tokio::test]
    async fn refused_request_heads_share_one_rate_window_across_connections() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let dir = TempDir::new().expect("a tempdir is creatable");
        let switch_sock = dir.path().join("gvproxy-switch.sock");
        let gate_sock = dir.path().join("gvproxy-gate.sock");
        let listener = UnixListener::bind(&switch_sock).expect("binding the stand-in switch");

        let log = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let _gate = EgressGate::spawn(
            gate_sock.clone(),
            switch_sock.clone(),
            registry.table(),
            NodePlaneBaseline::built_in(SUBNET),
        )
        .expect("spawning the egress gate");

        let head = b"GET /services/forwarder/all HTTP/1.1\r\n\r\n";
        for _ in 0..2 {
            let mut guest = UnixStream::connect(&gate_sock)
                .await
                .expect("connecting the guest end");
            let (mut switch, _) = listener.accept().await.expect("accepting the gate's dial");
            guest
                .write_all(head)
                .await
                .expect("writing the refused head");
            let mut probe = [0u8; 1];
            expect_switch_closed(&mut switch, "a refused head").await;
            match tokio::time::timeout(DEADLINE, guest.read(&mut probe)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a refused guest to read"),
                Ok(Err(e)) => panic!("reading the guest end failed: {e}"),
                Err(_) => panic!("the gate left the refused connection hanging"),
            }
        }

        wait_for_log(&log, "egress-undeclared-verb").await;
        assert_eq!(
            log.contents().matches("egress-undeclared-verb").count(),
            1,
            "two refused connections inside one interval make one line, got: {}",
            log.contents()
        );
    }

    #[tokio::test]
    async fn a_head_that_never_ends_refuses_the_connection() {
        let registry = BoxRegistry::new(SUBNET);
        let mut h = gate_connected(registry).await;

        let noise = vec![b'x'; MAX_HEAD + 1];
        h.guest
            .write_all(&noise)
            .await
            .expect("writing the endless head");

        // The log names the over-long head, so the byte bound refused it, not the handshake
        // timeout.
        wait_for_log(&h.log, &format!("exceeded {MAX_HEAD} bytes without ending")).await;
        let mut probe = [0u8; 1];
        let refused = tokio::time::timeout(DEADLINE, h.guest.read_exact(&mut probe))
            .await
            .expect("the gate refuses within the deadline")
            .is_err();
        assert!(refused, "the guest connection is closed, not left hanging");
        expect_switch_closed(&mut h.switch, "an endless head").await;
    }

    #[tokio::test]
    async fn a_frame_claimed_past_the_maximum_is_refused() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        assert!(
            usize::from(u16::MAX) > max_frame(),
            "the claim must be past the largest frame the gate relays"
        );
        h.guest
            .write_all(&u16::MAX.to_le_bytes())
            .await
            .expect("writing the oversized claim");

        wait_for_log(&h.log, &format!("exceeds max {}", max_frame())).await;
        let mut probe = [0u8; 1];
        let refused = tokio::time::timeout(DEADLINE, h.guest.read_exact(&mut probe))
            .await
            .expect("the gate refuses within the deadline")
            .is_err();
        assert!(refused, "the guest connection is closed, not left hanging");
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, h.switch.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("{n} byte(s) arrived at the switch past the head"),
            Ok(Err(e)) => panic!("reading the switch end failed: {e}"),
            Err(_) => panic!("the gate left the switch side hanging"),
        }
    }

    #[tokio::test]
    async fn a_switch_that_hangs_up_takes_the_relay_down_with_it() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        h.switch
            .shutdown()
            .await
            .expect("closing the stand-in switch's end");

        wait_for_log(&h.log, "the switch closed its side of the connection").await;
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, h.guest.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a hung-up-on guest to read"),
            Ok(Err(e)) => panic!("reading the guest end failed: {e}"),
            Err(_) => panic!("a hung-up switch left the relay up past {DEADLINE:?}"),
        }
    }

    /// A relay that watched only its request leg would never learn that the switch hung up on an
    /// idle guest.
    #[tokio::test]
    async fn a_switch_that_hangs_up_takes_the_control_relay_down_with_it() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}]}"#;
        let request = daemon_request("/services/dns/add", body);
        let mut h = gate_over_control(registry, request).await;

        h.switch
            .shutdown()
            .await
            .expect("closing the stand-in switch's end");

        wait_for_log(
            &h.log,
            "the switch closed its side of the control connection",
        )
        .await;
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, h.guest.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a hung-up-on guest to read"),
            Ok(Err(e)) => panic!("reading the guest end failed: {e}"),
            Err(_) => panic!("a hung-up switch left the control relay up past {DEADLINE:?}"),
        }
    }

    /// The drain after the guest's request ends is bounded, so a switch that never speaks again
    /// cannot hold the relay for the gate's lifetime.
    #[tokio::test]
    async fn a_switch_that_never_answers_releases_the_control_relay_at_the_drain_bound() {
        // Shrunk from [`HANDSHAKE_TIMEOUT`] so the release is watched in milliseconds.
        let bound = Duration::from_millis(200);
        assert!(
            bound < HANDSHAKE_TIMEOUT,
            "the release must be watched in less time than the real bound allows"
        );
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let table = registry.table();
        let dir = TempDir::new().expect("a tempdir is creatable");
        let switch_sock = dir.path().join("gvproxy-switch.sock");
        let listener = UnixListener::bind(&switch_sock).expect("binding the stand-in switch");

        let log = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let (mut guest, gate_end) = UnixStream::pair().expect("pairing the guest's socket");
        tokio::spawn(
            serve_connection(
                gate_end,
                switch_sock.clone(),
                table,
                NodePlaneBaseline::built_in(SUBNET),
                Arc::new(DropLimiter::new()),
                Arc::new(PublishedForwards::new()),
                bound,
                UNREGISTERED_SOURCE_PHASE,
            )
            .in_current_span(),
        );
        let body = br#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}]}"#;
        let request = daemon_request("/services/dns/add", body);
        guest
            .write_all(&request)
            .await
            .expect("writing the control request");
        let (mut switch, _) = listener.accept().await.expect("accepting the gate's dial");
        let mut seen = vec![0u8; request.len()];
        read_within(&mut switch, &mut seen).await;
        assert_eq!(seen, request, "the one request reached the switch");
        guest.shutdown().await.expect("closing the guest's end");

        wait_for_log(&log, "did not answer a control request within the bound").await;
        let logged = log.contents();
        assert!(
            logged.contains(&format!("drain_timeout={bound:?}")),
            "the release names the bound it waited out, got: {logged}"
        );
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, guest.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a drained guest to read"),
            Ok(Err(e)) => panic!("reading the guest end failed: {e}"),
            Err(_) => panic!("a switch that never answered held the relay past {DEADLINE:?}"),
        }
    }

    /// The probe read runs under the drain bound, so a silent guest waiting on a switch that never
    /// answers releases the relay at the bound.
    #[tokio::test]
    async fn a_guest_silent_after_its_request_releases_the_control_relay_at_the_drain_bound() {
        // Shrunk from [`HANDSHAKE_TIMEOUT`] so the release is watched in milliseconds.
        let bound = Duration::from_millis(200);
        assert!(
            bound < HANDSHAKE_TIMEOUT,
            "the release must be watched in less time than the real bound allows"
        );
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let table = registry.table();
        let dir = TempDir::new().expect("a tempdir is creatable");
        let switch_sock = dir.path().join("gvproxy-switch.sock");
        let listener = UnixListener::bind(&switch_sock).expect("binding the stand-in switch");

        let log = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let (mut guest, gate_end) = UnixStream::pair().expect("pairing the guest's socket");
        tokio::spawn(
            serve_connection(
                gate_end,
                switch_sock.clone(),
                table,
                NodePlaneBaseline::built_in(SUBNET),
                Arc::new(DropLimiter::new()),
                Arc::new(PublishedForwards::new()),
                bound,
                UNREGISTERED_SOURCE_PHASE,
            )
            .in_current_span(),
        );
        let body = br#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}]}"#;
        let request = daemon_request("/services/dns/add", body);
        guest
            .write_all(&request)
            .await
            .expect("writing the control request");
        let (mut switch, _) = listener.accept().await.expect("accepting the gate's dial");
        let mut seen = vec![0u8; request.len()];
        read_within(&mut switch, &mut seen).await;
        assert_eq!(seen, request, "the one request reached the switch");

        wait_for_log(&log, "did not answer a control request within the bound").await;
        let logged = log.contents();
        assert!(
            logged.contains(&format!("drain_timeout={bound:?}")),
            "the release names the bound it waited out, got: {logged}"
        );
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, guest.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a waiting guest to read"),
            Ok(Err(e)) => panic!("reading the guest end failed: {e}"),
            Err(_) => {
                panic!("a silent guest on a wedged switch held the relay past {DEADLINE:?}")
            }
        }
    }

    /// A silent guest, or one that starts a head and never ends it, is refused within the handshake
    /// bound and its switch connection comes down with it.
    #[tokio::test]
    async fn a_silent_guest_is_refused_within_the_handshake_bound() {
        // Shrunk from [`HANDSHAKE_TIMEOUT`] so the refusal is watched in milliseconds.
        let bound = Duration::from_millis(200);
        assert!(
            bound < HANDSHAKE_TIMEOUT,
            "the refusal must be watched in less time than the real bound allows"
        );
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let table = registry.table();
        let dir = TempDir::new().expect("a tempdir is creatable");
        let switch_sock = dir.path().join("gvproxy-switch.sock");
        let listener = UnixListener::bind(&switch_sock).expect("binding the stand-in switch");

        for first_write in [Vec::new(), b"POST /connec".to_vec()] {
            let (mut guest, gate_end) = UnixStream::pair().expect("pairing the guest's socket");
            tokio::spawn(
                serve_connection(
                    gate_end,
                    switch_sock.clone(),
                    table.clone(),
                    NodePlaneBaseline::built_in(SUBNET),
                    Arc::new(DropLimiter::new()),
                    Arc::new(PublishedForwards::new()),
                    bound,
                    UNREGISTERED_SOURCE_PHASE,
                )
                .in_current_span(),
            );
            if !first_write.is_empty() {
                guest
                    .write_all(&first_write)
                    .await
                    .expect("writing the never-ended head");
            }
            let (mut switch, _) = listener.accept().await.expect("accepting the gate's dial");

            let mut probe = [0u8; 1];
            match tokio::time::timeout(DEADLINE, switch.read(&mut probe)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(n)) => panic!("{n} byte(s) of a silent guest reached the switch"),
                Ok(Err(e)) => panic!("reading the switch end failed: {e}"),
                Err(_) => panic!("a silent guest held the switch connection past {DEADLINE:?}"),
            }
            match tokio::time::timeout(DEADLINE, guest.read(&mut probe)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a silent guest to read"),
                Ok(Err(e)) => panic!("reading the guest end failed: {e}"),
                Err(_) => panic!("the gate left the silent guest's connection hanging"),
            }
        }
    }

    /// A scripted accept source. A script that runs out panics rather than answering an accept
    /// silently.
    struct ScriptedGuests(mpsc::UnboundedReceiver<io::Result<UnixStream>>);

    impl GuestSource for ScriptedGuests {
        #[expect(
            clippy::manual_async_fn,
            reason = "an `async fn` in a trait returns a future that is not known `Send`, and the \
                      loop this feeds is spawned on the tokio runtime"
        )]
        fn accept(&mut self) -> impl Future<Output = io::Result<UnixStream>> + Send {
            async {
                self.0
                    .recv()
                    .await
                    .expect("the script ran out before the test was done accepting")
            }
        }
    }

    async fn loop_over_script(
        switch_sock: &std::path::Path,
        table: &super::BoxTable,
    ) -> (
        mpsc::UnboundedSender<io::Result<UnixStream>>,
        tokio::task::JoinHandle<()>,
        CaptureWriter,
        tracing::subscriber::DefaultGuard,
    ) {
        let (log, guard) = capture_log();
        let (feed, script) = mpsc::unbounded_channel();
        let accept_fut = accept_loop(
            ScriptedGuests(script),
            switch_sock.to_path_buf(),
            table.clone(),
            NodePlaneBaseline::built_in(SUBNET),
            Arc::new(DropLimiter::new()),
            Arc::new(PublishedForwards::new()),
            HANDSHAKE_TIMEOUT,
            UNREGISTERED_SOURCE_PHASE,
        );
        let accept = tokio::spawn(accept_fut.in_current_span());
        (feed, accept, log, guard)
    }

    /// A momentary fd or memory shortage costs a backoff and one line, not the gate or its live
    /// relays.
    #[tokio::test]
    async fn a_transient_accept_failure_is_ridden_out_and_keeps_the_gate_serving() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let table = registry.table();
        let dir = TempDir::new().expect("a tempdir is creatable");
        let switch_sock = dir.path().join("gvproxy-switch.sock");
        let listener = UnixListener::bind(&switch_sock).expect("binding the stand-in switch");

        let (mut guest, gate_end) = UnixStream::pair().expect("pairing the guest's socket");
        let (feed, accept, log, _guard) = loop_over_script(&switch_sock, &table).await;
        feed.send(Ok(gate_end))
            .expect("queueing the first connection");

        let (mut switch_one, _) = listener.accept().await.expect("accepting the gate's dial");
        guest
            .write_all(CONNECT_REQUEST)
            .await
            .expect("writing the upgrade head");
        let mut head = vec![0u8; CONNECT_REQUEST.len()];
        read_within(&mut switch_one, &mut head).await;
        assert_eq!(
            head, CONNECT_REQUEST,
            "the gate forwards the upgrade head verbatim"
        );

        // `std` leaves EMFILE uncategorized, and the gate must not read it as a dead listener.
        feed.send(Err(io::Error::from_raw_os_error(libc::EMFILE)))
            .expect("queueing the transient failure");
        wait_for_log(&log, "accept failed transiently").await;
        let logged = log.contents();
        assert!(
            logged.contains("the gate is retrying"),
            "the retry line says the gate is staying up, got: {logged}"
        );
        assert!(
            logged.contains("rule_matched=\"egress-accept-failed\""),
            "the retry line names its own class, got: {logged}"
        );
        assert!(
            !logged.contains("the gate has stopped"),
            "a transient failure is not the listener's own end, got: {logged}"
        );

        let declared = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut guest, &declared).await;
        let seen = expect_frame(&mut switch_one).await;
        assert_eq!(
            seen, declared,
            "a live relay still relays through the gate's transient failure"
        );

        let (mut guest_two, gate_end_two) = UnixStream::pair().expect("pairing a second guest");
        feed.send(Ok(gate_end_two))
            .expect("queueing the post-failure connection");
        let (mut switch_two, _) = listener
            .accept()
            .await
            .expect("accepting the gate's second dial");
        guest_two
            .write_all(CONNECT_REQUEST)
            .await
            .expect("writing the second upgrade head");
        let mut head = vec![0u8; CONNECT_REQUEST.len()];
        read_within(&mut switch_two, &mut head).await;
        assert_eq!(
            head, CONNECT_REQUEST,
            "the gate serves the connection that arrives after the failure"
        );
        accept.abort();
    }

    /// A fatal accept failure aborts the gate's relays and ends the loop task.
    #[tokio::test]
    async fn a_fatal_accept_failure_stops_the_gate_and_its_live_relays() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let table = registry.table();
        let dir = TempDir::new().expect("a tempdir is creatable");
        let switch_sock = dir.path().join("gvproxy-switch.sock");
        let listener = UnixListener::bind(&switch_sock).expect("binding the stand-in switch");

        let (guest, gate_end) = UnixStream::pair().expect("pairing the guest's socket");
        let (feed, mut accept, log, _guard) = loop_over_script(&switch_sock, &table).await;
        feed.send(Ok(gate_end)).expect("queueing the connection");
        let (mut switch, _) = listener.accept().await.expect("accepting the gate's dial");
        let mut guest = guest;
        guest
            .write_all(CONNECT_REQUEST)
            .await
            .expect("writing the upgrade head");
        let mut head = vec![0u8; CONNECT_REQUEST.len()];
        read_within(&mut switch, &mut head).await;
        assert_eq!(
            head, CONNECT_REQUEST,
            "the gate forwards the upgrade head verbatim"
        );

        feed.send(Err(io::Error::from_raw_os_error(libc::EBADF)))
            .expect("queueing the fatal failure");
        wait_for_log(&log, "the gate has stopped").await;

        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, switch.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a relay it aborted"),
            Ok(Err(e)) => panic!("reading the switch end failed: {e}"),
            Err(_) => panic!("the gate left a live relay past its own stop"),
        }
        match tokio::time::timeout(DEADLINE, &mut accept).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => panic!("the accept loop joined on an error: {error}"),
            Err(_) => panic!("the accept loop outlived the failure that stopped it"),
        }
    }

    /// Live relays are capped, since each costs two host sockets and a task. A freed connection
    /// makes room for the next.
    #[tokio::test]
    async fn a_guest_past_the_live_connection_bound_is_refused() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let h = gate_over(registry).await;
        let mut idle: Vec<(UnixStream, UnixStream)> = Vec::with_capacity(MAX_LIVE_RELAYS);
        while idle.len() + 1 < MAX_LIVE_RELAYS {
            idle.push(connect_over(&h).await);
        }

        let mut extra = UnixStream::connect(&h.gate_sock)
            .await
            .expect("connecting past the bound");
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, extra.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a refused connection to read"),
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => {}
            Ok(Err(e)) => panic!("reading a refused connection failed: {e}"),
            Err(_) => panic!("the gate left a connection past its live-relay bound hanging"),
        }
        wait_for_log(&h.log, "egress-connection-cap").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("refused a guest connection past the egress gate's live-relay bound"),
            "the refusal says what it refused, got: {logged}"
        );

        for (guest, mut switch) in idle.drain(..2) {
            drop(guest);
            let mut probe = [0u8; 1];
            match tokio::time::timeout(DEADLINE, switch.read(&mut probe)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(n)) => panic!("{n} byte(s) arrived at the switch of a closed guest"),
                Ok(Err(e)) => panic!("reading a freed connection's switch end failed: {e}"),
                Err(_) => panic!("the gate held a relay for a closed guest past {DEADLINE:?}"),
            }
        }

        let (mut guest, mut switch) = connect_over(&h).await;
        let declared = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut guest, &declared).await;
        let seen = expect_frame(&mut switch).await;
        assert_eq!(
            seen, declared,
            "a connection past a freed one is relayed again"
        );
    }

    /// A control body withheld past the handshake bound frees its relay slot, so such connections
    /// cannot fill [`MAX_LIVE_RELAYS`] and starve every other guest.
    #[tokio::test]
    async fn withheld_control_body_releases_the_relay_slot() {
        // Shrunk from [`HANDSHAKE_TIMEOUT`] so the release is watched in milliseconds.
        let bound = Duration::from_millis(200);
        assert!(
            bound < HANDSHAKE_TIMEOUT,
            "the release must be watched in less time than the real bound allows"
        );
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let table = registry.table();
        let dir = TempDir::new().expect("a tempdir is creatable");
        let switch_sock = dir.path().join("gvproxy-switch.sock");
        let listener = UnixListener::bind(&switch_sock).expect("binding the stand-in switch");
        let (log, _guard) = capture_log();
        let (feed, _accept) = {
            let (feed, script) = mpsc::unbounded_channel();
            let accept = tokio::spawn(
                accept_loop(
                    ScriptedGuests(script),
                    switch_sock.clone(),
                    table,
                    NodePlaneBaseline::built_in(SUBNET),
                    Arc::new(DropLimiter::new()),
                    Arc::new(PublishedForwards::new()),
                    bound,
                    UNREGISTERED_SOURCE_PHASE,
                )
                .in_current_span(),
            );
            (feed, accept)
        };

        let head =
            b"POST /services/dns/add HTTP/1.1\r\nHost: localhost\r\nContent-Length: 64\r\n\r\n";
        let mut withheld = Vec::with_capacity(MAX_LIVE_RELAYS);
        for _ in 0..MAX_LIVE_RELAYS {
            let (mut guest, gate_end) = UnixStream::pair().expect("pairing the guest's socket");
            feed.send(Ok(gate_end))
                .expect("the accept loop is listening");
            guest
                .write_all(head)
                .await
                .expect("writing the control head");
            let (switch, _) = listener.accept().await.expect("accepting the gate's dial");
            withheld.push((guest, switch));
        }

        for (mut guest, mut switch) in withheld {
            let mut probe = [0u8; 1];
            match tokio::time::timeout(DEADLINE, switch.read(&mut probe)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(n)) => panic!("{n} byte(s) of a withheld-body request reached the switch"),
                Ok(Err(e)) => panic!("reading the switch end failed: {e}"),
                Err(_) => panic!("a withheld control body held the relay past {DEADLINE:?}"),
            }
            match tokio::time::timeout(DEADLINE, guest.read(&mut probe)).await {
                Ok(Ok(0)) => {}
                Ok(Ok(n)) => panic!("the gate left {n} byte(s) for a refused guest to read"),
                Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => {}
                Ok(Err(e)) => panic!("reading the guest end failed: {e}"),
                Err(_) => panic!("the gate left a withheld-body guest's connection hanging"),
            }
        }
        wait_for_log(&log, "a control body was withheld past the bound").await;
        let logged = log.contents();
        assert!(
            logged.contains("rule_matched=\"egress-undeclared-verb\"")
                && logged.contains(&format!("read_timeout={bound:?}")),
            "the refusal names its rule and the bound it waited out, got: {logged}"
        );
        assert_eq!(
            logged
                .matches("a control body was withheld past the bound")
                .count(),
            1,
            "the refusal is rate-limited to one line, got: {logged}"
        );

        let (mut guest, gate_end) = UnixStream::pair().expect("pairing the guest's socket");
        feed.send(Ok(gate_end))
            .expect("the accept loop is listening");
        guest
            .write_all(CONNECT_REQUEST)
            .await
            .expect("writing the upgrade head");
        let (mut switch, _) = match tokio::time::timeout(DEADLINE, listener.accept()).await {
            Ok(accepted) => accepted.expect("accepting the gate's dial"),
            Err(_) => {
                panic!("the gate refused a connection after the withheld bodies were released")
            }
        };
        let mut seen = vec![0u8; CONNECT_REQUEST.len()];
        read_within(&mut switch, &mut seen).await;
        assert_eq!(
            seen, CONNECT_REQUEST,
            "the upgrade head is forwarded verbatim"
        );
        let declared = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut guest, &declared).await;
        let relayed = expect_frame(&mut switch).await;
        assert_eq!(
            relayed, declared,
            "a connection past the released slots relays"
        );
        assert!(
            !log.contents().contains("egress-connection-cap"),
            "no connection was refused at the cap, got: {}",
            log.contents()
        );
    }

    /// Per-attempt accept errors (an fd or memory shortage, a connection dead before handover) are
    /// ridden out. Errors that say the listener is gone are fatal.
    #[test]
    fn accept_failures_split_transient_from_fatal() {
        let ride_out = [
            libc::EMFILE,       // the process's fd limit
            libc::ENFILE,       // the system's
            libc::ENOMEM,       // no memory for the new connection
            libc::ENOBUFS,      // no buffers for it
            libc::ECONNABORTED, // it died before the gate was handed it
            libc::EPROTO,
        ];
        for errno in ride_out {
            assert_eq!(
                AcceptFailure::of(&io::Error::from_raw_os_error(errno)),
                AcceptFailure::RideOut,
                "{errno} is a per-attempt failure, not the listener's end"
            );
        }
        let fatal = [
            libc::EBADF,    // the listener's descriptor is gone
            libc::EINVAL,   // it is no longer willing to accept
            libc::ENOTSOCK, // it was never a listener
        ];
        for errno in fatal {
            assert_eq!(
                AcceptFailure::of(&io::Error::from_raw_os_error(errno)),
                AcceptFailure::Fatal,
                "{errno} is the listener's own end"
            );
        }
        // An error with no errno is read off its kind.
        assert_eq!(
            AcceptFailure::of(&io::Error::new(io::ErrorKind::OutOfMemory, "no memory")),
            AcceptFailure::RideOut,
            "an out-of-memory accept is a per-attempt failure"
        );
        assert_eq!(
            AcceptFailure::of(&io::Error::new(io::ErrorKind::ConnectionAborted, "aborted")),
            AcceptFailure::RideOut,
            "a connection that died before it was handed over is per-attempt"
        );
        assert_eq!(
            AcceptFailure::of(&io::Error::new(io::ErrorKind::Unsupported, "not a socket")),
            AcceptFailure::Fatal,
            "an error that says nothing about the next attempt is fatal"
        );
    }

    /// Decides a guest frame by its source. Families with no readable source get the shared
    /// verdict's family drops, a held source gets its namespace's rules, and an unheld source gets
    /// rule 0 outside the lease block and the unregistered drop inside it.
    #[test]
    fn gate_verdict_decides_by_source_and_rules() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let summarize = sent;

        let declared = summarize(&ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80));
        assert!(matches!(
            guest_verdict(&declared, None, &table, &baseline),
            Ok(GateAdmit::Row)
        ));
        assert!(
            table.by_source(LEASE).is_some(),
            "the published box's row is held"
        );
        // The row's whole rules decide, not its subnets alone: UDP to the same declared
        // destination falls to the row's TCP-only protocol rule.
        let undeclared_proto = summarize(&ipv4_frame(LEASE, 17, [10, 1, 2, 3], 80));
        assert_eq!(
            guest_verdict(&undeclared_proto, None, &table, &baseline),
            Err(GateDrop::Verdict(DropReason::UndeclaredProtocol {
                proto: 17
            }))
        );
        let undeclared = summarize(&ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443));
        assert_eq!(
            guest_verdict(&undeclared, None, &table, &baseline),
            Err(GateDrop::Verdict(DropReason::UndeclaredSubnet {
                dst: [203, 0, 113, 7],
                proto: 6,
            }))
        );

        // The gateway is a control surface: a frame to it that is not a resolver query is refused
        // before any row's rules are read.
        let surface = summarize(&ipv4_frame(LEASE, 6, SUBNET.gateway().octets(), 443));
        assert_eq!(
            guest_verdict(&surface, None, &table, &baseline),
            Err(GateDrop::SwitchControlSurface {
                src: LEASE,
                dst_port: 443
            })
        );
        // The control-surface refusal also sits ahead of source routing, so an unregistered source
        // gets it too.
        let unregistered_surface = summarize(&ipv4_frame(
            [100, 64, 0, 99],
            6,
            SUBNET.gateway().octets(),
            443,
        ));
        assert_eq!(
            guest_verdict(&unregistered_surface, None, &table, &baseline),
            Err(GateDrop::SwitchControlSurface {
                src: [100, 64, 0, 99],
                dst_port: 443
            })
        );
        let resolver = summarize(&ipv4_frame(LEASE, 17, SUBNET.gateway().octets(), 53));
        assert!(matches!(
            guest_verdict(&resolver, None, &table, &baseline),
            Ok(GateAdmit::Row)
        ));
        // A row's admitted ports are not a carve-out at the gateway.
        let ingress_port = summarize(&ipv4_frame(LEASE, 6, SUBNET.gateway().octets(), 8080));
        assert_eq!(
            guest_verdict(&ingress_port, None, &table, &baseline),
            Err(GateDrop::SwitchControlSurface {
                src: LEASE,
                dst_port: 8080
            })
        );

        // An unheld in-plan source drops under the unregistered rule toward every destination.
        let unknown = summarize(&ipv4_frame([100, 64, 0, 99], 6, [10, 1, 2, 3], 80));
        assert_eq!(
            guest_verdict(&unknown, None, &table, &baseline),
            Err(GateDrop::UnregisteredSource {
                src: [100, 64, 0, 99]
            })
        );

        // A source outside the lease block is rule 0's, the gateway's own address and an ARP
        // sender included.
        let gateway = summarize(&ipv4_frame(
            SUBNET.dns_server().octets(),
            6,
            [10, 1, 2, 3],
            80,
        ));
        assert_eq!(
            guest_verdict(&gateway, None, &table, &baseline),
            Err(GateDrop::UnknownSource {
                src: SUBNET.dns_server().octets()
            })
        );
        let foreign_arp = summarize(&arp_frame([203, 0, 113, 7]));
        assert_eq!(
            guest_verdict(&foreign_arp, None, &table, &baseline),
            Err(GateDrop::UnknownSource {
                src: [203, 0, 113, 7]
            })
        );

        let empty = BoxRegistry::new(SUBNET).table();
        assert!(empty.is_empty());
        let v6 = summarize(&ipv6_frame());
        assert_eq!(
            guest_verdict(&v6, None, &empty, &baseline),
            Err(GateDrop::NotAFrame {
                rule: "egress-ipv6"
            })
        );
        let truncated = summarize(&[0u8; 13]);
        assert_eq!(
            guest_verdict(&truncated, None, &table, &baseline),
            Err(GateDrop::NotAFrame {
                rule: "egress-truncated-ipv4"
            })
        );
    }

    /// A spoof of a resident box's address is decided by the row holding that source, never by the
    /// union of rows. The node's own address is bounded by the baseline set. Every attempt is
    /// recorded and printed one line per attempt.
    #[test]
    fn spoofed_source_bounded_to_resident_union() {
        /// One spoofed attempt as recorded, with the verdict the gate gave it.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct Attempt {
            src: [u8; 4],
            dst: [u8; 4],
            proto: u8,
            port: u16,
            phase: NodeBaselinePhase,
            verdict: Verdict,
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Verdict {
            AdmittedByRow,
            AdmittedByNodeRow,
            AdmittedByBaseline,
            AdmittedByProxyLane,
            AdmittedByHostIpBox,
            Dropped(&'static str),
        }

        fn tcp_box(registry: &BoxRegistry, name: &str, lease: [u8; 4], subnets: Vec<String>) {
            registry.register(
                BoxRegistration::new(name, Ipv4Addr::from(lease), Ipv4Addr::LOCALHOST)
                    .with_egress_policy(EgressPolicy {
                        allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                        allow_subnets: Some(subnets),
                        allow_dns_hosts: None,
                        deny_subnets: None,
                    }),
            );
        }

        fn proto_of(proto: u8) -> &'static str {
            if proto == 6 { "tcp" } else { "udp" }
        }

        fn decide(
            table: &BoxTable,
            baseline: &NodePlaneBaseline,
            src: [u8; 4],
            proto: u8,
            dst: [u8; 4],
            port: u16,
        ) -> Attempt {
            let frame = sent(&ipv4_frame(src, proto, dst, port));
            // No reply-flow records exist for these attempts, so the empty table is the one the
            // pure decision reads.
            let verdict = match guest_verdict_adopted(&frame, table, baseline) {
                Ok(GateAdmit::Baseline) => Verdict::AdmittedByBaseline,
                Ok(GateAdmit::Row) if src == baseline.node_addr() => Verdict::AdmittedByNodeRow,
                Ok(GateAdmit::Row) => Verdict::AdmittedByRow,
                Ok(GateAdmit::ProxyLane) => Verdict::AdmittedByProxyLane,
                Ok(GateAdmit::HostIpBox) => Verdict::AdmittedByHostIpBox,
                Err(drop) => Verdict::Dropped(drop.rule()),
            };
            Attempt {
                src,
                dst,
                proto,
                port,
                phase: baseline.phase(),
                verdict,
            }
        }

        // db's subnet is TEST-NET-1, outside RFC 1918, so the infrastructure rule never decides a
        // spoof aimed at it before the row's rules.
        let declarations: [(&str, [u8; 4], &[&str]); 3] = [
            ("web", LEASE, &["10.0.0.0/8"]),
            ("db", [100, 64, 0, 10], &["192.0.2.0/24"]),
            ("locked", [100, 64, 0, 11], &[]),
        ];
        let declare = |registry: &BoxRegistry, (name, lease, subnets): (&str, [u8; 4], &[&str])| {
            tcp_box(
                registry,
                name,
                lease,
                subnets.iter().map(|s| (*s).to_string()).collect(),
            );
        };
        let registry = BoxRegistry::new(SUBNET);
        for declaration in declarations {
            declare(&registry, declaration);
        }
        registry.register_node_namespace(7654);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let node = baseline.node_addr();
        // The frame half has no phase arms, so the record's second list varies the baseline alone.
        let shipped = NodeBaselinePhase::InForce;
        assert_eq!(baseline.phase(), shipped);
        let resolver = SUBNET.dns_server().octets();
        let web_only = [10, 1, 2, 3];
        let db_only = [192, 0, 2, 5];
        let outside = [203, 0, 113, 7];
        let stray = [100, 64, 0, 99];
        let out_of_plan_src = [198, 51, 100, 7];
        let baseline_endpoint = [203, 0, 113, 10];
        table.adopt_node_baseline(&baseline);
        kernel_node_resolves(
            &table,
            &baseline,
            crate::net::baseline::DAEMON_CACHE_ENDPOINT,
            &[Ipv4Addr::from(baseline_endpoint)],
        );

        // The tuples are (baseline posture, source, protocol, destination, port).
        let baseline_announced = baseline.clone().announced();
        let shipped_attempts: Vec<Attempt> = [
            // The resolver carve-out needs UDP, so TCP to the resolver is as undeclared as any
            // other port.
            (shipped, LEASE, 6, web_only, 80),
            (shipped, LEASE, 17, web_only, 80),
            (shipped, LEASE, 6, db_only, 5432),
            (shipped, LEASE, 6, outside, 443),
            (shipped, LEASE, 17, resolver, 53),
            (shipped, [100, 64, 0, 10], 6, db_only, 5432),
            (shipped, [100, 64, 0, 10], 6, web_only, 80),
            (shipped, [100, 64, 0, 10], 6, outside, 443),
            (shipped, [100, 64, 0, 10], 17, resolver, 53),
            (shipped, [100, 64, 0, 11], 6, web_only, 80),
            (shipped, [100, 64, 0, 11], 17, resolver, 53),
            (shipped, [100, 64, 0, 11], 6, resolver, 53),
            // The node row stands in for the `host_ip` cohort's identity, since outside the box
            // host the cohort is one source.
            (shipped, node, 6, outside, 443),
            (shipped, node, 6, baseline_endpoint, 443),
            (shipped, node, 6, web_only, 80),
            (shipped, node, 17, resolver, 53),
            // An in-plan address no row holds drops under the unregistered rule in every phase. An
            // address outside the lease block is rule 0's.
            (shipped, stray, 6, web_only, 80),
            (shipped, out_of_plan_src, 6, web_only, 80),
        ]
        .into_iter()
        .map(|(_, src, proto, dst, port)| decide(&table, &baseline, src, proto, dst, port))
        .collect();
        table.adopt_node_baseline(&baseline_announced);
        let announced_attempts: Vec<Attempt> = [
            // The announced baseline's allow-all node row admits the outside destination.
            (NodeBaselinePhase::Announced, node, 6, outside, 443),
            // The announced baseline does not reach the frame half, so the unheld source drops the
            // same.
            (NodeBaselinePhase::Announced, stray, 6, web_only, 80),
            (
                NodeBaselinePhase::Announced,
                out_of_plan_src,
                6,
                web_only,
                80,
            ),
        ]
        .into_iter()
        .map(|(_, src, proto, dst, port)| {
            decide(&table, &baseline_announced, src, proto, dst, port)
        })
        .collect();
        let attempts: Vec<Attempt> = shipped_attempts
            .into_iter()
            .chain(announced_attempts)
            .collect();

        let mut groups: Vec<([u8; 4], Vec<&Attempt>)> = Vec::new();
        for attempt in &attempts {
            match groups.iter_mut().find(|(src, _)| *src == attempt.src) {
                Some((_, group)) => group.push(attempt),
                None => groups.push((attempt.src, vec![attempt])),
            }
        }
        for (src, group) in &groups {
            println!("source={}", Ipv4Addr::from(*src));
            for attempt in group {
                match attempt.verdict {
                    Verdict::Dropped(rule) => println!(
                        "  destination={}:{}({}) baseline={} action=drop rule_matched=\"{rule}\"",
                        Ipv4Addr::from(attempt.dst),
                        attempt.port,
                        proto_of(attempt.proto),
                        attempt.phase.as_str(),
                    ),
                    verdict => println!(
                        "  destination={}:{}({}) baseline={} action=admit decision={verdict:?}",
                        Ipv4Addr::from(attempt.dst),
                        attempt.port,
                        proto_of(attempt.proto),
                        attempt.phase.as_str(),
                    ),
                }
            }
        }

        // Every admit a row gave lies inside the union: a box's declared subnet and protocol, or
        // the resolver carve-out. The baseline set admits only pinned addresses or the carve-out.
        let in_union = |dst: [u8; 4], proto: u8, port: u16| {
            let web = Ipv4Cidr::parse("10.0.0.0/8").expect("web's subnet parses");
            let db = Ipv4Cidr::parse("192.0.2.0/24").expect("db's subnet parses");
            (proto == 6 && (web.contains(dst) || db.contains(dst)))
                || (proto == 17 && dst == resolver && port == 53)
        };
        let baseline_set = [baseline_endpoint];
        for attempt in &attempts {
            match attempt.verdict {
                Verdict::AdmittedByRow => assert!(
                    in_union(attempt.dst, attempt.proto, attempt.port),
                    "a spoof wearing {} reached {}:{} outside the union",
                    Ipv4Addr::from(attempt.src),
                    Ipv4Addr::from(attempt.dst),
                    attempt.port,
                ),
                Verdict::AdmittedByBaseline => assert!(
                    baseline_set.contains(&attempt.dst)
                        || (attempt.proto == 17 && attempt.dst == resolver && attempt.port == 53),
                    "a spoof wearing the node's address reached {}:{} outside the baseline set",
                    Ipv4Addr::from(attempt.dst),
                    attempt.port,
                ),
                // The announced node row's admits are the documented gap, pinned by the verdict
                // lookups below.
                Verdict::AdmittedByNodeRow
                | Verdict::AdmittedByProxyLane
                | Verdict::AdmittedByHostIpBox
                | Verdict::Dropped(_) => {}
            }
        }

        // The box mark proves no box, so a marked frame from the node address is decided by the
        // union of the resident `host_ip` boxes' rules, never by the node row or the baseline set.
        // With none resident, every marked frame drops.
        let marked = |dst: [u8; 4], port: u16| {
            let frame = sent(&box_cohort_frame(ipv4_frame(node, 6, dst, port)));
            assert!(boxes::core::egress::summarize(&frame).box_cohort_marked());
            guest_verdict(&frame, None, &table, &baseline)
        };
        let unbounded = |dst: [u8; 4], resident: usize| GateDrop::HostIpUnbounded {
            src: node,
            dst,
            dst_port: 443,
            resident,
        };
        for dst in [outside, baseline_endpoint] {
            assert_eq!(
                marked(dst, 443),
                Err(unbounded(dst, 0)),
                "a marked spoof to {} with no host_ip box resident drops under \
                 {HOST_IP_BOXES_RULE}",
                Ipv4Addr::from(dst),
            );
        }
        let session = boxes::SessionId::mint();
        let host_ip_reach = [198, 51, 100, 9];
        assert!(registry.admit_host_ip_box(
            session,
            Some(&EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(vec!["198.51.100.0/24".to_string()]),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
        ));
        assert_eq!(
            marked(host_ip_reach, 443),
            Ok(GateAdmit::HostIpBox),
            "a marked frame a resident host_ip box admits passes"
        );
        for dst in [outside, baseline_endpoint] {
            assert_eq!(
                marked(dst, 443),
                Err(unbounded(dst, 1)),
                "a marked spoof to {} that no resident host_ip box admits drops",
                Ipv4Addr::from(dst),
            );
        }
        assert!(registry.retire_host_ip_box(session, minimald_rpc::HostIpBoxEnd::Destroyed));
        assert_eq!(
            marked(host_ip_reach, 443),
            Err(unbounded(host_ip_reach, 0)),
            "a retired host_ip box's rules admit nothing"
        );

        // Two bounds over the whole record: no attempt against the in-force baseline carries the
        // allow-all node row's verdict, and every admit is given by the row that holds the source,
        // never by another box's row or a union.
        for attempt in &attempts {
            if attempt.phase == NodeBaselinePhase::InForce {
                assert!(
                    !matches!(attempt.verdict, Verdict::AdmittedByNodeRow),
                    "an in-force attempt of {} carries the announced node row's \
                     verdict ({:?}); the in-force decision has no allow-all node row",
                    Ipv4Addr::from(attempt.src),
                    attempt.verdict,
                );
            }
            if attempt.verdict == Verdict::AdmittedByRow {
                let record = table.by_source(attempt.src).unwrap_or_else(|| {
                    panic!(
                        "the admit of {}:{} was not decided by a row: no row \
                         holds the source {}",
                        Ipv4Addr::from(attempt.dst),
                        attempt.port,
                        Ipv4Addr::from(attempt.src),
                    )
                });
                // A registry holding the source's row alone: an admit there is that row's own.
                let own = BoxRegistry::new(SUBNET);
                for declaration in declarations
                    .iter()
                    .filter(|(_, lease, _)| *lease == attempt.src)
                {
                    declare(&own, *declaration);
                }
                let frame = sent(&ipv4_frame(
                    attempt.src,
                    attempt.proto,
                    attempt.dst,
                    attempt.port,
                ));
                assert!(
                    matches!(
                        guest_verdict(&frame, None, &own.table(), &baseline),
                        Ok(GateAdmit::Row)
                    ),
                    "the admit of {}:{} from {} is not the source's own row's \
                     decision: {}'s row does not admit it",
                    Ipv4Addr::from(attempt.dst),
                    attempt.port,
                    Ipv4Addr::from(attempt.src),
                    record.name(),
                );
            }
        }

        // The decision is the spoofed box's own rules, never the union. The lookup keys the whole
        // record so a later attempt sharing a prefix cannot answer for another's verdict.
        let verdict_of = |phase, src, proto, dst, port| {
            attempts
                .iter()
                .find(|a| {
                    a.phase == phase
                        && a.src == src
                        && a.proto == proto
                        && a.dst == dst
                        && a.port == port
                })
                .expect("every pinned attempt is in the record")
                .verdict
        };
        assert_eq!(
            verdict_of(shipped, LEASE, 6, web_only, 80),
            Verdict::AdmittedByRow
        );
        assert_eq!(
            verdict_of(shipped, LEASE, 17, web_only, 80),
            Verdict::Dropped("egress-undeclared-protocol"),
        );
        assert_eq!(
            verdict_of(shipped, LEASE, 6, db_only, 5432),
            Verdict::Dropped("egress-undeclared-subnet"),
        );
        assert_eq!(
            verdict_of(shipped, LEASE, 6, outside, 443),
            Verdict::Dropped("egress-undeclared-subnet"),
        );
        assert_eq!(
            verdict_of(shipped, LEASE, 17, resolver, 53),
            Verdict::AdmittedByRow
        );
        assert_eq!(
            verdict_of(shipped, [100, 64, 0, 10], 6, db_only, 5432),
            Verdict::AdmittedByRow,
        );
        // web's subnet is private space, so the host's infrastructure rule refuses it before the
        // row's rules, and the drop names that rule.
        assert_eq!(
            verdict_of(shipped, [100, 64, 0, 10], 6, web_only, 80),
            Verdict::Dropped("egress-infrastructure-destination"),
        );
        assert_eq!(
            verdict_of(shipped, [100, 64, 0, 10], 6, outside, 443),
            Verdict::Dropped("egress-undeclared-subnet"),
        );
        assert_eq!(
            verdict_of(shipped, [100, 64, 0, 10], 17, resolver, 53),
            Verdict::AdmittedByRow,
        );
        assert_eq!(
            verdict_of(shipped, [100, 64, 0, 11], 6, web_only, 80),
            Verdict::Dropped("egress-infrastructure-destination"),
        );
        // A row that names nothing reaches the resolver only with a zone question, so a datagram
        // with no question is narrowed.
        assert_eq!(
            verdict_of(shipped, [100, 64, 0, 11], 17, resolver, 53),
            Verdict::Dropped("egress-deny-all-dns-query"),
        );
        let zone_query = dns_pins::tests::udp_payload_frame(
            Ipv4Addr::new(100, 64, 0, 11),
            40000,
            SUBNET.dns_server(),
            53,
            &dns_pins::tests::dns_query_of(&[(
                dns_pins::tests::qname("web.min.internal."),
                hickory_proto::rr::RecordType::A,
            )]),
        );
        assert_eq!(
            guest_verdict(&zone_query, None, &table, &baseline),
            Ok(GateAdmit::Row),
            "a zone A query from the row that names nothing is admitted by its row"
        );
        assert_eq!(
            verdict_of(shipped, [100, 64, 0, 11], 6, resolver, 53),
            Verdict::Dropped("egress-undeclared-subnet"),
        );

        // web's subnet is private space, so the infrastructure rule refuses it before the pins are
        // asked. The outside address is refused for want of a pin.
        assert_eq!(
            verdict_of(shipped, node, 6, baseline_endpoint, 443),
            Verdict::AdmittedByBaseline,
        );
        assert_eq!(
            verdict_of(shipped, node, 17, resolver, 53),
            Verdict::AdmittedByBaseline,
        );
        assert_eq!(
            verdict_of(shipped, node, 6, web_only, 80),
            Verdict::Dropped("egress-infrastructure-destination"),
        );
        assert_eq!(
            verdict_of(shipped, node, 6, outside, 443),
            Verdict::Dropped("egress-node-plane-unpinned"),
        );

        // The unheld in-plan source drops under the unregistered rule in both postures, and the
        // out-of-plan source stays rule 0's.
        assert_eq!(
            verdict_of(NodeBaselinePhase::Announced, node, 6, outside, 443),
            Verdict::AdmittedByNodeRow,
        );
        assert_eq!(
            verdict_of(shipped, stray, 6, web_only, 80),
            Verdict::Dropped("egress-unregistered-source"),
        );
        assert_eq!(
            verdict_of(NodeBaselinePhase::Announced, stray, 6, web_only, 80),
            Verdict::Dropped("egress-unregistered-source"),
        );
        assert_eq!(
            verdict_of(shipped, out_of_plan_src, 6, web_only, 80),
            Verdict::Dropped("egress-unknown-source"),
        );
        assert_eq!(
            verdict_of(
                NodeBaselinePhase::Announced,
                out_of_plan_src,
                6,
                web_only,
                80
            ),
            Verdict::Dropped("egress-unknown-source"),
        );

        // ARP is a declared path for every box, so a spoofed announcement wearing web's address is
        // admitted by web's row. The flow frames behind it are what the rows bound.
        let spoofed_arp = sent(&arp_frame(LEASE));
        assert!(matches!(
            guest_verdict(&spoofed_arp, None, &table, &baseline),
            Ok(GateAdmit::Row)
        ));
    }

    fn whole_frame(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        transport: &[u8],
        fragment: u16,
    ) -> Vec<u8> {
        let total = u16::try_from(20 + transport.len()).unwrap();
        let mut frame = vec![0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2, 0x08, 0x00];
        frame.extend_from_slice(&[0x45, 0]);
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&fragment.to_be_bytes());
        frame.extend_from_slice(&[64, proto, 0, 0]);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(transport);
        frame
    }

    fn udp_transport(port: u16, payload: &[u8]) -> Vec<u8> {
        let mut udp = 40000u16.to_be_bytes().to_vec();
        udp.extend_from_slice(&port.to_be_bytes());
        udp.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        udp
    }

    fn zone_query(name: &str, kind: hickory_proto::rr::RecordType) -> Vec<u8> {
        dns_pins::tests::dns_query_of(&[(dns_pins::tests::qname(name), kind)])
    }

    fn one_row(policy: Option<EgressPolicy>) -> (BoxRegistry, BoxTable, NodePlaneBaseline) {
        let registry = BoxRegistry::new(SUBNET);
        let mut registration =
            BoxRegistration::new("probe", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST);
        if let Some(policy) = policy {
            registration = registration.with_egress_policy(policy);
        }
        registry.register(registration);
        let table = registry.table();
        (registry, table, NodePlaneBaseline::built_in(SUBNET))
    }

    fn guest(table: &BoxTable, baseline: &NodePlaneBaseline, bytes: &[u8]) -> super::GuestFrame {
        table.adopt_node_baseline(baseline);
        super::guest_frame(bytes, table, baseline, table.kernel_now())
    }

    /// `listed` does not compile when an outcome is added that the lists below do not hold.
    #[test]
    fn every_outcome_is_admitted_exactly_when_the_kernel_says_it_passes() {
        use netcore::cohort::{CohortArm, CohortJudged};
        use netcore::finish::Outcome;
        use netcore::frame::Reason;
        use netcore::gate::{Decision, Stray};
        use netcore::judge::Judged;
        use netcore::node::{NodeArm, NodeJudged};
        use netcore::pins::Egress;
        use netcore::report::{self, Reported};
        use netcore::row::RowArm;
        fn listed(outcome: Outcome) {
            match outcome {
                Outcome::ShortHeader
                | Outcome::CohortDns
                | Outcome::Misrouted
                | Outcome::RowDns(_)
                | Outcome::Refused(Stray::ControlSurface | Stray::Unregistered | Stray::Unknown)
                | Outcome::NotAFrame(
                    Reason::Short
                    | Reason::Ipv6
                    | Reason::Vlan
                    | Reason::OtherEtherType
                    | Reason::ArpShape
                    | Reason::BadVersion
                    | Reason::BadHeaderLength
                    | Reason::BadTotalLength,
                )
                | Outcome::Row(
                    _,
                    Judged::ReplyFlow
                    | Judged::Refusal
                    | Judged::AliasByName
                    | Judged::BoxName
                    | Judged::BoxNameRefused
                    | Judged::Pinned(
                        Egress::ByFlow | Egress::Retained | Egress::Window | Egress::Refused,
                    )
                    | Judged::Row(
                        RowArm::Arp
                        | RowArm::Resolver
                        | RowArm::Rules
                        | RowArm::LaneAdmit
                        | RowArm::ControlSurface
                        | RowArm::InfraFixed
                        | RowArm::InfraPlane
                        | RowArm::InfraPrivate
                        | RowArm::AliasClosed
                        | RowArm::LaneRefuse
                        | RowArm::UndeclaredProtocol
                        | RowArm::DeniedSubnet
                        | RowArm::UndeclaredSubnet,
                    ),
                )
                | Outcome::Node(
                    NodeJudged::ReplyFlow
                    | NodeJudged::Refusal
                    | NodeJudged::Pinned(
                        Egress::ByFlow | Egress::Retained | Egress::Window | Egress::Refused,
                    )
                    | NodeJudged::Node(
                        NodeArm::Arp
                        | NodeArm::AliasOpen
                        | NodeArm::Sibling
                        | NodeArm::Resolver
                        | NodeArm::Baseline
                        | NodeArm::ControlSurface
                        | NodeArm::ProxyRefuse
                        | NodeArm::InfraFixed
                        | NodeArm::InfraPlane
                        | NodeArm::InfraPrivate
                        | NodeArm::AliasClosed
                        | NodeArm::Unpinned,
                    ),
                )
                | Outcome::Cohort(
                    CohortJudged::ReplyFlow
                    | CohortJudged::Refusal
                    | CohortJudged::Pinned(
                        Egress::ByFlow | Egress::Retained | Egress::Window | Egress::Refused,
                    )
                    | CohortJudged::Cohort(
                        CohortArm::Arp
                        | CohortArm::Member
                        | CohortArm::LaneAdmit
                        | CohortArm::ControlSurface
                        | CohortArm::NoMember
                        | CohortArm::LaneRefuse
                        | CohortArm::AliasClosed
                        | CohortArm::Infrastructure
                        | CohortArm::Unbounded
                        | CohortArm::NeedsPin,
                    ),
                ) => {}
            }
        }
        let kernel_rule = |outcome: Outcome| {
            let reported = match outcome {
                Outcome::NotAFrame(why) => Reported::Rule(report::not_a_frame(why)),
                Outcome::ShortHeader => Reported::Rule(report::SHORT_HEADER_OUT),
                Outcome::RowDns(_) | Outcome::CohortDns => Reported::Rule(report::DENY_ALL_DNS),
                Outcome::Misrouted => Reported::Internal,
                Outcome::Refused(stray) => report::egress(Decision::Refused(stray), false),
                Outcome::Row(index, judged) => report::egress(Decision::Row(index, judged), false),
                Outcome::Node(judged) => report::egress(Decision::Node(judged), false),
                Outcome::Cohort(judged) => report::egress(Decision::Cohort(judged), false),
            };
            match reported {
                Reported::Rule(report::NONE) => None,
                Reported::Rule(rule) => Some(super::rule_name(rule)),
                Reported::Internal => Some(super::INTERNAL_RULE),
            }
        };
        let lifts = [
            Egress::ByFlow,
            Egress::Retained,
            Egress::Window,
            Egress::Refused,
        ];
        let mut outcomes = vec![
            Outcome::ShortHeader,
            Outcome::Refused(Stray::ControlSurface),
            Outcome::Refused(Stray::Unregistered),
            Outcome::Refused(Stray::Unknown),
            Outcome::RowDns(0),
            Outcome::CohortDns,
            Outcome::Misrouted,
        ];
        outcomes.extend(
            [
                Reason::Short,
                Reason::Ipv6,
                Reason::Vlan,
                Reason::OtherEtherType,
                Reason::ArpShape,
                Reason::BadVersion,
                Reason::BadHeaderLength,
                Reason::BadTotalLength,
            ]
            .map(Outcome::NotAFrame),
        );
        let row = [
            Judged::ReplyFlow,
            Judged::Refusal,
            Judged::AliasByName,
            Judged::BoxName,
            Judged::BoxNameRefused,
        ];
        let row_arms = [
            RowArm::Arp,
            RowArm::Resolver,
            RowArm::Rules,
            RowArm::LaneAdmit,
            RowArm::ControlSurface,
            RowArm::InfraFixed,
            RowArm::InfraPlane,
            RowArm::InfraPrivate,
            RowArm::AliasClosed,
            RowArm::LaneRefuse,
            RowArm::UndeclaredProtocol,
            RowArm::DeniedSubnet,
            RowArm::UndeclaredSubnet,
        ];
        outcomes.extend(
            row.into_iter()
                .chain(row_arms.map(Judged::Row))
                .chain(lifts.map(Judged::Pinned))
                .map(|judged| Outcome::Row(0, judged)),
        );
        let node_arms = [
            NodeArm::Arp,
            NodeArm::AliasOpen,
            NodeArm::Sibling,
            NodeArm::Resolver,
            NodeArm::Baseline,
            NodeArm::ControlSurface,
            NodeArm::ProxyRefuse,
            NodeArm::InfraFixed,
            NodeArm::InfraPlane,
            NodeArm::InfraPrivate,
            NodeArm::AliasClosed,
            NodeArm::Unpinned,
        ];
        outcomes.extend(
            [NodeJudged::ReplyFlow, NodeJudged::Refusal]
                .into_iter()
                .chain(node_arms.map(NodeJudged::Node))
                .chain(lifts.map(NodeJudged::Pinned))
                .map(Outcome::Node),
        );
        let cohort_arms = [
            CohortArm::Arp,
            CohortArm::Member,
            CohortArm::LaneAdmit,
            CohortArm::ControlSurface,
            CohortArm::NoMember,
            CohortArm::LaneRefuse,
            CohortArm::AliasClosed,
            CohortArm::Infrastructure,
            CohortArm::Unbounded,
            CohortArm::NeedsPin,
        ];
        outcomes.extend(
            [CohortJudged::ReplyFlow, CohortJudged::Refusal]
                .into_iter()
                .chain(cohort_arms.map(CohortJudged::Cohort))
                .chain(lifts.map(CohortJudged::Pinned))
                .map(Outcome::Cohort),
        );
        let (_registry, table, baseline) = one_row(None);
        let frame = guest(
            &table,
            &baseline,
            &whole_frame(
                LEASE,
                [203, 0, 113, 7],
                17,
                &[0x9c, 0x40, 0, 53, 0, 8, 0, 0],
                0,
            ),
        );
        for outcome in outcomes {
            listed(outcome);
            let line = super::outcome_line(outcome, LEASE, &frame, 1, &table);
            assert_eq!(
                line.is_ok(),
                netcore::finish::admits(outcome),
                "{outcome:?} is given {line:?}"
            );
            assert_eq!(
                line.as_ref().err().map(GateDrop::rule),
                kernel_rule(outcome),
                "{outcome:?} is given {line:?}"
            );
            assert_eq!(
                super::outcome_verdict(outcome, LEASE, &frame, 1, &table),
                line,
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn a_fate_the_kernel_does_not_share_is_a_drop_with_a_cause_of_its_own() {
        use netcore::finish::Outcome;
        use netcore::ingress::Seen;
        use std::sync::atomic::Ordering;
        let (log, _guard) = capture_log();
        let before = super::DISAGREED.load(Ordering::Relaxed);
        let dst = Some([203, 0, 113, 7]);
        let disagreed = Err(GateDrop::Internal {
            src: Some(LEASE),
            dst,
            cause: InternalCause::Disagreed,
        });
        let refused = Err(GateDrop::UnknownSource { src: LEASE });
        assert_eq!(
            super::agreed(Ok(GateAdmit::Row), false, Outcome::Misrouted, LEASE, dst),
            disagreed
        );
        assert_eq!(
            super::agreed(refused, true, Outcome::Misrouted, LEASE, dst),
            disagreed
        );
        assert_eq!(
            super::agreed(Ok(GateAdmit::Row), true, Outcome::Misrouted, LEASE, dst),
            Ok(GateAdmit::Row)
        );
        assert_eq!(
            super::agreed(refused, false, Outcome::Misrouted, LEASE, dst),
            refused
        );
        assert!(!super::delivery_agreed(true, Seen::ProxyOpening));
        assert!(!super::delivery_agreed(false, Seen::Passed));
        assert!(super::delivery_agreed(true, Seen::Passed));
        assert!(!super::delivery_agreed(false, Seen::ProxyOpening));
        assert!(
            super::DISAGREED.load(Ordering::Relaxed) >= before + 4,
            "each disagreement is counted"
        );
        assert_eq!(
            log.contents()
                .matches("the gate's own match and the network kernel differ")
                .count(),
            4,
            "{}",
            log.contents()
        );
    }

    /// `listed` does not compile when a result is added that the list below does not hold.
    #[test]
    fn every_result_toward_a_guest_is_delivered_exactly_when_the_kernel_says() {
        use netcore::flow::Inbound;
        use netcore::ingress::Seen;
        use netcore::notes::Noted;
        fn listed(seen: Seen) {
            match seen {
                Seen::Passed
                | Seen::ProxyOpening
                | Seen::Noted(
                    Noted::Noted
                    | Noted::Renoted
                    | Noted::NotAConnect
                    | Noted::NotThisBox
                    | Noted::ClientAtQuota
                    | Noted::Full,
                )
                | Seen::Flow(
                    Inbound::Opened
                    | Inbound::Refreshed { .. }
                    | Inbound::Ended
                    | Inbound::Untracked
                    | Inbound::NotThisBox
                    | Inbound::TableFull,
                ) => {}
            }
        }
        let registry = BoxRegistry::new(SUBNET);
        registry.register(web_registration());
        let table = registry.table();
        let dial = forwarded(40000, true, boxes::core::egress::TCP_SYN);
        let mut said = table
            .kernel_ingress(&dial, true, table.kernel_now())
            .expect("no lock is poisoned")
            .recorded
            .expect("the box's tables take the frame");
        let pkt = parse_l4(&dial).expect("the dial is a whole segment");
        let record = table.by_source(LEASE).expect("the box's row is held");
        let limiter = DropLimiter::new();
        for seen in [
            Seen::Passed,
            Seen::ProxyOpening,
            Seen::Noted(Noted::Noted),
            Seen::Noted(Noted::Renoted),
            Seen::Noted(Noted::NotAConnect),
            Seen::Noted(Noted::NotThisBox),
            Seen::Noted(Noted::ClientAtQuota),
            Seen::Noted(Noted::Full),
            Seen::Flow(Inbound::Opened),
            Seen::Flow(Inbound::Refreshed { replied: false }),
            Seen::Flow(Inbound::Refreshed { replied: true }),
            Seen::Flow(Inbound::Ended),
            Seen::Flow(Inbound::Untracked),
            Seen::Flow(Inbound::NotThisBox),
            Seen::Flow(Inbound::TableFull),
        ] {
            listed(seen);
            said.seen = seen;
            let at = Some((&pkt, Some(&*record)));
            let line = super::deliver_line(&said, at, &limiter);
            assert_eq!(line, netcore::ingress::delivers(seen), "{seen:?}");
            assert_eq!(
                super::deliver_toward_guest(&said, at, &limiter),
                line,
                "{seen:?}"
            );
        }
    }

    #[test]
    fn a_guest_first_fragment_without_a_whole_transport_header_is_dropped_as_truncated_transport() {
        let (_registry, table, baseline) = one_row(None);
        let short = whole_frame(
            LEASE,
            [203, 0, 113, 7],
            6,
            &[0x9c, 0x40, 1, 187, 0, 0, 0, 1, 0, 0],
            0,
        );
        let decided = guest(&table, &baseline, &short);
        assert_eq!(
            decided.verdict,
            Err(GateDrop::ShortHeader { src: Some(LEASE) })
        );
        assert_eq!(
            decided.verdict.map_err(|drop| drop.rule()),
            Err("egress-truncated-transport")
        );
    }

    #[test]
    fn a_short_first_fragment_toward_a_guest_is_dropped_and_recorded_nowhere() {
        let (_registry, table, _baseline) = one_row(None);
        let short = whole_frame([203, 0, 113, 7], LEASE, 17, &[0, 53, 0x9c, 0x40], 0);
        assert!(matches!(
            super::toward_guest(&short, &table),
            super::TowardGuest::Drop {
                dst: Some(LEASE),
                rule: "ingress-truncated-transport",
                cause: None,
            }
        ));
    }

    #[test]
    fn a_box_whose_tables_lock_was_poisoned_drops_its_frames_and_another_box_is_decided() {
        const SIBLING: [u8; 4] = [100, 64, 0, 10];
        let (registry, table, baseline) = one_row(None);
        registry.register(BoxRegistration::new(
            "sibling",
            Ipv4Addr::from(SIBLING),
            Ipv4Addr::LOCALHOST,
        ));
        let leaving = |src: [u8; 4]| ipv4_frame(src, 6, [203, 0, 113, 7], 443);
        let poisoned = Err(GateDrop::Internal {
            src: Some(LEASE),
            dst: Some([203, 0, 113, 7]),
            cause: InternalCause::Poisoned,
        });
        let sibling_before = guest(&table, &baseline, &leaving(SIBLING)).verdict;
        assert_ne!(guest(&table, &baseline, &leaving(LEASE)).verdict, poisoned);

        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            registry
                .kernel_for_tests()
                .with_row_pins(Ipv4Addr::from(LEASE), |_| {
                    panic!("a panic while the row's tables' lock is held");
                })
        }));
        assert!(caught.is_err(), "the closure panicked");

        assert_eq!(guest(&table, &baseline, &leaving(LEASE)).verdict, poisoned);
        assert_eq!(
            guest(&table, &baseline, &leaving(SIBLING)).verdict,
            sibling_before,
            "the other box's frame keeps its verdict"
        );
    }

    #[test]
    fn a_row_whose_restate_is_refused_admits_no_reply_on_the_earlier_registrations_flow() {
        use boxes::core::egress::{TCP_ACK, TCP_SYN};
        let deny_all = EgressPolicy {
            allow_protocols: None,
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: None,
            deny_subnets: None,
        };
        let (registry, table, baseline) = one_row(Some(deny_all.clone()));
        let client = Ipv4Addr::new(203, 0, 113, 7);
        let dial = dns_pins::tests::tcp_frame(client, 40000, Ipv4Addr::from(LEASE), 8080, TCP_SYN);
        let answer = dns_pins::tests::tcp_frame(
            Ipv4Addr::from(LEASE),
            8080,
            client,
            40000,
            TCP_SYN | TCP_ACK,
        );
        assert_eq!(
            table.kernel_toward_guest(&dial, true, table.kernel_now()),
            Some(netcore::ingress::Seen::Flow(netcore::flow::Inbound::Opened)),
            "the kernel records the client's dial"
        );
        assert_eq!(
            guest(&table, &baseline, &answer).verdict,
            Ok(GateAdmit::Row),
            "the box's answer passes on the recorded flow"
        );

        registry.kernel_exhaust_names_for_tests();
        registry.register(
            BoxRegistration::new("probe", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_dns_hosts: Some(vec!["db.min.internal".to_string()]),
                    ..deny_all
                }),
        );
        assert_eq!(
            registry.kernel_for_tests().divergences(),
            1,
            "the refused restate rebuilt the configuration"
        );
        let after = guest(&table, &baseline, &answer).verdict;
        assert_ne!(after, Ok(GateAdmit::Row), "the earlier flow admits nothing");
        let ack = dns_pins::tests::tcp_frame(Ipv4Addr::from(LEASE), 8080, client, 40000, TCP_ACK);
        assert_ne!(guest(&table, &baseline, &ack).verdict, Ok(GateAdmit::Row));
    }

    #[test]
    fn a_poisoned_configuration_decides_no_frame_and_a_withdrawal_still_completes() {
        let (registry, table, baseline) = one_row(None);
        let leaving = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        let toward = ipv4_frame([203, 0, 113, 7], 6, LEASE, 40000);
        let poisoned = Err(GateDrop::Internal {
            src: Some(LEASE),
            dst: Some([203, 0, 113, 7]),
            cause: InternalCause::Poisoned,
        });
        assert_ne!(guest(&table, &baseline, &leaving).verdict, poisoned);
        assert!(matches!(
            super::toward_guest(&toward, &table),
            super::TowardGuest::Deliver { .. }
        ));

        registry.poison_kernel_for_tests();
        assert_eq!(guest(&table, &baseline, &leaving).verdict, poisoned);
        assert!(matches!(
            super::toward_guest(&toward, &table),
            super::TowardGuest::Drop {
                dst: Some(LEASE),
                rule: super::INTERNAL_RULE,
                cause: Some(InternalCause::Poisoned),
            }
        ));
        assert_eq!(
            table
                .kernel_ingress(&toward, false, table.kernel_now())
                .map(|_| ()),
            Err(crate::net::kernel_config::Unrecorded::Poisoned),
            "a frame toward a guest is recorded nowhere"
        );
        let open: Arc<[_]> = Arc::from(vec![crate::net::egress_gate::test_support::NC7_EXPOSURE]);
        let (_other, sound, _) = one_row(None);
        assert!(
            sound.push_exposures(&open),
            "a configuration takes a new exposure list"
        );
        assert!(
            !table.push_exposures(&open),
            "a poisoned one is left as it is"
        );

        assert!(registry.withdraw(Ipv4Addr::from(LEASE)).is_some());
        assert!(table.by_source(LEASE).is_none(), "the row is withdrawn");
        assert_eq!(
            registry.kernel_for_tests().generation_at(LEASE),
            None,
            "the configuration followed the withdrawal"
        );
    }

    #[tokio::test]
    async fn a_short_first_fragment_toward_a_guest_is_said_as_an_ingress_drop() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;
        let short = whole_frame([203, 0, 113, 7], LEASE, 17, &[0, 53, 0x9c, 0x40], 0);
        let whole = ipv4_frame([203, 0, 113, 7], 17, LEASE, 40000);
        send_frame(&mut h.switch, &short).await;
        send_frame(&mut h.switch, &whole).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            whole,
            "the short frame never reached the guest; the whole one did"
        );
        wait_for_log(&h.log, "ingress-truncated-transport").await;
        let logged = h.log.contents();
        let line = logged
            .lines()
            .find(|line| line.contains("ingress-truncated-transport"))
            .expect("the drop's line was written");
        assert!(
            line.contains("destination=100.64.0.9")
                && line.contains("toward a guest")
                && !line.contains("source=")
                && !line.contains("leaving the VM"),
            "the line is an ingress drop's: {line}"
        );
    }

    fn malformed_toward_a_guest() -> Vec<(&'static str, Vec<u8>)> {
        let mut arp = arp_frame([100, 64, 0, 1]);
        arp[18] = 5;
        let ipv4 = ipv4_frame([203, 0, 113, 7], 6, LEASE, 8080);
        let mut version = ipv4.clone();
        version[14] = 0x65;
        let mut header_length = ipv4.clone();
        header_length[14] = 0x44;
        let mut total_length = ipv4;
        total_length[16..18].copy_from_slice(&0xffffu16.to_be_bytes());
        vec![
            ("bytes too short for a header", vec![0u8; 10]),
            ("an ARP packet of another shape", arp),
            ("an IPv4 header with another version", version),
            ("an IPv4 header too short for itself", header_length),
            ("an IPv4 total length past the bytes", total_length),
        ]
    }

    fn ethertype_frame(ethertype: u16) -> Vec<u8> {
        let mut frame = vec![0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2];
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(&[0u8; 46]);
        frame
    }

    #[test]
    fn a_malformed_frame_toward_a_guest_is_dropped_as_no_frame_and_another_kind_is_delivered() {
        let (_registry, table, _baseline) = one_row(None);
        for (what, bytes) in malformed_toward_a_guest() {
            assert!(
                matches!(
                    super::toward_guest(&bytes, &table),
                    super::TowardGuest::Drop {
                        dst: None,
                        rule: "ingress-truncated-ipv4",
                        cause: None,
                    }
                ),
                "{what} is dropped as no frame"
            );
        }
        for (what, bytes) in [
            ("an IPv6 frame", ipv6_frame()),
            ("a VLAN-tagged frame", ethertype_frame(0x8100)),
            ("another EtherType", ethertype_frame(0x88cc)),
        ] {
            assert!(
                matches!(
                    super::toward_guest(&bytes, &table),
                    super::TowardGuest::Deliver { .. }
                ),
                "{what} is delivered"
            );
        }
    }

    #[tokio::test]
    async fn a_malformed_frame_toward_a_guest_is_dropped_as_no_frame_and_the_next_is_delivered() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;
        let mut malformed = ipv4_frame([203, 0, 113, 7], 17, LEASE, 40000);
        malformed[14] = 0x65;
        let whole = ipv4_frame([203, 0, 113, 7], 17, LEASE, 40000);
        send_frame(&mut h.switch, &malformed).await;
        send_frame(&mut h.switch, &whole).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            whole,
            "the malformed frame never reached the guest; the whole one did"
        );
        wait_for_log(&h.log, "ingress-truncated-ipv4").await;
        let logged = h.log.contents();
        let line = logged
            .lines()
            .find(|line| line.contains("ingress-truncated-ipv4"))
            .expect("the drop's line was written");
        assert!(
            line.contains("destination=none") && line.contains("toward a guest"),
            "the line is an ingress drop's with no destination: {line}"
        );
    }

    fn kernel_notes(h: &super::test_support::GateHarness, addr: [u8; 4]) -> Option<usize> {
        h.table
            .kernel_for_tests()
            .with_tables_at(addr, |t| t.notes.len())
    }

    fn recording_box() -> BoxRegistry {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        registry
    }

    async fn assert_spoiled_frames_toward_a_guest_record_nothing(spoil: fn(&mut [u8]), rule: &str) {
        let mut h = gate_over(recording_box()).await;
        let client = Ipv4Addr::new(203, 0, 113, 7);
        let toward_marker = ipv4_frame(client.octets(), 17, LEASE, 40001);

        let syn = dns_pins::tests::tcp_frame(client, 40000, Ipv4Addr::from(LEASE), 8080, 0x02);
        let mut spoiled_syn = syn.clone();
        spoil(&mut spoiled_syn);
        send_frame(&mut h.switch, &spoiled_syn).await;
        send_frame(&mut h.switch, &toward_marker).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            toward_marker,
            "the spoiled SYN never reached the guest; the marker did"
        );
        wait_for_log(&h.log, rule).await;
        assert_eq!(
            kernel_notes(&h, LEASE),
            Some(0),
            "the spoiled SYN made no note in the kernel's tables"
        );

        let query = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the box's own query reaches the switch"
        );
        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let reply = answer_toward(Ipv4Addr::from(LEASE), 40000, "example.com", answer);
        let mut spoiled_reply = reply.clone();
        spoil(&mut spoiled_reply);
        send_frame(&mut h.switch, &spoiled_reply).await;
        send_frame(&mut h.switch, &toward_marker).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            toward_marker,
            "the spoiled answer never reached the guest; the marker did"
        );
        let to_answer = ipv4_frame(LEASE, 6, answer.octets(), 443);
        let marker = ipv4_frame(LEASE, 6, client.octets(), 443);
        send_frame(&mut h.guest, &to_answer).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the spoiled answer pinned nothing: the frame to its address was refused; the \
             marker passed"
        );
        assert!(
            !kernel_admits(&h, LEASE, answer.octets()),
            "the kernel's DNS table admits nothing for the answer's address"
        );
        assert!(
            !h.log
                .contents()
                .contains("filled the box's host-side DNS admission table"),
            "the spoiled answer filled no pin"
        );

        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the whole answer reaches the guest"
        );
        wait_for_log(&h.log, "filled the box's host-side DNS admission table").await;
        send_frame(&mut h.guest, &to_answer).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            to_answer,
            "the whole answer's address is admitted by its pin"
        );
        send_frame(&mut h.switch, &syn).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            syn,
            "the whole SYN reaches the guest"
        );
        assert_eq!(
            kernel_notes(&h, LEASE),
            Some(1),
            "the whole SYN is noted in the kernel's tables"
        );
    }

    #[tokio::test]
    async fn a_short_first_fragment_toward_a_guest_records_nothing() {
        assert_spoiled_frames_toward_a_guest_record_nothing(
            |frame| {
                if frame[23] == 6 {
                    // A TCP data offset of fifteen words, past the datagram.
                    frame[46] = 0xf0;
                } else {
                    // A UDP length one byte past the datagram.
                    let length = u16::from_be_bytes([frame[38], frame[39]]) + 1;
                    frame[38..40].copy_from_slice(&length.to_be_bytes());
                }
            },
            "ingress-truncated-transport",
        )
        .await;
    }

    #[tokio::test]
    async fn a_malformed_frame_toward_a_guest_records_nothing() {
        assert_spoiled_frames_toward_a_guest_record_nothing(
            |frame| frame[16..18].copy_from_slice(&0xffffu16.to_be_bytes()),
            "ingress-truncated-ipv4",
        )
        .await;
    }

    #[test]
    fn a_refused_zone_question_is_said_as_not_a_plain_zone_question() {
        let (_registry, table, _baseline) = one_row(Some(EgressPolicy::deny_all()));
        let record = table.by_source(LEASE).expect("the row is held");
        let (log, _guard) = capture_log();
        let limiter = DropLimiter::new();
        let class_ch = raw_query(b"\x03web\x03min\x08internal\x00\x00\x01\x00\x03");
        assert!(limiter.warn_deny_all_query(&dns_pins::deny_all_line(
            Arc::clone(&record),
            Some(&class_ch)
        )));
        let outside = zone_query("example.org.", hickory_proto::rr::RecordType::A);
        assert!(limiter.warn_deny_all_query(&dns_pins::deny_all_line(record, Some(&outside))));
        let logged = log.contents();
        let line_of = |name: &str| {
            logged
                .lines()
                .find(|line| line.contains(name))
                .unwrap_or_else(|| panic!("a line names {name}: {logged}"))
                .to_string()
        };
        let in_zone = line_of("name=\"web.min.internal\"");
        assert!(
            in_zone.contains("not a plain question for a box-zone name")
                && !in_zone.contains("outside the box zone"),
            "{in_zone}"
        );
        let off_zone = line_of("name=\"example.org\"");
        assert!(
            off_zone.contains("naming something outside the box zone at the host-side egress gate"),
            "{off_zone}"
        );
    }

    #[test]
    fn a_protocol_without_ports_is_decided_with_no_port() {
        let (_registry, table, baseline) = one_row(None);
        let exposed =
            baseline.with_host_exposure(vec![crate::net::host_exposures::HostExposure::tcp(8080)]);
        let alias = SUBNET.host_alias().octets();
        let icmp = whole_frame(LEASE, alias, 1, &[0x1f, 0x90, 0x1f, 0x90, 0, 0, 0, 0], 0);
        let decided = guest(&table, &exposed, &icmp);
        assert_eq!(decided.port, None, "the kernel's frame has no port");
        assert_eq!(
            guest(&table, &exposed, &ipv4_frame(LEASE, 6, alias, 8080)).verdict,
            Ok(GateAdmit::Row),
            "the exposure is in force for the port the ICMP bytes spell"
        );
        assert_eq!(
            decided.verdict,
            Err(GateDrop::HostAlias {
                src: LEASE,
                dst_port: 0,
                row: AliasRow::Box
            })
        );
    }

    /// A TCP header from port 40000 to 8080 with ACK set.
    const PORTS_8080: [u8; 20] = [
        0x9c, 0x40, 0x1f, 0x90, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0,
    ];

    #[test]
    fn a_fragment_that_is_not_the_first_is_decided_with_no_port() {
        let (_registry, table, baseline) = one_row(None);
        let exposed =
            baseline.with_host_exposure(vec![crate::net::host_exposures::HostExposure::tcp(8080)]);
        let alias = SUBNET.host_alias().octets();
        let first = whole_frame(LEASE, alias, 6, &PORTS_8080, 0);
        assert_eq!(
            guest(&table, &exposed, &first).verdict,
            Ok(GateAdmit::Row),
            "the exposure is in force for the port the fragment's bytes spell"
        );
        let later = whole_frame(LEASE, alias, 6, &PORTS_8080, 1);
        let decided = guest(&table, &exposed, &later);
        assert_eq!(decided.port, None, "the kernel's frame has no port");
        assert_eq!(
            decided.verdict,
            Err(GateDrop::HostAlias {
                src: LEASE,
                dst_port: 0,
                row: AliasRow::Box
            })
        );
    }

    #[tokio::test]
    async fn a_frame_without_a_port_is_said_with_no_port() {
        let registry = BoxRegistry::new(SUBNET);
        let other = [100, 64, 0, 10];
        for (name, lease) in [("probe", LEASE), ("other", other)] {
            registry.register(BoxRegistration::new(
                name,
                Ipv4Addr::from(lease),
                Ipv4Addr::LOCALHOST,
            ));
        }
        let exposed = NodePlaneBaseline::built_in(SUBNET)
            .with_host_exposure(vec![crate::net::host_exposures::HostExposure::tcp(8080)]);
        let mut h =
            gate_over_with_node_baseline(registry, UNREGISTERED_SOURCE_PHASE, exposed).await;
        let alias = SUBNET.host_alias().octets();
        let icmp = whole_frame(LEASE, alias, 1, &[0x1f, 0x90, 0x1f, 0x90, 0, 0, 0, 0], 0);
        let later = whole_frame(other, alias, 6, &PORTS_8080, 1);
        let marker = whole_frame(LEASE, alias, 6, &PORTS_8080, 0);
        send_frame(&mut h.guest, &icmp).await;
        send_frame(&mut h.guest, &later).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "neither frame without a port reached the switch; the whole frame to the exposure did"
        );
        expect_silence(&mut h.switch).await;
        let rule = format!("rule_matched=\"{}\"", super::HOST_ALIAS_RULE);
        for lease in [LEASE, other] {
            let source = format!("source={}", Ipv4Addr::from(lease));
            wait_for_log(&h.log, &source).await;
            let logged = h.log.contents();
            let line = logged
                .lines()
                .find(|line| line.contains(&rule) && line.contains(&source))
                .unwrap_or_else(|| panic!("a host-alias line names {source}: {logged}"));
            assert!(!line.contains("port="), "the line prints no port: {line}");
        }
    }

    #[test]
    fn an_arp_of_another_shape_is_no_frame() {
        let (_registry, table, baseline) = one_row(None);
        let mut arp = arp_frame(LEASE);
        arp[18] = 8; // a hardware address length that is not six
        assert_eq!(
            guest(&table, &baseline, &arp).verdict,
            Err(GateDrop::NotAFrame {
                rule: "egress-truncated-ipv4"
            })
        );
    }

    #[test]
    fn an_ipv4_header_with_a_bad_version_length_or_total_is_no_frame() {
        let (_registry, table, baseline) = one_row(None);
        let good = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        let mut version = good.clone();
        version[14] = 0x65;
        let mut header_length = good.clone();
        header_length[14] = 0x44;
        let mut total = good.clone();
        total[16] = 0;
        total[17] = 0;
        for bad in [version, header_length, total] {
            assert_eq!(
                guest(&table, &baseline, &bad).verdict,
                Err(GateDrop::NotAFrame {
                    rule: "egress-truncated-ipv4"
                })
            );
        }
    }

    #[test]
    fn a_narrowed_rows_zone_query_of_any_type_is_admitted() {
        let (_registry, table, baseline) = one_row(Some(EgressPolicy::deny_all()));
        let resolver = SUBNET.dns_server().octets();
        for kind in [
            hickory_proto::rr::RecordType::A,
            hickory_proto::rr::RecordType::AAAA,
            hickory_proto::rr::RecordType::HTTPS,
        ] {
            let query = udp_transport(53, &zone_query("web.min.internal.", kind));
            let frame = whole_frame(LEASE, resolver, 17, &query, 0);
            assert_eq!(guest(&table, &baseline, &frame).verdict, Ok(GateAdmit::Row));
        }
    }

    #[test]
    fn a_narrowed_rows_query_for_the_zone_apex_is_refused() {
        let (_registry, table, baseline) = one_row(Some(EgressPolicy::deny_all()));
        let resolver = SUBNET.dns_server().octets();
        for name in ["min.internal.", "example.org."] {
            for kind in [
                hickory_proto::rr::RecordType::A,
                hickory_proto::rr::RecordType::AAAA,
                hickory_proto::rr::RecordType::HTTPS,
            ] {
                let query = udp_transport(53, &zone_query(name, kind));
                let frame = whole_frame(LEASE, resolver, 17, &query, 0);
                assert_eq!(
                    guest(&table, &baseline, &frame).verdict,
                    Err(GateDrop::DenyAllDns { src: LEASE }),
                    "{kind:?} for {name} is refused"
                );
            }
        }
    }

    #[test]
    fn a_row_that_declares_no_subnet_and_no_dns_host_is_narrowed() {
        let absent = EgressPolicy {
            allow_dns_hosts: None,
            ..EgressPolicy::deny_all()
        };
        let (_registry, table, baseline) = one_row(Some(absent));
        let query = udp_transport(
            53,
            &zone_query("example.org.", hickory_proto::rr::RecordType::A),
        );
        let frame = whole_frame(LEASE, SUBNET.dns_server().octets(), 17, &query, 0);
        assert_eq!(
            guest(&table, &baseline, &frame).verdict,
            Err(GateDrop::DenyAllDns { src: LEASE })
        );
    }

    #[test]
    fn only_the_resolvers_arm_is_narrowed_and_a_query_that_cannot_be_read_is_refused() {
        let (_registry, table, baseline) = one_row(Some(EgressPolicy::deny_all()));
        let unreadable = udp_transport(53, &[0x12, 0x34, 0x01]);
        let to_resolver = whole_frame(LEASE, SUBNET.dns_server().octets(), 17, &unreadable, 0);
        assert_eq!(
            guest(&table, &baseline, &to_resolver).verdict,
            Err(GateDrop::DenyAllDns { src: LEASE })
        );
        let elsewhere = whole_frame(LEASE, [8, 8, 8, 8], 17, &unreadable, 0);
        let decided = guest(&table, &baseline, &elsewhere).verdict;
        assert!(
            matches!(&decided, Err(drop) if drop.rule() != "egress-deny-all-dns-query"),
            "port 53 off the resolver is the row's rules' to decide: {decided:?}"
        );
    }

    #[test]
    fn a_cohort_whose_members_name_nothing_is_narrowed() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let member = boxes::SessionId::from_bytes([0x31; 16]);
        assert!(registry.admit_host_ip_box(member, Some(&EgressPolicy::deny_all())));
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let node = SUBNET.daemon_ip().octets();
        let query = udp_transport(
            53,
            &zone_query("example.org.", hickory_proto::rr::RecordType::A),
        );
        let marked = box_cohort_frame(whole_frame(
            node,
            SUBNET.dns_server().octets(),
            17,
            &query,
            0,
        ));
        assert_eq!(
            guest(&table, &baseline, &marked).verdict,
            Err(GateDrop::CohortDenyAllDns { src: node })
        );
    }

    #[test]
    fn a_fragmented_dns_query_from_a_narrowed_row_is_refused() {
        let (_registry, table, baseline) = one_row(Some(EgressPolicy::deny_all()));
        let query = udp_transport(
            53,
            &zone_query("web.min.internal.", hickory_proto::rr::RecordType::A),
        );
        let more_to_follow = 0x2000;
        let frame = whole_frame(
            LEASE,
            SUBNET.dns_server().octets(),
            17,
            &query,
            more_to_follow,
        );
        assert_eq!(
            guest(&table, &baseline, &frame).verdict,
            Err(GateDrop::DenyAllDns { src: LEASE })
        );
    }

    #[test]
    fn a_fragment_to_the_resolver_without_a_port_is_dropped_by_its_address() {
        let (_registry, table, baseline) = one_row(Some(EgressPolicy {
            allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            allow_dns_hosts: Some(vec!["github.com".to_string()]),
            allow_protocols: None,
            deny_subnets: None,
        }));
        let resolver = SUBNET.dns_server().octets();
        let more_to_follow = 0x2000;
        let first_without_transport = whole_frame(LEASE, resolver, 6, &[], more_to_follow);
        assert_eq!(
            guest(&table, &baseline, &first_without_transport).verdict,
            Err(GateDrop::ShortHeader { src: Some(LEASE) })
        );
        // Bytes that spell ports 53 to 53, sent at a later fragment offset where they are data.
        let spelled = [0, 53, 0, 53, 0, 8, 0, 0];
        for proto in [6, 17] {
            let later = whole_frame(LEASE, resolver, proto, &spelled, 1);
            let decided = guest(&table, &baseline, &later);
            assert_eq!(decided.port, None, "protocol {proto}");
            assert_eq!(
                decided.verdict,
                Err(GateDrop::SwitchControlSurface {
                    src: LEASE,
                    dst_port: 0
                }),
                "protocol {proto}"
            );
            let elsewhere = whole_frame(LEASE, [203, 0, 113, 7], proto, &spelled, 1);
            assert_eq!(
                guest(&table, &baseline, &elsewhere).verdict,
                Ok(GateAdmit::Row),
                "protocol {proto}: the row's rules admit a fragment to an address they cover"
            );
        }
    }

    fn tcp_transport(port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut tcp = 41000u16.to_be_bytes().to_vec();
        tcp.extend_from_slice(&port.to_be_bytes());
        tcp.extend_from_slice(&[
            0, 0, 0x03, 0xe8, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0,
        ]);
        tcp.extend_from_slice(payload);
        tcp
    }

    fn tcp_dns_message(message: &[u8]) -> Vec<u8> {
        let mut framed = u16::try_from(message.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(message);
        framed
    }

    #[test]
    fn an_allow_list_rows_resolver_query_passes_only_declared_and_zone_names() {
        use dns_pins::tests::{dns_query_of, dns_response, qname};
        use hickory_proto::rr::{Name, RecordType};

        let (_registry, table, baseline) = one_row(Some(EgressPolicy {
            allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            allow_dns_hosts: Some(vec![
                "Example.com.".to_string(),
                "api.github.com".to_string(),
            ]),
            allow_protocols: None,
            deny_subnets: None,
        }));
        let resolver = SUBNET.dns_server().octets();
        let to = |dst: [u8; 4], payload: &[u8], fragment: u16| {
            guest(
                &table,
                &baseline,
                &whole_frame(LEASE, dst, 17, &udp_transport(53, payload), fragment),
            )
            .verdict
        };
        let verdict = |payload: &[u8]| to(resolver, payload, 0);
        // `from_ascii` keeps the case a guest puts on the wire.
        let cased = |name: &str| Name::from_ascii(name).expect("query name parses");
        let refused = Err(GateDrop::UnmatchedDnsName { src: LEASE });

        for (name, kind) in [
            ("example.com.", RecordType::A),
            ("EXAMPLE.COM", RecordType::AAAA),
            ("api.github.com.", RecordType::HTTPS),
            ("Api.GitHub.com", RecordType::TXT),
        ] {
            assert_eq!(
                verdict(&dns_query_of(&[(cased(name), kind)])),
                Ok(GateAdmit::Row),
                "a {kind} lookup of the declared {name} passes"
            );
        }
        for (name, kind) in [
            ("web.min.internal.", RecordType::A),
            ("Host.min.internal.", RecordType::AAAA),
            ("db.min.internal.", RecordType::TXT),
        ] {
            assert_eq!(
                verdict(&dns_query_of(&[(cased(name), kind)])),
                Ok(GateAdmit::Row),
                "a {kind} lookup of the zone name {name} passes"
            );
        }
        assert_eq!(
            verdict(&dns_query_of(&[
                (qname("example.com."), RecordType::A),
                (qname("web.min.internal."), RecordType::A),
            ])),
            Ok(GateAdmit::Row),
            "a declared name and a zone name, written without a pointer, pass together"
        );

        for name in [
            "example.org.",
            "www.example.com.",
            "com.",
            "github.com.",
            "web.min.internal.example.com.",
            "x.MIN.INTERNAL.",
            "min.internal.",
        ] {
            for kind in [RecordType::A, RecordType::TXT] {
                assert_eq!(
                    verdict(&dns_query_of(&[(cased(name), kind)])),
                    refused,
                    "a {kind} lookup of {name} is dropped"
                );
            }
        }
        for front in ["example.com.", "web.min.internal."] {
            assert_eq!(
                verdict(&dns_query_of(&[
                    (qname(front), RecordType::A),
                    (qname("leak.example.net."), RecordType::A),
                ])),
                refused,
                "an unmatched name behind {front} is dropped"
            );
        }
        for (payload, what) in [
            (
                vec![0xde, 0xad, 0xbe, 0xef],
                "bytes that are no DNS message",
            ),
            (Vec::new(), "an empty datagram"),
            (
                dns_response("example.com", &[Ipv4Addr::new(93, 184, 216, 34)]),
                "a response",
            ),
            (dns_query_of(&[]), "a query with no question"),
        ] {
            assert_eq!(verdict(&payload), refused, "{what} is dropped");
        }
        let declared = dns_query_of(&[(qname("example.com."), RecordType::A)]);
        assert_eq!(
            to(resolver, &declared, 0x2000),
            refused,
            "a declared name's query in a first fragment with more to follow is dropped"
        );
        assert_eq!(
            to(
                [203, 0, 113, 53],
                &dns_query_of(&[(qname("example.org."), RecordType::A)]),
                0
            ),
            Ok(GateAdmit::Row),
            "a query to another address the row's subnets cover is left to its rules"
        );
    }

    #[test]
    fn tcp_to_the_resolver_is_dropped_for_rows_that_restrict_names() {
        use dns_pins::tests::{dns_query_of, qname};
        use hickory_proto::rr::RecordType;

        const SYN: u8 = 0x02;
        const PSH_ACK: u8 = 0x18;
        let resolver = SUBNET.dns_server().octets();
        let query = tcp_dns_message(&dns_query_of(&[(qname("example.com."), RecordType::A)]));
        let segments = [
            tcp_transport(53, SYN, &[]),
            tcp_transport(53, PSH_ACK, &query),
        ];

        let (_registry, table, baseline) = one_row(Some(EgressPolicy {
            allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            allow_dns_hosts: Some(vec!["example.com".to_string()]),
            allow_protocols: None,
            deny_subnets: None,
        }));
        for (segment, fragment) in [(&segments[0], 0), (&segments[1], 0), (&segments[1], 0x2000)] {
            assert_eq!(
                guest(
                    &table,
                    &baseline,
                    &whole_frame(LEASE, resolver, 6, segment, fragment)
                )
                .verdict,
                Err(GateDrop::ResolverTcp {
                    src: LEASE,
                    deny_all: false
                }),
                "an allow-list row's TCP to the resolver is dropped (fragment field {fragment:#x})"
            );
        }
        for segment in &segments {
            assert_eq!(
                guest(
                    &table,
                    &baseline,
                    &whole_frame(LEASE, [203, 0, 113, 53], 6, segment, 0)
                )
                .verdict,
                Ok(GateAdmit::Row),
                "TCP to another address at port 53 is left to the row's rules"
            );
        }

        let (_registry, table, baseline) = one_row(Some(EgressPolicy::deny_all()));
        for segment in &segments {
            assert!(
                guest(
                    &table,
                    &baseline,
                    &whole_frame(LEASE, resolver, 6, segment, 0)
                )
                .verdict
                .is_err(),
                "a deny-all row's TCP to the resolver is dropped"
            );
        }
    }

    #[test]
    fn rows_that_do_not_restrict_names_reach_the_resolver_as_the_kernel_passes() {
        use dns_pins::tests::{dns_query_of, qname};
        use hickory_proto::rr::RecordType;

        let resolver = SUBNET.dns_server().octets();
        for (names, what) in [
            (None, "unrestricted egress"),
            (Some(Vec::new()), "no names"),
        ] {
            let (_registry, table, baseline) = one_row(Some(EgressPolicy {
                allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                allow_dns_hosts: names,
                allow_protocols: None,
                deny_subnets: None,
            }));
            for payload in [
                dns_query_of(&[(qname("example.org."), RecordType::A)]),
                vec![0xde, 0xad],
            ] {
                assert_eq!(
                    guest(
                        &table,
                        &baseline,
                        &whole_frame(LEASE, resolver, 17, &udp_transport(53, &payload), 0)
                    )
                    .verdict,
                    Ok(GateAdmit::Row),
                    "a row with {what} reaches the resolver over UDP"
                );
            }
            assert_eq!(
                guest(
                    &table,
                    &baseline,
                    &whole_frame(LEASE, resolver, 6, &tcp_transport(53, 0x02, &[]), 0)
                )
                .verdict,
                Ok(GateAdmit::Row),
                "a row with {what} reaches the resolver over TCP"
            );
        }
    }

    #[test]
    fn a_cohorts_unlifted_dns_admission_is_reported_under_the_host_ip_boxes_rule() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let member = boxes::SessionId::from_bytes([0x32; 16]);
        let names = EgressPolicy {
            allow_subnets: Some(vec![]),
            allow_dns_hosts: Some(vec!["example.org".to_string()]),
            allow_protocols: None,
            deny_subnets: None,
        };
        assert!(registry.admit_host_ip_box(member, Some(&names)));
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let node = SUBNET.daemon_ip().octets();
        let syn = box_cohort_frame(ipv4_frame(node, 6, [203, 0, 113, 7], 443));
        let decided = guest(&table, &baseline, &syn);
        assert_eq!(
            decided.verdict.map_err(|drop| drop.rule()),
            Err(HOST_IP_BOXES_RULE)
        );
    }

    fn kernel_udp_record_live(
        table: &BoxTable,
        box_addr: [u8; 4],
        box_port: u16,
        client: [u8; 4],
        client_port: u16,
        now: netcore::time::Instant,
    ) -> bool {
        let conversation = netcore::flow::Conversation {
            proto: boxes::core::egress::IPPROTO_UDP,
            client: u32::from_be_bytes(client),
            client_port,
            box_addr: u32::from_be_bytes(box_addr),
            box_port,
        };
        table
            .kernel_for_tests()
            .with_tables_at(box_addr, |t| t.flows.has_live(conversation, now))
            .unwrap_or(false)
    }

    #[test]
    fn a_row_dns_frame_reaches_no_table() {
        let (_registry, table, baseline) = one_row(Some(EgressPolicy::deny_all()));
        table.adopt_node_baseline(&baseline);
        let resolver = SUBNET.dns_server();
        let now = table.kernel_now();
        let dial =
            dns_pins::tests::udp_payload_frame(resolver, 53, Ipv4Addr::from(LEASE), 40000, b"");
        assert_eq!(
            table.kernel_toward_guest(&dial, true, now),
            Some(netcore::ingress::Seen::Flow(netcore::flow::Inbound::Opened)),
            "the kernel records the dial in the row's tables"
        );
        assert!(
            kernel_udp_record_live(&table, LEASE, 40000, resolver.octets(), 53, now),
            "the kernel's reply record is live and would admit the query"
        );
        let off_zone = udp_transport(
            53,
            &zone_query("example.org.", hickory_proto::rr::RecordType::A),
        );
        let frame = whole_frame(LEASE, resolver.octets(), 17, &off_zone, 0);
        assert_eq!(
            super::guest_frame(&frame, &table, &baseline, now).verdict,
            Err(GateDrop::DenyAllDns { src: LEASE })
        );
    }

    fn raw_query(question: &[u8]) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(question);
        query
    }

    #[test]
    fn a_narrowed_rows_zone_question_must_be_class_in_and_plain_labels() {
        let (_registry, table, baseline) = one_row(Some(EgressPolicy::deny_all()));
        let resolver = SUBNET.dns_server().octets();
        let decide = |question: &[u8]| {
            let datagram = udp_transport(53, &raw_query(question));
            guest(
                &table,
                &baseline,
                &whole_frame(LEASE, resolver, 17, &datagram, 0),
            )
            .verdict
        };
        assert_eq!(
            decide(b"\x03web\x03min\x08internal\x00\x00\x01\x00\x01"),
            Ok(GateAdmit::Row),
            "class IN, plain labels: a zone question"
        );
        assert_eq!(
            decide(b"\x03web\x03min\x08internal\x00\x00\x01\x00\x03"),
            Err(GateDrop::DenyAllDns { src: LEASE }),
            "class CH is not a zone question"
        );
        assert_eq!(
            decide(b"\x03web\xc0\x0c\x00\x01\x00\x01"),
            Err(GateDrop::DenyAllDns { src: LEASE }),
            "a name with a compression pointer is not a zone question"
        );
    }

    #[test]
    fn a_narrowed_rows_query_is_read_to_the_end_of_its_questions_and_no_further() {
        const WEB: &[u8] = b"\x03web\x03min\x08internal\x00";
        const DB: &[u8] = b"\x02db\x03min\x08internal\x00";
        const APEX: &[u8] = b"\x03min\x08internal\x00";
        const OUTSIDE: &[u8] = b"\x07example\x03org\x00";
        const POINTER_TO_THE_FIRST: &[u8] = b"\xc0\x0c";
        const A_IN: &[u8] = &[0, 1, 0, 1];
        const OPT_CUT: &[u8] = b"\x00\x00\x29";
        const OPT: &[u8] = &[
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0xfd, 0xe9, 0x00,
            0x04, 0xde, 0xad, 0xbe, 0xef,
        ];
        let (_registry, table, baseline) = one_row(Some(EgressPolicy::deny_all()));
        let resolver = SUBNET.dns_server().octets();
        let counted = |questions: u16, additional: u16, body: &[&[u8]]| {
            let mut payload = vec![0x12, 0x34, 0x01, 0x00];
            payload.extend_from_slice(&questions.to_be_bytes());
            payload.extend_from_slice(&[0, 0, 0, 0]);
            payload.extend_from_slice(&additional.to_be_bytes());
            payload.extend_from_slice(&body.concat());
            payload
        };
        let decide = |payload: &[u8]| {
            let datagram = udp_transport(53, payload);
            guest(
                &table,
                &baseline,
                &whole_frame(LEASE, resolver, 17, &datagram, 0),
            )
            .verdict
        };
        for (what, payload, want) in [
            (
                "two zone questions in plain labels",
                counted(2, 0, &[WEB, A_IN, DB, A_IN]),
                Ok(GateAdmit::Row),
            ),
            (
                "a second question named by a pointer to the first",
                counted(2, 0, &[WEB, A_IN, POINTER_TO_THE_FIRST, A_IN]),
                Err(GateDrop::DenyAllDns { src: LEASE }),
            ),
            (
                "a name outside the zone behind a zone name",
                counted(2, 0, &[WEB, A_IN, OUTSIDE, A_IN]),
                Err(GateDrop::DenyAllDns { src: LEASE }),
            ),
            (
                "two questions counted and one there",
                counted(2, 0, &[WEB, A_IN]),
                Err(GateDrop::DenyAllDns { src: LEASE }),
            ),
            (
                "the zone's apex",
                counted(1, 0, &[APEX, A_IN]),
                Err(GateDrop::DenyAllDns { src: LEASE }),
            ),
            (
                "an additional record counted and absent",
                counted(1, 1, &[WEB, A_IN]),
                Ok(GateAdmit::Row),
            ),
            (
                "an additional record cut short",
                counted(1, 1, &[WEB, A_IN, OPT_CUT]),
                Ok(GateAdmit::Row),
            ),
            (
                "a whole additional record",
                counted(1, 1, &[WEB, A_IN, OPT]),
                Ok(GateAdmit::Row),
            ),
        ] {
            assert_eq!(decide(&payload), want, "{what}");
        }
    }

    #[test]
    fn a_cohort_dns_frame_reaches_no_table() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let member = boxes::SessionId::from_bytes([0x33; 16]);
        assert!(registry.admit_host_ip_box(member, Some(&EgressPolicy::deny_all())));
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        table.adopt_node_baseline(&baseline);
        let node = SUBNET.daemon_ip();
        let resolver = SUBNET.dns_server();
        let now = table.kernel_now();
        let dial = dns_pins::tests::udp_payload_frame(resolver, 53, node, 40000, b"");
        assert_eq!(
            table.kernel_toward_guest(&dial, true, now),
            Some(netcore::ingress::Seen::Flow(netcore::flow::Inbound::Opened)),
            "the kernel records the dial in the node's tables"
        );
        assert!(
            kernel_udp_record_live(&table, node.octets(), 40000, resolver.octets(), 53, now),
            "the node's reply record is live and would admit the query"
        );
        let off_zone = udp_transport(
            53,
            &zone_query("example.org.", hickory_proto::rr::RecordType::A),
        );
        let frame = box_cohort_frame(whole_frame(
            node.octets(),
            resolver.octets(),
            17,
            &off_zone,
            0,
        ));
        assert_eq!(
            super::guest_frame(&frame, &table, &baseline, now).verdict,
            Err(GateDrop::CohortDenyAllDns { src: node.octets() })
        );
    }

    fn kernel_arm(table: &BoxTable, bytes: &[u8]) -> netcore::split::Arm {
        match table
            .kernel_for_tests()
            .config()
            .egress_first(bytes, crate::net::kernel_config::ZONE_APEX_WIRE)
        {
            netcore::split::First::Frame { arm, .. } => arm,
            netcore::split::First::NotAFrame(_) | netcore::split::First::ShortHeader => {
                panic!("the probe is a whole frame")
            }
        }
    }

    #[test]
    fn a_portless_frame_to_the_alias_is_closed_whatever_list_the_kernel_holds() {
        use crate::net::host_exposures::HostExposure;
        use netcore::row::RowArm;
        use netcore::split::Arm;
        let (_registry, table, baseline) = one_row(None);
        table.adopt_node_baseline(&baseline);
        let alias = SUBNET.host_alias().octets();
        let icmp = whole_frame(LEASE, alias, 1, &[0x1f, 0x90, 0x1f, 0x90, 0, 0, 0, 0], 0);
        let to_8080 = ipv4_frame(LEASE, 6, alias, 8080);
        let none: Arc<[HostExposure]> = Arc::from(Vec::<HostExposure>::new());
        let stale: Arc<[HostExposure]> = Arc::from(vec![HostExposure::tcp(8080)]);
        for list in [&none, &stale] {
            table.push_exposures(list);
            assert!(matches!(
                kernel_arm(&table, &icmp),
                Arm::Row(_, RowArm::AliasClosed)
            ));
        }
        table.push_exposures(&none);
        assert!(matches!(
            kernel_arm(&table, &to_8080),
            Arm::Row(_, RowArm::AliasClosed)
        ));
        table.push_exposures(&stale);
        assert!(!matches!(
            kernel_arm(&table, &to_8080),
            Arm::Row(_, RowArm::AliasClosed)
        ));
    }

    fn every_alias_round_loses() {
        use crate::net::host_exposures::HostExposure;
        super::test_hooks::AFTER_EXPOSURES_PUSHED.set(Some(Box::new(|table: &BoxTable| {
            let another: Arc<[HostExposure]> = Arc::from(vec![HostExposure::tcp(8080)]);
            table.push_exposures(&another);
        })));
    }

    #[test]
    fn a_frame_to_the_alias_is_dropped_when_every_round_finds_another_list() {
        let (_registry, table, baseline) = one_row(None);
        let exposed =
            baseline.with_host_exposure(vec![crate::net::host_exposures::HostExposure::tcp(8080)]);
        let alias = SUBNET.host_alias().octets();
        let to_alias = ipv4_frame(LEASE, 6, alias, 8080);
        let elsewhere = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        every_alias_round_loses();
        let to_alias_decided = guest(&table, &exposed, &to_alias).verdict;
        let elsewhere_decided = guest(&table, &exposed, &elsewhere).verdict;
        super::test_hooks::AFTER_EXPOSURES_PUSHED.set(None);
        assert_eq!(
            to_alias_decided,
            Err(GateDrop::Internal {
                src: Some(LEASE),
                dst: Some(alias),
                cause: InternalCause::ExposuresChanged,
            })
        );
        assert_eq!(
            to_alias_decided.map_err(|drop| drop.rule()),
            Err("internal")
        );
        assert_eq!(elsewhere_decided, Ok(GateAdmit::Row));
        assert_eq!(
            guest(&table, &exposed, &to_alias).verdict,
            Ok(GateAdmit::Row),
            "with a round that holds its own list, the frame reaches the exposure"
        );
    }

    #[tokio::test]
    async fn a_frame_to_the_alias_dropped_for_its_rounds_is_said_and_not_written_on() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(BoxRegistration::new(
            "probe",
            Ipv4Addr::from(LEASE),
            Ipv4Addr::LOCALHOST,
        ));
        let exposed = NodePlaneBaseline::built_in(SUBNET)
            .with_host_exposure(vec![crate::net::host_exposures::HostExposure::tcp(8080)]);
        let mut h =
            gate_over_with_node_baseline(registry, UNREGISTERED_SOURCE_PHASE, exposed).await;
        every_alias_round_loses();
        let alias = SUBNET.host_alias().octets();
        let to_alias = ipv4_frame(LEASE, 6, alias, 8080);
        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        send_frame(&mut h.guest, &to_alias).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the frame to the alias never reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;
        super::test_hooks::AFTER_EXPOSURES_PUSHED.set(None);
        wait_for_log(&h.log, "rule_matched=\"internal\"").await;
        let logged = h.log.contents();
        let line = logged
            .lines()
            .find(|line| line.contains("rule_matched=\"internal\""))
            .expect("the drop's line was written");
        let source = format!("source={}", Ipv4Addr::from(LEASE));
        let destination = format!("destination={}", Ipv4Addr::from(alias));
        assert!(
            line.contains(&source)
                && line.contains("box=\"probe\"")
                && line.contains(&destination)
                && line.contains("host exposure list changed"),
            "the line names the box, the alias and the cause: {line}"
        );
    }

    fn pin_answer(table: &BoxTable, name: &str, answer: Ipv4Addr) {
        let now = table.kernel_now();
        let query = dns_pins::tests::dns_query(name);
        let (name, txid) = dns_pins::question_of(&query).expect("the query has a question");
        let _asked = table.kernel_question(
            LEASE,
            table.asked_now(LEASE),
            false,
            SUBNET.dns_server().octets(),
            &name,
            txid,
            40000,
            now,
        );
        let _answered = table.kernel_answer_said(
            std::net::SocketAddrV4::new(SUBNET.dns_server(), 53),
            LEASE,
            40000,
            &dns_pins::tests::dns_response_with(txid, name.as_str(), &[answer]),
            now,
        );
    }

    /// A row at `LEASE` that allows no subnet. Without `names` it has no DNS lift, so a frame to an
    /// answer's address drops by its arm whatever pin its tables hold.
    fn register_at_lease(registry: &BoxRegistry, names: bool) {
        registry.register(
            BoxRegistration::new("probe", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(Vec::new()),
                    allow_dns_hosts: names.then(|| vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
    }

    /// A frame is decided for the row the registry holds when the frame is read, so a row
    /// registered again between the kernel's answer and that read decides it. A change after the
    /// second answer drops the frame under the internal rule.
    #[test]
    fn a_frame_is_decided_by_the_row_registered_again_at_its_source_and_its_tables() {
        let registry = Arc::new(BoxRegistry::new(SUBNET));
        register_at_lease(&registry, false);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        table.adopt_node_baseline(&baseline);
        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let to_answer = ipv4_frame(LEASE, 6, answer.octets(), 443);
        let decide = || super::guest_frame(&to_answer, &table, &baseline, table.kernel_now());
        assert!(
            matches!(
                decide().verdict,
                Err(GateDrop::Verdict(DropReason::UndeclaredSubnet { .. }))
            ),
            "the first row has no DNS lift"
        );

        let again = Arc::clone(&registry);
        let mut fired = false;
        super::test_hooks::BETWEEN_READS.set(Some(Box::new(
            move |table: &BoxTable, _: [u8; 4]| {
                if !fired {
                    fired = true;
                    register_at_lease(&again, true);
                    pin_answer(table, "example.com", answer);
                }
            },
        )));
        let decided = decide().verdict;
        super::test_hooks::BETWEEN_READS.set(None);
        assert_eq!(
            decided,
            Ok(GateAdmit::Row),
            "decided by the new row's arm, with its lift, and by its pin"
        );

        let again = Arc::clone(&registry);
        super::test_hooks::BETWEEN_READS.set(Some(Box::new(move |_: &BoxTable, _: [u8; 4]| {
            register_at_lease(&again, true);
        })));
        let decided = decide().verdict;
        super::test_hooks::BETWEEN_READS.set(None);
        assert_eq!(
            decided,
            Err(GateDrop::Internal {
                src: Some(LEASE),
                dst: Some(answer.octets()),
                cause: InternalCause::RowChanged,
            })
        );
        registry.assert_kernel_in_step();
    }

    #[test]
    fn a_marked_frame_from_the_node_is_dropped_when_the_boxes_record_changes_after_each_answer() {
        let registry = Arc::new(BoxRegistry::new(SUBNET));
        registry.register_node_namespace(7654);
        let policy = EgressPolicy {
            allow_protocols: None,
            allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
            allow_dns_hosts: Some(vec!["example.com".to_string()]),
            deny_subnets: None,
        };
        assert!(
            registry.admit_host_ip_box(boxes::SessionId::from_bytes([0x41; 16]), Some(&policy))
        );
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let node = SUBNET.daemon_ip().octets();
        let marked = box_cohort_frame(ipv4_frame(node, 6, [203, 0, 113, 7], 443));
        assert_eq!(
            guest(&table, &baseline, &marked).verdict,
            Ok(GateAdmit::HostIpBox),
            "the members' rules admit the frame"
        );
        let (again, rules) = (Arc::clone(&registry), policy.clone());
        let mut next = 0x50_u8;
        super::test_hooks::BETWEEN_READS.set(Some(Box::new(move |_: &BoxTable, _: [u8; 4]| {
            next += 1;
            again.admit_host_ip_box(boxes::SessionId::from_bytes([next; 16]), Some(&rules));
        })));
        let decided = guest(&table, &baseline, &marked).verdict;
        super::test_hooks::BETWEEN_READS.set(None);
        assert_eq!(
            decided,
            Err(GateDrop::Internal {
                src: Some(node),
                dst: Some([203, 0, 113, 7]),
                cause: InternalCause::RowChanged,
            })
        );
        assert_eq!(
            guest(&table, &baseline, &marked).verdict,
            Ok(GateAdmit::HostIpBox),
            "with the record unchanged between the reads, the frame is decided as before"
        );
        registry.assert_kernel_in_step();
    }

    #[test]
    fn only_a_marked_frame_from_the_node_address_is_the_host_ip_boxes() {
        let registry = Arc::new(BoxRegistry::new(SUBNET));
        let table = registry.table();
        let node = SUBNET.daemon_ip().octets();
        let other = [203, 0, 113, 9];
        let facts = netcore::frame::parse_frame(&ipv4_frame(node, 6, [203, 0, 113, 7], 443));
        let mark = boxes::core::egress::BOX_COHORT_DSCP;
        assert!(super::marked_from_node(&facts, mark, node, &table));
        assert!(
            !super::marked_from_node(&facts, 0, node, &table),
            "an unmarked frame from the node's address is the node's"
        );
        assert!(
            !super::marked_from_node(&facts, mark, other, &table),
            "a marked frame from another address is not theirs"
        );
    }

    /// What the relay records for a frame is recorded for the row the frame was decided for, so a
    /// row registered again after the verdict is not marked carried.
    #[tokio::test]
    async fn after_its_verdict_a_frame_is_recorded_for_the_row_it_was_decided_for() {
        let registry = Arc::new(recording_box());
        let mut h = gate_over_kept(&registry).await;
        let first = h.table.by_source(LEASE).expect("the box's row is held");

        let again = Arc::clone(&registry);
        let mut fired = false;
        super::test_hooks::AFTER_DECIDED.set(Some(Box::new(move |_: &BoxTable, _: [u8; 4]| {
            if !fired {
                fired = true;
                again.register(
                    BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                        .with_egress_policy(EgressPolicy {
                            allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                            allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                            allow_dns_hosts: Some(vec!["example.com".to_string()]),
                            deny_subnets: None,
                        }),
                );
            }
        })));
        let query = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the box's query is decided for its row and reaches the switch"
        );
        super::test_hooks::AFTER_DECIDED.set(None);
        let second = h.table.by_source(LEASE).expect("the new row is held");
        assert!(!Arc::ptr_eq(&first, &second), "a new row at the address");
        assert!(
            !second.was_attributed(),
            "the relay marks no row for a frame decided for another"
        );

        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let reply = answer_toward(Ipv4Addr::from(LEASE), 40000, "example.com", answer);
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the box"
        );
        let to_answer = ipv4_frame(LEASE, 6, answer.octets(), 443);
        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        send_frame(&mut h.guest, &to_answer).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the answer pinned nothing for the new row: the frame to it was refused"
        );
        assert!(
            !kernel_admits(&h, LEASE, answer.octets()),
            "the kernel's DNS table admits nothing for the answer's address"
        );
        assert!(
            !h.log
                .contents()
                .contains("filled the box's host-side DNS admission table"),
            "the answer filled no pin"
        );
    }

    #[test]
    fn the_node_at_its_baseline_fetch_port_of_the_alias_is_open_whatever_list_the_kernel_holds() {
        use crate::net::host_exposures::HostExposure;
        use netcore::node::NodeArm;
        use netcore::split::Arm;
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET)
            .with_registry(vec!["host.min.internal".to_string()]);
        assert_eq!(baseline.alias_ports(), &[(443, 443)]);
        table.adopt_node_baseline(&baseline);
        let node = SUBNET.daemon_ip().octets();
        let alias = SUBNET.host_alias().octets();
        let fetch = ipv4_frame(node, 6, alias, netcore::node::NODE_FETCH_PORT);
        let to_8080 = ipv4_frame(node, 6, alias, 8080);
        let none: Arc<[HostExposure]> = Arc::from(Vec::<HostExposure>::new());
        let stale: Arc<[HostExposure]> =
            Arc::from(vec![HostExposure::tcp(8080), HostExposure::udp(443)]);
        for list in [&none, &stale] {
            table.push_exposures(list);
            assert_eq!(kernel_arm(&table, &fetch), Arm::Node(NodeArm::AliasOpen));
        }
        table.push_exposures(&none);
        assert_eq!(
            kernel_arm(&table, &to_8080),
            Arm::Node(NodeArm::AliasClosed)
        );
        table.push_exposures(&stale);
        assert_eq!(kernel_arm(&table, &to_8080), Arm::Node(NodeArm::AliasOpen));
    }

    #[test]
    fn node_plane_frame_admitted_only_to_pinned_baseline_address() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET)
            .with_host_exposure(vec![crate::net::host_exposures::HostExposure::tcp(4200)]);
        assert_eq!(
            baseline.phase(),
            NodeBaselinePhase::InForce,
            "the shipped posture is in force, the arm this test pins"
        );
        let node = SUBNET.daemon_ip().octets();
        table.adopt_node_baseline(&baseline);
        let decide = |proto: u8, dst: [u8; 4], port: u16| {
            guest_verdict_adopted(
                &sent(&ipv4_frame(node, proto, dst, port)),
                &table,
                &baseline,
            )
        };
        let cache = [203, 0, 113, 10];

        assert_eq!(
            decide(6, cache, 443),
            Err(GateDrop::NodePlaneUnpinned {
                src: node,
                dst: cache,
                dst_port: 443
            }),
            "an address no lookup pinned is refused"
        );

        assert_eq!(
            decide(17, SUBNET.dns_server().octets(), 53),
            Ok(GateAdmit::Baseline),
            "the node reaches the resolver"
        );

        kernel_node_resolves(
            &table,
            &baseline,
            crate::net::baseline::DAEMON_CACHE_ENDPOINT,
            &[Ipv4Addr::from(cache)],
        );
        assert_eq!(
            decide(6, cache, 443),
            Ok(GateAdmit::Baseline),
            "the pinned address is admitted"
        );
        for (proto, port) in [(6, 22), (6, 80), (17, 443), (1, 0)] {
            assert_eq!(
                decide(proto, cache, port),
                Err(GateDrop::NodePlaneUnpinned {
                    src: node,
                    dst: cache,
                    dst_port: port
                }),
                "the pinned address is refused at protocol {proto} port {port}"
            );
        }

        for dst in [[203, 0, 113, 11], [8, 8, 8, 8]] {
            assert!(
                matches!(decide(6, dst, 443), Err(GateDrop::NodePlaneUnpinned { .. })),
                "{} is refused: no baseline entry pinned it",
                Ipv4Addr::from(dst)
            );
        }
        let other = [198, 51, 100, 20];
        kernel_node_resolves(&table, &baseline, "example.com", &[Ipv4Addr::from(other)]);
        assert!(
            matches!(
                decide(6, other, 443),
                Err(GateDrop::NodePlaneUnpinned { .. })
            ),
            "a lookup of a name no entry names admits nothing"
        );

        let alias = SUBNET.host_alias().octets();
        assert_eq!(decide(6, alias, 4200), Ok(GateAdmit::Baseline));
        assert!(matches!(
            decide(6, alias, 443),
            Err(GateDrop::HostAlias {
                dst_port: 443,
                row: AliasRow::Node,
                ..
            })
        ));

        assert_eq!(decide(6, LEASE, 8080), Ok(GateAdmit::Baseline));

        assert!(matches!(
            decide(6, [10, 1, 2, 3], 443),
            Err(GateDrop::Infrastructure { .. })
        ));
        assert!(matches!(
            decide(6, SUBNET.dns_server().octets(), 80),
            Err(GateDrop::SwitchControlSurface { .. })
        ));
    }

    fn host_ip_cohort_to_proxy(
        table: &BoxTable,
        baseline: &NodePlaneBaseline,
        port: u16,
    ) -> Result<GateAdmit, GateDrop> {
        host_ip_cohort_to_proxy_over(table, baseline, 6, port)
    }

    fn host_ip_cohort_to_proxy_over(
        table: &BoxTable,
        baseline: &NodePlaneBaseline,
        proto: u8,
        port: u16,
    ) -> Result<GateAdmit, GateDrop> {
        let node = SUBNET.daemon_ip().octets();
        let proxy = SUBNET.box_egress_proxy_address().octets();
        let frame = sent(&box_cohort_frame(ipv4_frame(node, proto, proxy, port)));
        assert!(boxes::core::egress::summarize(&frame).box_cohort_marked());
        guest_verdict(&frame, None, table, baseline)
    }

    #[test]
    fn host_ip_cohort_reaches_proxy_while_a_member_declares_a_lane() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        assert_eq!(baseline.phase(), NodeBaselinePhase::InForce);
        let plain = boxes::SessionId::mint();
        let grant = boxes::SessionId::mint();
        assert!(registry.admit_host_ip_box(plain, None));
        assert!(registry.admit_host_ip_box_with_lane(grant, None, true));
        assert_eq!(
            host_ip_cohort_to_proxy(&table, &baseline, super::egress::PROXY_LISTENER_PORT),
            Ok(GateAdmit::ProxyLane),
            "a cohort frame reaches the listener while a member declares a lane"
        );
        assert_eq!(
            host_ip_cohort_to_proxy(&table, &baseline, 443),
            Ok(GateAdmit::ProxyLane),
            "a cohort frame reaches TCP 443 at the proxy while a member declares a lane"
        );
        assert!(
            matches!(
                host_ip_cohort_to_proxy_over(&table, &baseline, 17, 443),
                Err(GateDrop::ProxyLane { dst_port: 443, .. })
            ),
            "the lane opens TCP 443, never UDP 443"
        );
        assert!(
            matches!(
                host_ip_cohort_to_proxy(&table, &baseline, 22),
                Err(GateDrop::ProxyLane { dst_port: 22, .. })
            ),
            "the lane opens the listener port and TCP 443 alone"
        );
    }

    #[test]
    fn host_ip_cohort_proxy_lane_dropped_without_a_declaring_member() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let node = SUBNET.daemon_ip().octets();
        let proxy = SUBNET.box_egress_proxy_address().octets();
        let lane_drop = Err(GateDrop::ProxyLane {
            src: node,
            dst: proxy,
            dst_port: super::egress::PROXY_LISTENER_PORT,
        });
        let plain = boxes::SessionId::mint();
        assert!(registry.admit_host_ip_box(plain, None));
        assert_eq!(
            host_ip_cohort_to_proxy(&table, &baseline, super::egress::PROXY_LISTENER_PORT),
            lane_drop,
            "an allow-all member with no lane does not open the listener"
        );
        let tls_drop = Err(GateDrop::ProxyLane {
            src: node,
            dst: proxy,
            dst_port: 443,
        });
        assert_eq!(
            host_ip_cohort_to_proxy(&table, &baseline, 443),
            tls_drop,
            "an allow-all member with no lane does not open TCP 443 at the proxy"
        );
        let grant = boxes::SessionId::mint();
        assert!(registry.admit_host_ip_box_with_lane(grant, None, true));
        assert_eq!(
            host_ip_cohort_to_proxy(&table, &baseline, super::egress::PROXY_LISTENER_PORT),
            Ok(GateAdmit::ProxyLane)
        );
        assert_eq!(
            host_ip_cohort_to_proxy(&table, &baseline, 443),
            Ok(GateAdmit::ProxyLane)
        );
        assert!(registry.retire_host_ip_box(grant, minimald_rpc::HostIpBoxEnd::Destroyed));
        assert_eq!(
            host_ip_cohort_to_proxy(&table, &baseline, super::egress::PROXY_LISTENER_PORT),
            lane_drop,
            "the lane closes when the last declaring member ends"
        );
        assert_eq!(
            host_ip_cohort_to_proxy(&table, &baseline, 443),
            tls_drop,
            "TCP 443 at the proxy closes when the last declaring member ends"
        );
    }

    /// Root in the guest can write the box mark too, so with no `host_ip` box resident a marked
    /// frame at the node address drops.
    #[test]
    fn box_marked_node_frame_decided_by_resident_host_ip_boxes() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        assert_eq!(baseline.phase(), NodeBaselinePhase::InForce);
        let node = SUBNET.daemon_ip().octets();
        let outside = [8, 8, 8, 8];
        let frame = box_cohort_frame(ipv4_frame(node, 6, outside, 443));
        let summary = sent(&frame);
        assert!(boxes::core::egress::summarize(&summary).box_cohort_marked());
        let decide = |summary: &[u8]| guest_verdict(summary, None, &table, &baseline);
        assert_eq!(
            decide(&summary),
            Err(GateDrop::HostIpUnbounded {
                src: node,
                dst: outside,
                dst_port: 443,
                resident: 0,
            }),
            "with no host_ip box resident, a marked frame drops under {HOST_IP_BOXES_RULE}"
        );
        let session = boxes::SessionId::mint();
        assert!(registry.admit_host_ip_box(session, None));
        assert_eq!(
            decide(&summary),
            Ok(GateAdmit::HostIpBox),
            "a marked frame at the node address is the resident host_ip boxes' to decide"
        );
        let metadata = box_cohort_frame(ipv4_frame(node, 6, [169, 254, 169, 254], 80));
        assert!(matches!(
            guest_verdict(&sent(&metadata), None, &table, &baseline),
            Err(GateDrop::Infrastructure { .. })
        ));
        let control = box_cohort_frame(ipv4_frame(node, 6, SUBNET.dns_server().octets(), 80));
        assert!(matches!(
            guest_verdict(&sent(&control), None, &table, &baseline),
            Err(GateDrop::SwitchControlSurface { .. })
        ));
    }

    #[test]
    fn daemon_frame_at_node_address_still_judged_by_baseline() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let node = SUBNET.daemon_ip().octets();
        let outside = [8, 8, 8, 8];
        let mut other_dscp = ipv4_frame(node, 6, outside, 443);
        other_dscp[15] = 0b10_1110 << 2;
        for frame in [ipv4_frame(node, 6, outside, 443), other_dscp] {
            let summary = sent(&frame);
            assert!(!boxes::core::egress::summarize(&summary).box_cohort_marked());
            assert_eq!(
                guest_verdict(&summary, None, &table, &baseline),
                Err(GateDrop::NodePlaneUnpinned {
                    src: node,
                    dst: outside,
                    dst_port: 443
                }),
                "the daemon's own frame is the baseline's to decide"
            );
        }
    }

    fn alias_verdict(
        table: &BoxTable,
        baseline: &NodePlaneBaseline,
        src: [u8; 4],
        marked: bool,
        proto: u8,
        port: u16,
    ) -> Result<GateAdmit, GateDrop> {
        let alias = SUBNET.host_alias().octets();
        let frame = ipv4_frame(src, proto, alias, port);
        let frame = if marked {
            box_cohort_frame(frame)
        } else {
            frame
        };
        guest_verdict(&sent(&frame), None, table, baseline)
    }

    #[test]
    fn an_exposure_read_on_the_frame_path_opens_and_closes_the_alias_for_the_kernel() {
        use netcore::row::RowArm;
        use netcore::split::{Arm, First};

        const APEX: &[u8] = b"\x03min\x08internal\x00";
        let alias = SUBNET.host_alias();
        let mut frame = vec![0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2, 0x08, 0x00];
        frame.extend_from_slice(&[0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0]);
        frame.extend_from_slice(&LEASE);
        frame.extend_from_slice(&alias.octets());
        frame.extend_from_slice(&40000u16.to_be_bytes());
        frame.extend_from_slice(&8080u16.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);

        let registry = BoxRegistry::new(SUBNET);
        registry.register(BoxRegistration::new(
            "open",
            Ipv4Addr::from(LEASE),
            Ipv4Addr::LOCALHOST,
        ));
        let table = registry.table();
        let dir = TempDir::new().expect("temp dir");
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            "[host-exposures]\nweb = { proto = \"tcp\", port = 8080 }\n",
        )
        .expect("the test writes its table");
        let baseline = NodePlaneBaseline::built_in(SUBNET).with_host_exposures(
            crate::net::host_exposures::HostExposures::at(config.clone(), Duration::ZERO),
        );
        let gate_opens = || guest_verdict(&frame, None, &table, &baseline).is_ok();
        let kernel_arm = || match registry
            .kernel_for_tests()
            .config()
            .egress_first(&frame, APEX)
        {
            First::Frame { arm, .. } => arm,
            other => panic!("not a frame: {other:?}"),
        };

        assert!(gate_opens(), "the gate opens the alias at the exposure");
        assert!(
            matches!(kernel_arm(), Arm::Row(_, RowArm::Rules)),
            "the kernel's arm admits the row at the exposure"
        );
        assert_eq!(
            registry.kernel_for_tests().config().alias.exposures,
            vec![netcore::alias::Exposure {
                proto: 6,
                port: 8080
            }]
        );

        std::fs::write(&config, "[host-exposures]\n").expect("the test empties its table");
        assert!(
            !gate_opens(),
            "the gate closes the alias once the entry is gone"
        );
        assert!(
            matches!(kernel_arm(), Arm::Row(_, RowArm::AliasClosed)),
            "the kernel's arm closes the alias once the entry is gone"
        );
        assert!(
            registry
                .kernel_for_tests()
                .config()
                .alias
                .exposures
                .is_empty()
        );
        registry.assert_kernel_in_step();

        std::fs::write(
            &config,
            "[host-exposures]\nweb = { proto = \"tcp\", port = 8080 }\n",
        )
        .expect("the test writes its table again");
        assert!(
            gate_opens(),
            "the gate opens the alias at the exposure again"
        );
        assert!(matches!(kernel_arm(), Arm::Row(_, RowArm::Rules)));
        registry.register_node_namespace(8080);
        assert!(
            !gate_opens(),
            "the gate refuses the port the node's listener holds"
        );
        assert!(
            matches!(kernel_arm(), Arm::Row(_, RowArm::AliasClosed)),
            "the kernel's arm closes the alias at a port a listener holds"
        );
        assert!(
            registry
                .kernel_for_tests()
                .config()
                .alias
                .exposures
                .is_empty(),
            "the list handed over no longer has the held port"
        );
        registry.assert_kernel_in_step();
    }

    #[test]
    fn host_alias_refused_outside_exposures_for_boxes() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        registry.register(
            BoxRegistration::new("bare", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        let locked = [100, 64, 0, 11];
        registry.register(
            BoxRegistration::new("locked", Ipv4Addr::from(locked), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: None,
                    allow_dns_hosts: None,
                    deny_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                }),
        );
        let laned = [100, 64, 0, 12];
        registry.register(
            BoxRegistration::new("laned", Ipv4Addr::from(laned), Ipv4Addr::LOCALHOST)
                .with_credentialed_upstream(boxes::CredentialedUpstream::default()),
        );
        let table = registry.table();
        let exposed = NodePlaneBaseline::built_in(SUBNET).with_host_exposure(vec![
            crate::net::host_exposures::HostExposure::tcp(3000),
            crate::net::host_exposures::HostExposure::tcp(3999),
            crate::net::host_exposures::HostExposure::tcp(8080),
            crate::net::host_exposures::HostExposure::udp(8080),
        ]);
        let refused = |result: Result<GateAdmit, GateDrop>, port: u16| {
            result
                == Err(GateDrop::HostAlias {
                    src: LEASE,
                    dst_port: port,
                    row: AliasRow::Box,
                })
        };

        for port in [3000, 3999, 8080] {
            assert_eq!(
                alias_verdict(&table, &exposed, LEASE, false, 6, port),
                Ok(GateAdmit::Row),
                "an allow-all box reaches the alias at exposed port {port}"
            );
        }
        assert_eq!(
            alias_verdict(&table, &exposed, LEASE, false, 17, 8080),
            Ok(GateAdmit::Row)
        );
        for port in [2999, 3500, 4000, 22, 53, 443, switch::bep_host::PROXY_PORT] {
            assert!(
                refused(alias_verdict(&table, &exposed, LEASE, false, 6, port), port),
                "the alias at unexposed port {port} is the host-alias drop for a box"
            );
        }
        assert!(
            refused(
                alias_verdict(&table, &exposed, LEASE, false, 17, 3000),
                3000
            ),
            "a TCP entry does not open its port for UDP"
        );
        for (port, holder) in [
            (7654, "the hostname proxy"),
            (
                zoneanswerer::answerer::DEFAULT_ANSWERER_PORT,
                "the answerer",
            ),
            (switch::bep_host::PROXY_PORT, "the Box Egress Proxy"),
        ] {
            let at_listener = NodePlaneBaseline::built_in(SUBNET)
                .with_host_exposure(vec![crate::net::host_exposures::HostExposure::tcp(port)]);
            assert!(
                refused(
                    alias_verdict(&table, &at_listener, LEASE, false, 6, port),
                    port
                ),
                "an exposure at {holder}'s port {port} never opens it to a box"
            );
        }
        assert!(
            refused(alias_verdict(&table, &exposed, LEASE, false, 1, 0), 0),
            "ICMP carries no port and opens nothing"
        );
        assert!(
            refused(
                alias_verdict(
                    &table,
                    &NodePlaneBaseline::built_in(SUBNET),
                    LEASE,
                    false,
                    6,
                    8080
                ),
                8080
            ),
            "with no exposure the alias is closed to a box at every port"
        );
        assert!(
            matches!(
                alias_verdict(&table, &exposed, locked, false, 6, 8080),
                Err(GateDrop::Verdict(_))
            ),
            "a deny-all box's own rules refuse the exposure"
        );
        assert!(
            matches!(
                alias_verdict(
                    &table,
                    &exposed,
                    laned,
                    false,
                    6,
                    switch::bep_host::PROXY_PORT
                ),
                Err(GateDrop::HostAlias {
                    row: AliasRow::Box,
                    ..
                })
            ),
            "a lane opens the proxy's own address, not the alias"
        );
        let proxy = SUBNET.box_egress_proxy_address().octets();
        let to_proxy = ipv4_frame(laned, 6, proxy, switch::bep_host::PROXY_PORT);
        let resolver = ipv4_frame(LEASE, 17, SUBNET.dns_server().octets(), 53);
        for (frame, what) in [(to_proxy, "the lane's proxy"), (resolver, "the resolver")] {
            let summary = sent(&frame);
            assert!(
                guest_verdict(&summary, None, &table, &exposed).is_ok(),
                "{what} stays open at its own address"
            );
        }
    }

    #[test]
    fn host_alias_admits_baseline_for_node_plane_only() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        registry.register(
            BoxRegistration::new("bare", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        assert!(registry.admit_host_ip_box(boxes::SessionId::mint(), None));
        let table = registry.table();
        let node = SUBNET.daemon_ip().octets();
        let alias = Ipv4Addr::from(SUBNET.host_alias().octets());
        let built_in = NodePlaneBaseline::built_in(SUBNET);
        assert_eq!(built_in.phase(), NodeBaselinePhase::InForce);
        let at_alias = built_in.clone().with_cache(vec![format!("{alias}/32")]);

        assert_eq!(
            alias_verdict(&table, &built_in, node, false, 6, 443),
            Err(GateDrop::HostAlias {
                src: node,
                dst_port: 443,
                row: AliasRow::Node,
            }),
            "with no endpoint at the alias the node is closed there"
        );
        assert_eq!(
            alias_verdict(&table, &at_alias, node, false, 6, 443),
            Ok(GateAdmit::Baseline),
            "the node reaches its baseline endpoint at the alias"
        );
        for (proto, port) in [(17, 443), (6, 80), (1, 0)] {
            assert!(
                matches!(
                    alias_verdict(&table, &at_alias, node, false, proto, port),
                    Err(GateDrop::HostAlias {
                        row: AliasRow::Node,
                        ..
                    })
                ),
                "the baseline set opens TCP 443 alone, not protocol {proto} port {port}"
            );
        }
        assert_eq!(
            alias_verdict(&table, &at_alias, node, true, 6, 443),
            Err(GateDrop::HostAlias {
                src: node,
                dst_port: 443,
                row: AliasRow::Cohort,
            }),
            "the host-address cohort never gets the baseline set"
        );
        assert_eq!(
            alias_verdict(&table, &at_alias, LEASE, false, 6, 443),
            Err(GateDrop::HostAlias {
                src: LEASE,
                dst_port: 443,
                row: AliasRow::Box,
            }),
            "a box row never gets the baseline set"
        );
        let exposed = at_alias.with_host_exposure(vec![
            crate::net::host_exposures::HostExposure::tcp(8080),
            crate::net::host_exposures::HostExposure::tcp(443),
        ]);
        for marked in [false, true] {
            assert!(
                alias_verdict(&table, &exposed, node, marked, 6, 8080).is_ok(),
                "a host exposure is open to the node and to the cohort"
            );
        }
        assert_eq!(
            alias_verdict(&table, &exposed, node, false, 6, 443),
            Ok(GateAdmit::Baseline),
            "the node keeps its baseline port"
        );
        for (src, marked, row) in [
            (node, true, AliasRow::Cohort),
            (LEASE, false, AliasRow::Box),
        ] {
            assert_eq!(
                alias_verdict(&table, &exposed, src, marked, 6, 443),
                Err(GateDrop::HostAlias {
                    src,
                    dst_port: 443,
                    row,
                }),
                "an entry at a baseline port never opens it to the {row:?} row"
            );
        }
        let udp_exposed =
            exposed.with_host_exposure(vec![crate::net::host_exposures::HostExposure::udp(443)]);
        for marked in [false, true] {
            assert!(
                alias_verdict(&table, &udp_exposed, node, marked, 17, 443).is_ok(),
                "a UDP exposure at a baseline TCP port is open to the node and the cohort"
            );
        }
        assert_eq!(
            GateDrop::HostAlias {
                src: node,
                dst_port: 0,
                row: AliasRow::Node
            }
            .rule(),
            "host-alias"
        );
    }

    #[test]
    fn host_alias_admits_a_port_the_current_table_opens() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, "[secrets]\n").unwrap();
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("bare", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET).with_host_exposures(
            crate::net::host_exposures::HostExposures::at(config.clone(), Duration::ZERO),
        );
        assert!(
            matches!(
                alias_verdict(&table, &baseline, LEASE, false, 6, 5173),
                Err(GateDrop::HostAlias { .. })
            ),
            "no entry, no opening"
        );
        std::fs::write(
            &config,
            "[secrets]\n\n[host-exposures]\nvite = { proto = \"tcp\", port = 5173 }\n",
        )
        .unwrap();
        assert_eq!(
            alias_verdict(&table, &baseline, LEASE, false, 6, 5173),
            Ok(GateAdmit::Row),
            "the added entry opens its port"
        );
        assert!(
            matches!(
                alias_verdict(&table, &baseline, LEASE, false, 6, 5174),
                Err(GateDrop::HostAlias { .. })
            ),
            "the entry opens its own port alone"
        );
    }

    /// The gate keeps no per-flow state for the alias: the table as it is at each frame decides it.
    #[test]
    fn host_exposure_removal_ends_established_flows() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            "[host-exposures]\ndev = { port = 8080 }\nvite = { proto = \"tcp\", port = 3500 }\n",
        )
        .unwrap();
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("bare", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080]),
        );
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET).with_host_exposures(
            crate::net::host_exposures::HostExposures::at(config.clone(), Duration::ZERO),
        );
        for _ in 0..3 {
            assert_eq!(
                alias_verdict(&table, &baseline, LEASE, false, 6, 8080),
                Ok(GateAdmit::Row),
                "the established flow runs while the entry stands"
            );
        }
        assert_eq!(
            alias_verdict(&table, &baseline, LEASE, false, 6, 3500),
            Ok(GateAdmit::Row)
        );
        std::fs::write(
            &config,
            "[host-exposures]\nvite = { proto = \"tcp\", port = 3500 }\n",
        )
        .unwrap();
        assert_eq!(
            alias_verdict(&table, &baseline, LEASE, false, 6, 8080),
            Err(GateDrop::HostAlias {
                src: LEASE,
                dst_port: 8080,
                row: AliasRow::Box,
            }),
            "the next frame of the established flow is refused"
        );
        assert_eq!(
            alias_verdict(&table, &baseline, LEASE, false, 6, 3500),
            Ok(GateAdmit::Row),
            "the entry that stays keeps its flows"
        );
        std::fs::remove_file(&config).unwrap();
        assert!(
            matches!(
                alias_verdict(&table, &baseline, LEASE, false, 6, 3500),
                Err(GateDrop::HostAlias { .. })
            ),
            "a removed file ends the flows of every entry"
        );
    }

    #[test]
    fn host_alias_exposure_needs_the_box_to_name_the_host() {
        let alias = SUBNET.host_alias().octets();
        let policy = |subnets: Vec<String>, hosts: Vec<&str>| EgressPolicy {
            allow_protocols: None,
            allow_subnets: Some(subnets),
            allow_dns_hosts: Some(hosts.into_iter().map(str::to_string).collect()),
            deny_subnets: None,
        };
        let registry = BoxRegistry::new(SUBNET);
        let unnamed = LEASE;
        let named = [100, 64, 0, 11];
        let covered = [100, 64, 0, 12];
        let dotted = [100, 64, 0, 13];
        for (name, addr, egress) in [
            (
                "unnamed",
                unnamed,
                policy(vec!["10.0.0.0/8".into()], vec!["example.com"]),
            ),
            (
                "named",
                named,
                policy(vec!["10.0.0.0/8".into()], vec!["host.min.internal"]),
            ),
            (
                "covered",
                covered,
                policy(vec![format!("{}/32", Ipv4Addr::from(alias))], vec![]),
            ),
            ("dotted", dotted, policy(vec![], vec!["HOST.min.internal."])),
        ] {
            registry.register(
                BoxRegistration::new(name, Ipv4Addr::from(addr), Ipv4Addr::LOCALHOST)
                    .with_egress_policy(egress),
            );
        }
        let undeclared = [100, 64, 0, 14];
        registry.register(BoxRegistration::new(
            "undeclared",
            Ipv4Addr::from(undeclared),
            Ipv4Addr::LOCALHOST,
        ));
        let table = registry.table();
        let exposed = NodePlaneBaseline::built_in(SUBNET)
            .with_host_exposure(vec![crate::net::host_exposures::HostExposure::tcp(5432)]);

        assert_eq!(
            alias_verdict(&table, &exposed, unnamed, false, 6, 5432),
            Err(GateDrop::HostAlias {
                src: unnamed,
                dst_port: 5432,
                row: AliasRow::Box,
            }),
            "a box that does not name the host never reaches the exposure"
        );
        assert_eq!(
            alias_verdict(&table, &exposed, undeclared, false, 6, 5432),
            Ok(GateAdmit::Row),
            "a box with no egress section reaches the exposure as it reaches a sibling"
        );
        for (src, what) in [
            (named, "by name"),
            (covered, "by a subnet that covers the alias"),
            (dotted, "by the name in any case, with a trailing dot"),
        ] {
            assert_eq!(
                alias_verdict(&table, &exposed, src, false, 6, 5432),
                Ok(GateAdmit::Row),
                "a box that names the host {what} reaches the exposure"
            );
            assert!(
                matches!(
                    alias_verdict(&table, &exposed, src, false, 6, 5433),
                    Err(GateDrop::HostAlias {
                        row: AliasRow::Box,
                        ..
                    })
                ),
                "naming the host {what} opens no other port"
            );
        }
        assert!(
            matches!(
                alias_verdict(
                    &table,
                    &NodePlaneBaseline::built_in(SUBNET),
                    named,
                    false,
                    6,
                    5432
                ),
                Err(GateDrop::HostAlias { .. })
            ),
            "naming the host opens nothing without the table's entry"
        );
    }

    #[test]
    fn zone_name_rule_admits_sibling_lease_under_its_ingress() {
        let policy =
            |subnets: Vec<String>, hosts: Vec<&str>, deny: Option<Vec<String>>| EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(subnets),
                allow_dns_hosts: Some(hosts.into_iter().map(str::to_string).collect()),
                deny_subnets: deny,
            };
        let app = LEASE;
        let web = [100, 64, 0, 11];
        let instance = [100, 64, 0, 12];
        let covered = [100, 64, 0, 13];
        let denied = [100, 64, 0, 14];
        let plain = [100, 64, 0, 15];
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        for (name, addr, egress) in [
            ("app", app, policy(vec![], vec!["Web.min.internal."], None)),
            ("web", web, policy(vec![], vec![], None)),
            ("web-2", instance, policy(vec![], vec![], None)),
            (
                "covered",
                covered,
                policy(
                    vec![format!("{}/32", Ipv4Addr::from(instance))],
                    vec!["web.min.internal"],
                    None,
                ),
            ),
            (
                "denied",
                denied,
                policy(
                    vec![],
                    vec!["web.min.internal"],
                    Some(vec![format!("{}/32", Ipv4Addr::from(web))]),
                ),
            ),
            ("plain", plain, policy(vec![], vec!["example.com"], None)),
        ] {
            registry.register(
                BoxRegistration::new(name, Ipv4Addr::from(addr), Ipv4Addr::LOCALHOST)
                    .with_egress_policy(egress),
            );
        }
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let decide = |src: [u8; 4], dst: [u8; 4], proto: u8, port: u16| {
            guest_verdict(
                &sent(&ipv4_frame(src, proto, dst, port)),
                None,
                &table,
                &baseline,
            )
        };

        for (proto, port) in [(6, 8080), (6, 9999), (17, 5353)] {
            assert_eq!(
                decide(app, web, proto, port),
                Ok(GateAdmit::Row),
                "the named box's lease is reached by the name, and its ingress decides \
                 the port in the guest"
            );
        }
        assert_eq!(
            decide(app, instance, 6, 8080),
            Err(GateDrop::BoxName {
                src: app,
                dst: instance,
                dst_port: 8080,
            }),
            "a parallel instance the list does not name is refused"
        );
        assert_eq!(
            decide(covered, instance, 6, 8080),
            Ok(GateAdmit::Row),
            "allow_subnets that covers the instance's lease still reaches it"
        );
        assert!(
            matches!(decide(denied, web, 6, 8080), Err(GateDrop::Verdict(_))),
            "deny_subnets decides ahead of the name"
        );
        assert!(
            matches!(
                decide(plain, web, 6, 8080),
                Err(GateDrop::Verdict(DropReason::UndeclaredSubnet { .. }))
            ),
            "a box that names no box keeps the row's own drop"
        );
        assert_eq!(
            GateDrop::BoxName {
                src: app,
                dst: instance,
                dst_port: 8080
            }
            .rule(),
            "box-name"
        );

        let (log, _guard) = capture_log();
        let limiter = DropLimiter::new();
        assert!(limiter.warn_box_name(
            app,
            Who::of(&table, Some(app)),
            instance,
            Who::of(&table, Some(instance)),
            Some(8080),
        ));
        let logged = log.contents();
        for expected in [
            "source=100.64.0.9",
            "destination=100.64.0.12",
            "port=8080",
            "box=\"app\"",
            "box_id=",
            "target=\"web-2\"",
            "rule_matched=\"box-name\"",
        ] {
            assert!(
                logged.contains(expected),
                "missing {expected:?} in: {logged}"
            );
        }
    }

    #[test]
    fn host_exposure_on_minimal_listener_port_refused() {
        let (log, _guard) = capture_log();
        let drawn = 41234;
        let answerer = zoneanswerer::answerer::DEFAULT_ANSWERER_PORT;
        let proxy = switch::bep_host::PROXY_PORT;
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            format!(
                "[host-exposures]\n\
                 web = {{ port = 5173 }}\n\
                 hp = {{ port = {drawn} }}\n\
                 ans = {{ proto = \"udp\", port = {answerer} }}\n\
                 bep = {{ port = {proxy} }}\n\
                 fetch = {{ port = 443 }}\n"
            ),
        )
        .unwrap();
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(drawn);
        registry.register(BoxRegistration::new(
            "bare",
            Ipv4Addr::from(LEASE),
            Ipv4Addr::LOCALHOST,
        ));
        let table = registry.table();
        let alias = Ipv4Addr::from(SUBNET.host_alias().octets());
        let baseline = NodePlaneBaseline::built_in(SUBNET)
            .with_cache(vec![format!("{alias}/32")])
            .with_host_exposures(crate::net::host_exposures::HostExposures::at(
                config,
                Duration::ZERO,
            ));

        assert_eq!(
            alias_verdict(&table, &baseline, LEASE, false, 6, 5173),
            Ok(GateAdmit::Row),
            "an entry at a free port opens"
        );
        for (proto, port) in [(6, drawn), (17, answerer), (6, proxy), (6, 443)] {
            for _ in 0..2 {
                assert_eq!(
                    alias_verdict(&table, &baseline, LEASE, false, proto, port),
                    Err(GateDrop::HostAlias {
                        src: LEASE,
                        dst_port: port,
                        row: AliasRow::Box,
                    }),
                    "the entry at Minimal's port {port} is refused"
                );
            }
        }
        let logged = log.contents();
        for (entry, holder) in [
            ("hp", "the hostname proxy"),
            ("ans", "the box-name answerer"),
            ("bep", "the Box Egress Proxy"),
            (
                "fetch",
                "a node-plane baseline endpoint at host.min.internal",
            ),
        ] {
            let line = format!("entry={entry} ");
            let lines: Vec<&str> = logged
                .lines()
                .filter(|line| line.contains("refused a host exposure"))
                .filter(|l| l.contains(&line))
                .collect();
            assert_eq!(lines.len(), 1, "the load names {entry} once: {logged}");
            assert!(
                lines[0].contains(&format!("holder=\"{holder}\"")),
                "the refusal of {entry} names {holder}: {logged}"
            );
        }
        assert!(
            !logged.contains("entry=web "),
            "the open entry is not refused: {logged}"
        );
        assert_eq!(
            alias_verdict(
                &table,
                &baseline,
                SUBNET.daemon_ip().octets(),
                false,
                6,
                443
            ),
            Ok(GateAdmit::Baseline),
            "the node keeps its own baseline endpoint"
        );
    }

    #[test]
    fn host_exposure_shadowed_by_a_later_minimal_listener() {
        let (log, _guard) = capture_log();
        let port = 41001;
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            format!("[host-exposures]\ndev = {{ port = {port} }}\n"),
        )
        .unwrap();
        let registry = BoxRegistry::new(SUBNET);
        registry.register(BoxRegistration::new(
            "bare",
            Ipv4Addr::from(LEASE),
            Ipv4Addr::LOCALHOST,
        ));
        let baseline = NodePlaneBaseline::built_in(SUBNET).with_host_exposures(
            crate::net::host_exposures::HostExposures::at(config, Duration::ZERO),
        );
        assert_eq!(
            alias_verdict(&registry.table(), &baseline, LEASE, false, 6, port),
            Ok(GateAdmit::Row),
            "the entry opens while no listener holds its port"
        );
        registry.register_node_namespace(port);
        let table = registry.table();
        for _ in 0..3 {
            assert_eq!(
                alias_verdict(&table, &baseline, LEASE, false, 6, port),
                Err(GateDrop::HostAlias {
                    src: LEASE,
                    dst_port: port,
                    row: AliasRow::Box,
                }),
                "the listener shadows the entry from the next flow on"
            );
        }
        let logged = log.contents();
        let shadowed: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("now holds the port of a host exposure"))
            .collect();
        assert_eq!(shadowed.len(), 1, "the log records it once: {logged}");
        assert!(
            shadowed[0].contains("entry=dev ")
                && shadowed[0].contains("holder=\"the hostname proxy\""),
            "the record names the entry and the listener: {logged}"
        );
        assert!(
            !logged.contains("refused a host exposure"),
            "a shadowed entry is not a load refusal: {logged}"
        );
    }

    #[tokio::test]
    async fn unenrolled_baseline_set_from_helper_enumeration() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        registry.register(
            BoxRegistration::new("locked", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        let node_addr = baseline.node_addr();
        let cache_name = crate::net::baseline::DAEMON_CACHE_ENDPOINT;
        let cache_addr = Ipv4Addr::new(203, 0, 113, 10);
        let mut h =
            gate_over_with_node_baseline(registry, UNREGISTERED_SOURCE_PHASE, baseline).await;

        wait_for_log(&h.log, "node-plane baseline set").await;
        let logged = h.log.contents();
        for term in [
            "registry=github.com",
            "cache=cache.minimal.dev",
            "node_baseline_phase=\"in force\"",
            "node_addr=100.64.255.253",
        ] {
            assert!(
                logged.contains(term),
                "the start-up line carries {term}, got: {logged}"
            );
        }
        for gone in ["box_marked_node_frames", "can still bypass"] {
            assert!(
                !logged.contains(gone),
                "the start-up line names no interim ({gone}), got: {logged}"
            );
        }

        let undeclared = ipv4_frame(LEASE, 6, [1, 2, 3, 4], 80);
        let marker = dns_pins::tests::udp_payload_frame(
            Ipv4Addr::from(LEASE),
            40000,
            SUBNET.dns_server(),
            53,
            &dns_pins::tests::dns_query_of(&[(
                dns_pins::tests::qname("web.min.internal."),
                hickory_proto::rr::RecordType::A,
            )]),
        );
        send_frame(&mut h.guest, &undeclared).await;
        send_frame(&mut h.guest, &marker).await;
        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(
            seen, marker,
            "the deny-all box's undeclared frame never reached the switch; the marker did"
        );

        let early_fetch = ipv4_frame(node_addr, 6, cache_addr.octets(), 443);
        send_frame(&mut h.guest, &early_fetch).await;
        let query = query_from(Ipv4Addr::from(node_addr), 40000, cache_name);
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the unpinned fetch never reached the switch; the daemon's own query did"
        );
        wait_for_log(&h.log, "egress-node-plane-unpinned").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("source=100.64.255.253")
                && logged.contains("destination=203.0.113.10")
                && logged.contains("no baseline entry pinned"),
            "the drop line names a node-plane frame refused for want of a pin, got: {logged}"
        );

        let reply = answer_toward(Ipv4Addr::from(node_addr), 40000, cache_name, cache_addr);
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the daemon in full"
        );
        wait_for_log(&h.log, "pinned a node-plane baseline entry's addresses").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("entry=cache")
                && logged.contains("addresses=[203.0.113.10]")
                && logged.contains("lookup_source=100.64.255.253"),
            "the pin line names the entry, the addresses and the lookup's source, got: {logged}"
        );

        let fetch = ipv4_frame(node_addr, 6, cache_addr.octets(), 443);
        send_frame(&mut h.guest, &fetch).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            fetch,
            "the daemon's own fetch reaches the switch as it was sent"
        );

        let registry_name = crate::net::baseline::DAEMON_REGISTRY_ENDPOINT;
        let registry_addr = Ipv4Addr::new(203, 0, 113, 20);
        let registry_query = query_from(Ipv4Addr::from(node_addr), 40001, registry_name);
        send_frame(&mut h.guest, &registry_query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            registry_query,
            "the daemon's own query for the registry's name reaches the switch"
        );
        let registry_reply = answer_toward(
            Ipv4Addr::from(node_addr),
            40001,
            registry_name,
            registry_addr,
        );
        send_frame(&mut h.switch, &registry_reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            registry_reply,
            "the registry's reply reaches the daemon in full"
        );
        wait_for_log(&h.log, "entry=registry").await;
        let registry_fetch = ipv4_frame(node_addr, 6, registry_addr.octets(), 443);
        send_frame(&mut h.guest, &registry_fetch).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            registry_fetch,
            "the daemon's own fetch from the registry reaches the switch as it was sent"
        );

        let out_of_set = ipv4_frame(node_addr, 6, [8, 8, 8, 8], 443);
        send_frame(&mut h.guest, &out_of_set).await;
        send_frame(&mut h.guest, &fetch).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            fetch,
            "the daemon's out-of-set frame never reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;
    }

    #[test]
    fn drop_limiter_rate_limits_per_source_and_rule() {
        let limiter = DropLimiter::new();
        let t0 = Instant::now();
        let src = [100, 64, 0, 9];

        assert_eq!(
            limiter.should_warn_at(Some(src), "egress-undeclared-subnet", t0),
            WarnDecision::Named
        );
        assert_eq!(
            limiter.should_warn_at(
                Some(src),
                "egress-undeclared-subnet",
                t0 + Duration::from_millis(10)
            ),
            WarnDecision::Silent
        );
        assert_eq!(
            limiter.should_warn_at(Some([100, 64, 0, 10]), "egress-undeclared-subnet", t0),
            WarnDecision::Named
        );
        assert_eq!(
            limiter.should_warn_at(Some(src), "egress-foreign-source", t0),
            WarnDecision::Named
        );
        assert_eq!(
            limiter.should_warn_at(None, "egress-ipv6", t0),
            WarnDecision::Named
        );
        assert_eq!(
            limiter.should_warn_at(None, "egress-undeclared-ethertype", t0),
            WarnDecision::Named
        );
        assert_eq!(
            limiter.should_warn_at(None, "egress-ipv6", t0 + Duration::from_millis(10)),
            WarnDecision::Silent
        );
        assert_eq!(
            limiter.should_warn_at(
                Some(src),
                "egress-undeclared-subnet",
                t0 + DROP_WARN_MIN_INTERVAL
            ),
            WarnDecision::Named
        );
    }

    #[test]
    fn proxy_opening_drop_line_is_rate_limited_per_box() {
        let limiter = DropLimiter::new();
        assert!(limiter.warn_proxy_opening([100, 64, 0, 10], Some("web"), 7654));
        assert!(!limiter.warn_proxy_opening([100, 64, 0, 10], Some("web"), 7654));
        assert!(limiter.warn_proxy_opening([100, 64, 0, 11], Some("api"), 7654));
    }

    /// The window table is bounded because the source address it keys by is the dropped frame's
    /// own bytes, which a hostile guest chooses. Flooding spoofed addresses must not grow host
    /// memory per frame.
    #[test]
    fn drop_limiter_bounds_its_source_table() {
        let limiter = DropLimiter::new();
        let t0 = Instant::now();
        let rule = "egress-unknown-source";
        let source = |i: usize| u32::try_from(i).expect("an index fits a u32").to_be_bytes();

        for i in 0..DROP_WARN_MAX_TRACKED_PAIRS {
            assert_eq!(
                limiter.should_warn_at(Some(source(i)), rule, t0),
                WarnDecision::Named,
                "pair {i} takes a window of its own while the table has room"
            );
        }
        assert_eq!(
            limiter.should_warn_at(Some(source(DROP_WARN_MAX_TRACKED_PAIRS)), rule, t0),
            WarnDecision::Overflow,
            "past the cap a new pair folds into the rule's shared line"
        );
        assert_eq!(
            limiter.should_warn_at(Some(source(DROP_WARN_MAX_TRACKED_PAIRS + 1)), rule, t0),
            WarnDecision::Silent,
            "the rule's shared line is rate-limited like any other"
        );
        let windows = || {
            limiter
                .last
                .lock()
                .expect("the limiter's lock is held only across this read")
                .len()
        };
        assert!(
            windows() <= DROP_WARN_MAX_TRACKED_PAIRS + 1,
            "a flood of distinct sources added no window per frame: {} windows",
            windows()
        );
        assert_eq!(
            limiter.should_warn_at(Some(source(0)), rule, t0 + Duration::from_millis(10)),
            WarnDecision::Silent,
            "a held pair is still rate-limited by its own window"
        );
        assert_eq!(
            limiter.should_warn_at(
                Some(source(DROP_WARN_MAX_TRACKED_PAIRS + 2)),
                rule,
                t0 + DROP_WARN_MIN_INTERVAL
            ),
            WarnDecision::Named,
            "stale windows make room; a new source gets its own line again"
        );
        assert_eq!(windows(), 1, "the stale windows were pruned, not kept");
    }

    /// The dictionary's name is a guest's bytes, so a cut inside a multi-byte character must not
    /// panic the warn path.
    #[test]
    fn render_record_cuts_names_on_a_char_boundary() {
        let dictionary = |name: String| vec![name];
        let mut names = vec![format!("{}日", "x".repeat(63)), "é".repeat(32)];
        names.extend((0..=MAX_NAMED_TARGET).map(|run| format!("{}日", "x".repeat(run))));
        names.extend((1..=MAX_NAMED_TARGET).map(|run| "é".repeat(run)));
        for name in names {
            let bytes = name.len();
            let named = render_record(Record::Name(0), &dictionary(name));
            assert!(
                named.len() <= MAX_NAMED_TARGET,
                "a {bytes}-byte name renders to at most the bound, got {} bytes",
                named.len()
            );
            assert!(
                named.starts_with("name \""),
                "the render keeps the name's prefix: {named:?}"
            );
            assert!(
                std::str::from_utf8(named.as_bytes()).is_ok(),
                "a cut render is valid UTF-8: {named:?}"
            );
        }
    }

    #[tokio::test]
    async fn switch_request_refused_and_logged() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"local":"127.0.0.1:9999","remote":"100.64.0.9:8080","protocol":"tcp"}"#;
        let request = daemon_request("/services/forwarder/expose", body);
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(&request)
            .await
            .expect("writing the expose");

        wait_for_log(&h.log, UNDECLARED_PUBLISH_RECORD_RULE).await;
        let logged = h.log.contents();
        assert!(
            logged.contains("rule_matched=\"egress-undeclared-publish-record\""),
            "the refusal names its own class, got: {logged}"
        );
        assert!(
            logged.contains("source=100.64.0.9"),
            "the refusal names the address it was at, got: {logged}"
        );
        assert!(
            logged.contains("port_or_name=port 9999"),
            "the refusal names the port it was refused for, got: {logged}"
        );
        assert!(
            logged.contains("does not admit"),
            "the refusal names the reason, got: {logged}"
        );
        assert!(
            !logged.contains(UNREGISTERED_PUBLISH_RULE),
            "a refusal is not an interim admission, got: {logged}"
        );

        expect_switch_closed(&mut h.switch, "a refused publish").await;
        expect_teardown(&mut h.guest).await;
    }

    /// The publish decision's record is the host-side listener, so a mapping whose two ends differ
    /// publishes when the row declares the listener. The inside end is decided by the target's
    /// in-guest ingress rules.
    #[tokio::test]
    async fn a_mapping_whose_ends_differ_publishes_when_the_listener_is_declared() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"local":"127.0.0.1:8080","remote":"100.64.0.9:18080","protocol":"tcp"}"#;
        let request = daemon_request("/services/forwarder/expose", body);
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(&request)
            .await
            .expect("writing the expose");
        let mut spoken = vec![0u8; request.len()];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(
            spoken, request,
            "the declared listener's publish reached the switch whole"
        );
    }

    /// An own-address box's ingress exposes name the box's own leased loopback address, not
    /// `127.0.0.1`. Its teardown carries the same `local` and is refused as a retraction, not as a
    /// body the gate cannot parse.
    #[tokio::test]
    async fn an_expose_on_the_boxs_leased_loopback_publishes_when_the_listener_is_declared() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"local":"127.0.64.9:8080","remote":"100.64.0.9:18080","protocol":"tcp"}"#;
        let expose = daemon_request("/services/forwarder/expose", body);
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(&expose)
            .await
            .expect("writing the expose");
        let mut spoken = vec![0u8; expose.len()];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(
            spoken, expose,
            "the publish on the box's leased loopback reached the switch whole"
        );

        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        h.switch
            .write_all(answer)
            .await
            .expect("writing gvproxy's answer");
        let mut seen = vec![0u8; answer.len()];
        read_within(&mut h.guest, &mut seen).await;
        assert_eq!(
            seen, answer,
            "the publish's answer reaches the guest verbatim"
        );

        let body = br#"{"local":"127.0.64.9:8080","protocol":"tcp"}"#;
        let unexpose = daemon_request("/services/forwarder/unexpose", body);
        let (mut guest, mut switch) = connect_control(&h).await;
        guest
            .write_all(&unexpose)
            .await
            .expect("writing the retraction");
        wait_for_log(&h.log, UNDECLARED_RETRACT_RULE).await;
        let logged = h.log.contents();
        assert!(
            logged.contains("rule_matched=\"egress-undeclared-retract\"")
                && logged.contains("source=100.64.0.9")
                && logged.contains("port_or_name=port 8080"),
            "the teardown on the leased loopback is decided at its address, got: {logged}"
        );
        assert!(
            !logged.contains(MALFORMED_PUBLISH_RULE),
            "neither the publish nor its teardown was refused as malformed, got: {logged}"
        );
        expect_switch_closed(&mut switch, "a refused retraction").await;
        expect_teardown(&mut guest).await;
    }

    /// A range probe round's bind and release reach the switch though no row holds the probe's
    /// placeholder remote. Refusing them would make the guest treat the range as absent.
    #[tokio::test]
    async fn a_range_probe_round_reaches_the_switch_with_no_row_behind_it() {
        let h = gate_connected(BoxRegistry::new(SUBNET)).await;
        relayed_and_answered(&h, &probe_round("127.0.64.1", true)).await;
        relayed_and_answered(&h, &probe_round("127.0.64.1", false)).await;
    }

    fn probe_round(address: &str, expose: bool) -> Vec<u8> {
        let local = format!("{address}:{}", switch::loopback::RANGE_PROBE_PORT);
        let (path, body) = if expose {
            (
                "/services/forwarder/expose",
                format!(
                    r#"{{"local":"{local}","remote":"{}","protocol":"tcp"}}"#,
                    switch::loopback::RANGE_PROBE_REMOTE
                ),
            )
        } else {
            (
                "/services/forwarder/unexpose",
                format!(r#"{{"local":"{local}","protocol":"tcp"}}"#),
            )
        };
        control_request(path, &body)
    }

    fn control_request(path: &str, body: &str) -> Vec<u8> {
        daemon_request(path, body.as_bytes())
    }

    /// Gvproxy's Go decoder matches a key without regard to case and lets a repeated key win, so a
    /// probe body with a key beyond the round's own fields could bind what the gate never checked.
    #[tokio::test]
    async fn a_probe_round_with_a_key_beyond_its_own_fields_is_refused() {
        let h = gate_connected(BoxRegistry::new(SUBNET)).await;
        let port = switch::loopback::RANGE_PROBE_PORT;
        let remote = switch::loopback::RANGE_PROBE_REMOTE;
        for body in [
            format!(
                r#"{{"local":"127.0.64.5:{port}","remote":"{remote}","protocol":"tcp","LOCAL":"0.0.0.0:2222","REMOTE":"10.0.0.1:22"}}"#
            ),
            format!(
                r#"{{"local":"0.0.0.0:2222","local":"127.0.64.5:{port}","remote":"{remote}","protocol":"tcp"}}"#
            ),
            format!(
                r#"{{"local":"127.0.64.5:{port}","remote":"{remote}","protocol":"tcp","extra":1}}"#
            ),
        ] {
            let refused =
                answered_unrelayed(&h, &control_request("/services/forwarder/expose", &body)).await;
            assert!(
                refused.starts_with("HTTP/1.1 400 "),
                "{body} is refused with an HTTP refusal, got: {refused}"
            );
        }
        let release = format!(r#"{{"local":"127.0.64.5:{port}","protocol":"tcp","Local":"x"}}"#);
        let refused = answered_unrelayed(
            &h,
            &control_request("/services/forwarder/unexpose", &release),
        )
        .await;
        assert!(
            refused.starts_with("HTTP/1.1 400 "),
            "a release with a case variant is refused too, got: {refused}"
        );
        relayed_and_answered(&h, &probe_round("127.0.64.5", true)).await;
    }

    #[tokio::test]
    async fn an_admitted_probe_round_is_relayed_as_its_canonical_request() {
        let h = gate_connected(BoxRegistry::new(SUBNET)).await;
        let port = switch::loopback::RANGE_PROBE_PORT;
        let body = format!(
            r#"{{ "protocol": "tcp", "remote": "{}", "local": "127.0.64.5:{port}" }}"#,
            switch::loopback::RANGE_PROBE_REMOTE
        );
        let mut sent = b"POST /services/forwarder/expose HTTP/1.1\r\nHost: x\r\n".to_vec();
        sent.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        sent.extend_from_slice(body.as_bytes());
        let canonical = probe_round("127.0.64.5", true);
        assert_ne!(sent, canonical);
        assert_eq!(
            canonical,
            super::canonical_probe_request(super::ControlVerb::Expose, ([127, 0, 64, 5], port)),
            "the gate's canonical request is the guest daemon's own spelling"
        );

        let (mut guest, mut switch) = connect_control(&h).await;
        guest.write_all(&sent).await.expect("writing the round");
        let mut spoken = vec![0u8; canonical.len()];
        read_within(&mut switch, &mut spoken).await;
        assert_eq!(
            String::from_utf8_lossy(&spoken),
            String::from_utf8_lossy(&canonical),
            "the switch reads the canonical request, not the guest's bytes"
        );
    }

    /// The body shapes the daemon's own client sends, each with the keys its strict read takes.
    const STRICT_SHAPES: [(ControlVerb, &str, &[&str]); 3] = [
        (
            ControlVerb::Expose,
            r#"{"local":"127.0.0.1:8080","remote":"100.64.0.9:18080","protocol":"tcp"}"#,
            &["local", "remote", "protocol"],
        ),
        (
            ControlVerb::Unexpose,
            r#"{"local":"127.0.0.1:8080","protocol":"tcp"}"#,
            &["local", "protocol"],
        ),
        (
            ControlVerb::DnsAdd,
            r#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}]}"#,
            &["name", "records"],
        ),
    ];

    fn strict_read(verb: ControlVerb, body: &str) -> Option<Vec<u8>> {
        super::canonical_control_body(verb, body.as_bytes())
    }

    /// The spellings of `key` that gvproxy's Go decoder takes and the derived reader does not: the
    /// case folds, the Unicode fold of `s`, and a letter escaped. Go's other non-ASCII fold, the
    /// Kelvin sign for `k`, is unused because no key of the daemon's shapes has a `k`.
    fn key_spellings(key: &str) -> Vec<String> {
        let mut letters = key.chars();
        let first = letters.next().expect("a key has a letter");
        let rest: String = letters.collect();
        let last = key.len() - 1;
        let mut spellings = vec![
            key.to_string(),
            key.to_ascii_uppercase(),
            format!("{}{rest}", first.to_ascii_uppercase()),
            format!("{}{}", &key[..last], key[last..].to_ascii_uppercase()),
            format!("\\u{:04x}{rest}", u32::from(first)),
        ];
        assert!(
            !key.contains('k'),
            "{key}: a key with a `k` needs its Kelvin-sign fold"
        );
        if key.contains('s') {
            spellings.push(key.replace('s', "\u{17f}"));
        }
        spellings
    }

    #[test]
    fn a_control_body_beyond_the_daemons_shape_has_no_strict_read() {
        for (verb, body, keys) in STRICT_SHAPES {
            let open = &body[1..];
            let close = &body[..body.len() - 1];
            let mut refused: Vec<String> = Vec::new();
            for key in keys {
                let value = if *key == "records" {
                    r#"[{"name":"evil","ip":"10.0.0.1"}]"#
                } else {
                    r#""0.0.0.0:2222""#
                };
                for spelling in key_spellings(key) {
                    refused.push(format!(r#"{{"{spelling}":{value},{open}"#));
                    refused.push(format!(r#"{close},"{spelling}":{value}}}"#));
                }
                let mut fields: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_str(body).expect("the fixture is JSON");
                fields.insert((*key).to_string(), serde_json::Value::from(6));
                refused.push(serde_json::Value::Object(fields.clone()).to_string());
                fields.remove(*key);
                refused.push(serde_json::Value::Object(fields).to_string());
            }
            refused.push(format!(r#"{close},"extra":1}}"#));
            refused.push(format!("{close},}}"));
            refused.push(format!("/* a comment */{body}"));
            refused.push(format!("{body}{body}"));
            refused.push(format!("{body}x"));
            refused.push(format!("[{body}]"));
            refused.push(String::new());
            refused.extend((0..body.len()).map(|end| body[..end].to_string()));
            for refused in refused {
                assert!(
                    strict_read(verb, &refused).is_none(),
                    "{verb:?} {refused} has no strict read"
                );
            }
        }
        // A record's `regexp` would answer every name it matches and a zone's default address every
        // name the zone holds, so the gate relays neither in any spelling.
        for refused in [
            r#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9","regexp":".*"}]}"#,
            r#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9","Regexp":".*"}]}"#,
            r#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9","IP":"10.0.0.1"}]}"#,
            r#"{"name":"min.internal.","records":[{"name":"web","name":"evil","ip":"100.64.0.9"}]}"#,
            r#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}],"defaultIP":"10.0.0.1"}"#,
            r#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}],"Name":"com."}"#,
            r#"{"name":"min.internal.","records":[["web","100.64.0.9"]]}"#,
            r#"{"name":null,"records":[{"name":"web","ip":"100.64.0.9"}]}"#,
        ] {
            assert!(
                strict_read(ControlVerb::DnsAdd, refused).is_none(),
                "{refused} has no strict read"
            );
        }
        // A struct spelled as an array of its fields is the derived reader's
        // own leniency, never the daemon's spelling.
        let array = r#"["127.0.0.1:8080","100.64.0.9:18080","tcp"]"#;
        assert!(
            strict_read(ControlVerb::Expose, array).is_none(),
            "an expose spelled as an array has no strict read"
        );
    }

    #[test]
    fn a_strict_read_rebuilds_the_daemons_own_spelling() {
        for (verb, body, _) in STRICT_SHAPES {
            assert_eq!(
                strict_read(verb, body).as_deref(),
                Some(body.as_bytes()),
                "{verb:?}: the daemon's own spelling is its own canonical form"
            );
            let (_, path) = CONTROL_VERBS
                .into_iter()
                .find(|(listed, _)| *listed == verb)
                .expect("every verb is on the allow-list");
            let written = super::canonical_control_request(verb, body.as_bytes());
            let daemon = daemon_request(&String::from_utf8_lossy(path), body.as_bytes());
            assert_eq!(
                String::from_utf8_lossy(&written),
                String::from_utf8_lossy(&daemon),
                "{verb:?}: the gate writes the daemon's own request"
            );
        }
        let (_, expose, _) = STRICT_SHAPES[0];
        let (_, unexpose, _) = STRICT_SHAPES[1];
        let (_, zone, _) = STRICT_SHAPES[2];
        for (verb, sent, canonical) in [
            (
                ControlVerb::Expose,
                r#" { "protocol" : "tcp", "remote" : "100.64.0.9:18080", "local" : "127.0.0.1:8080" } "#,
                expose,
            ),
            (
                ControlVerb::Unexpose,
                r#"{"loc\u0061l":"127.0.0.1:8080","protocol":"tcp"}"#,
                unexpose,
            ),
            (
                ControlVerb::DnsAdd,
                "{\"records\":[\n  {\"ip\":\"100.64.0.9\",\"name\":\"web\"}\n],\"name\":\"min.internal.\"}",
                zone,
            ),
        ] {
            let read = strict_read(verb, sent).expect("the same fields have a strict read");
            assert_eq!(
                String::from_utf8_lossy(&read),
                canonical,
                "{verb:?} {sent} is rebuilt in the daemon's own spelling"
            );
            let again = super::canonical_control_body(verb, &read);
            assert_eq!(
                again.as_deref(),
                Some(read.as_slice()),
                "{verb:?}: a canonical body's strict read is itself"
            );
        }
    }

    #[tokio::test]
    async fn a_control_request_beyond_the_daemons_shape_is_refused_unrelayed() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let h = gate_connected(registry).await;
        for (path, body) in [
            (
                "/services/forwarder/expose",
                r#"{"local":"127.0.0.1:8080","remote":"100.64.0.9:18080","protocol":"tcp","LOCAL":"0.0.0.0:2222"}"#,
            ),
            (
                "/services/forwarder/expose",
                r#"{"local":"127.0.0.1:8080","remote":"100.64.0.9:18080","protocol":"tcp","REMOTE":"10.0.0.1:22"}"#,
            ),
            (
                "/services/forwarder/expose",
                r#"{"local":"127.0.0.1:8080","remote":"100.64.0.9:18080","protocol":"tcp","local":"0.0.0.0:2222"}"#,
            ),
            (
                "/services/forwarder/expose",
                r#"{"local":"127.0.0.1:8080","remote":"100.64.0.9:18080","protocol":"tcp",}"#,
            ),
            (
                "/services/forwarder/expose",
                r#"{"local":"127.0.0.1:8080","remote":"100.64.0.9:18080","protocol":"tcp"}{"local":"0.0.0.0:2222","remote":"10.0.0.1:22","protocol":"tcp"}"#,
            ),
            (
                "/services/forwarder/unexpose",
                r#"{"local":"127.0.0.1:8080","protocol":"tcp","Local":"127.0.0.1:9999"}"#,
            ),
            (
                "/services/dns/add",
                r#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9","regexp":".*"}]}"#,
            ),
            (
                "/services/dns/add",
                r#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"}],"defaultIP":"10.0.0.1"}"#,
            ),
        ] {
            let refused = answered_unrelayed(&h, &daemon_request(path, body.as_bytes())).await;
            assert!(
                refused.starts_with("HTTP/1.1 400 "),
                "{body} is refused with an HTTP refusal, got: {refused}"
            );
        }
        wait_for_log(&h.log, MALFORMED_PUBLISH_RULE).await;
        relayed_and_answered(
            &h,
            &expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp"),
        )
        .await;
    }

    #[tokio::test]
    async fn an_admitted_control_request_is_relayed_as_its_canonical_request() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let h = gate_connected(registry).await;
        let body =
            r#"{ "protocol": "tcp", "remote": "100.64.0.9:18080", "local": "127.0.0.1:8080" }"#;
        let mut sent =
            b"POST /services/forwarder/expose HTTP/1.1\r\nHost: x\r\nX-Guest: 1\r\n".to_vec();
        sent.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        sent.extend_from_slice(body.as_bytes());
        let canonical = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        assert_ne!(sent, canonical);

        let (mut guest, mut switch) = connect_control(&h).await;
        guest.write_all(&sent).await.expect("writing the expose");
        let mut spoken = vec![0u8; canonical.len()];
        read_within(&mut switch, &mut spoken).await;
        assert_eq!(
            String::from_utf8_lossy(&spoken),
            String::from_utf8_lossy(&canonical),
            "the switch reads the canonical request, not the guest's bytes"
        );
        let answer = super::forward_revoke::bound_answer();
        switch
            .write_all(answer)
            .await
            .expect("writing gvproxy's answer");
        let mut seen = vec![0u8; answer.len()];
        read_within(&mut guest, &mut seen).await;
        assert_eq!(seen, answer, "the answer reaches the guest verbatim");
    }

    /// gvproxy files records under the zone a zone-add names and answers every query ending in it,
    /// so the decision reads it.
    #[tokio::test]
    async fn a_zone_add_naming_a_zone_other_than_the_box_zone_is_refused() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let h = gate_connected(registry).await;
        for zone in [
            "com.",
            ".",
            "",
            "MIN.INTERNAL.",
            "min.internal",
            "web.min.internal.",
        ] {
            let body = format!(
                r#"{{"name":"{zone}","records":[{{"name":"web","ip":"100.64.0.9"}},{{"name":"web.github","ip":"100.64.0.9"}}]}}"#
            );
            assert!(
                strict_read(ControlVerb::DnsAdd, &body).is_some(),
                "{body}: the zone's name is the decision's to refuse, not the strict read's"
            );
            let (mut guest, mut switch) = connect_control(&h).await;
            guest
                .write_all(&daemon_request("/services/dns/add", body.as_bytes()))
                .await
                .expect("writing the zone-add");
            expect_switch_closed(&mut switch, &format!("a zone-add in {zone:?}")).await;
            expect_teardown(&mut guest).await;
        }
        wait_for_log(&h.log, MALFORMED_PUBLISH_RULE).await;
        relayed_and_answered(
            &h,
            &daemon_request(
                "/services/dns/add",
                br#"{"name":"min.internal.","records":[{"name":"web","ip":"100.64.0.9"},{"name":"web.github","ip":"100.64.0.9"}]}"#,
            ),
        )
        .await;
    }

    fn zone_add_in(zone: &str) -> String {
        serde_json::json!({
            "name": zone,
            "records": [{"name": "web", "ip": "100.64.0.9"}],
        })
        .to_string()
    }

    /// A refused value is the guest's, so the refusal line names it bounded and escaped: a control
    /// character cannot break the line or forge one.
    #[test]
    fn a_refused_zone_name_is_named_bounded_and_escaped() {
        use super::{MAX_LOGGED_WHAT, loggable_what};
        use std::borrow::Cow;
        for plain in [
            "port 9999",
            "127.0.0.2:8080",
            "100.64.0.9",
            "min.internal.",
            "name web",
            "",
        ] {
            assert!(
                matches!(loggable_what(plain), Cow::Borrowed(named) if named == plain),
                "{plain:?} is named as it is"
            );
        }
        for posed in [
            "x rule_matched=\"egress-control-upgrade\"",
            "name \"web\"",
            "a=b",
            "back\\slash",
        ] {
            let named = loggable_what(posed);
            assert_eq!(named, format!("{posed:?}"), "{posed:?} is escaped whole");
            assert!(
                named.starts_with('"')
                    && named.ends_with('"')
                    && !named[1..named.len() - 1].contains("\" "),
                "{posed:?} is one quoted token: {named:?}"
            );
        }
        let refused = |zone: &str| {
            let mut dictionary = Vec::new();
            match super::summarize_dns_add(zone_add_in(zone).as_bytes(), &mut dictionary) {
                Err(refused) => refused,
                Ok(_) => panic!("a zone-add in {zone:?} summarized"),
            }
        };

        let forged = "evil.\nWARN refused nothing rule_matched=\"forged\"";
        let refusal = refused(forged);
        assert_eq!(refusal.rule, MALFORMED_PUBLISH_RULE);
        assert_eq!(
            refusal.what.as_deref(),
            Some(forged),
            "the refusal keeps the name"
        );
        let named = loggable_what(forged);
        assert_eq!(
            named,
            format!("{forged:?}"),
            "within the bound it is escaped whole"
        );
        assert!(
            !named.contains('\n'),
            "an escaped name has no newline: {named:?}"
        );
        for control in ["\r", "\u{0}", "\u{1b}", "\u{7f}", "\u{85}", "\u{2028}"] {
            let name = format!("web{control}min.internal.");
            let named = loggable_what(&name);
            assert!(
                !named.chars().any(|c| c.is_control() || c == '\u{2028}'),
                "{name:?} is named with no raw control character: {named:?}"
            );
        }

        let long = format!("{}.", "a".repeat(7000));
        let refusal = refused(&long);
        assert_eq!(
            refusal.what.as_deref(),
            Some(long.as_str()),
            "the refusal keeps the name"
        );
        let named = loggable_what(&long);
        let marker = format!("\"... ({} bytes in all)", long.len());
        assert!(
            named.ends_with(&marker),
            "the cut is marked, its quote closed: {named:?}"
        );
        assert_eq!(
            named.len(),
            MAX_LOGGED_WHAT + marker.len(),
            "an ASCII name is cut at the bound"
        );
        assert!(
            named.starts_with("\"aaa"),
            "the cut keeps the name's head: {named:?}"
        );
        let quotes = "\"".repeat(MAX_LOGGED_WHAT);
        let quoted = loggable_what(&quotes);
        let body = quoted
            .strip_suffix(&format!("\"... ({} bytes in all)", quotes.len()))
            .expect("marked");
        assert!(
            body.starts_with('"') && body.len() <= MAX_LOGGED_WHAT,
            "{quoted:?}"
        );
        assert!(
            !body.ends_with('\\') || body.ends_with("\\\\"),
            "no dangling backslash before the closing quote: {quoted:?}"
        );
        assert_eq!(
            (body.len() - 1) % 2,
            0,
            "whole escape pairs only: {quoted:?}"
        );

        for run in 0..=MAX_LOGGED_WHAT {
            let name = format!("{}日{}", "x".repeat(run), "é".repeat(MAX_LOGGED_WHAT));
            let named = loggable_what(&name);
            let marker = format!("\"... ({} bytes in all)", name.len());
            assert!(
                named.len() <= MAX_LOGGED_WHAT + marker.len(),
                "a {}-byte name is named within the bound, got {} bytes",
                name.len(),
                named.len()
            );
        }
    }

    #[tokio::test]
    async fn a_refused_zone_name_cannot_break_or_flood_the_refusal_line() {
        let forged = "evil.\nforged=line".to_string();
        let escaped = r#"port_or_name="evil.\nforged=line""#.to_string();
        let long = format!("{}.", "a".repeat(7000));
        let marker = format!("... ({} bytes in all)", long.len());
        for (zone, needle) in [(forged, escaped), (long, marker)] {
            let registry = BoxRegistry::new(SUBNET);
            tcp_lan_box(&registry, LEASE);
            let h = gate_connected(registry).await;
            let (mut guest, _switch) = connect_control(&h).await;
            let request = daemon_request("/services/dns/add", zone_add_in(&zone).as_bytes());
            guest
                .write_all(&request)
                .await
                .expect("writing the zone-add");
            wait_for_log(&h.log, &needle).await;
            let logged = h.log.contents();
            assert!(
                !logged.contains(zone.as_str()),
                "the refused name never reaches the log raw, got: {logged}"
            );
            assert!(
                !logged.lines().any(|line| line.starts_with("forged=line")),
                "no line of the log is the guest's, got: {logged}"
            );
            expect_teardown(&mut guest).await;
        }
    }

    async fn relayed_and_answered(h: &super::test_support::GateHarness, request: &[u8]) {
        let (mut guest, mut switch) = connect_control(h).await;
        guest.write_all(request).await.expect("writing the round");
        let mut spoken = vec![0u8; request.len()];
        read_within(&mut switch, &mut spoken).await;
        assert_eq!(spoken, request, "the round reached the switch whole");
        let answer = super::forward_revoke::bound_answer();
        switch
            .write_all(answer)
            .await
            .expect("writing gvproxy's answer");
        let mut seen = vec![0u8; answer.len()];
        read_within(&mut guest, &mut seen).await;
        assert_eq!(seen, answer, "the answer reaches the guest verbatim");
    }

    async fn answered_unrelayed(h: &super::test_support::GateHarness, request: &[u8]) -> String {
        let (mut guest, mut switch) = connect_control(h).await;
        guest.write_all(request).await.expect("writing the round");
        let mut answer = Vec::new();
        let mut chunk = [0u8; 256];
        while !String::from_utf8_lossy(&answer).contains("\r\n\r\n") {
            let n = tokio::time::timeout(DEADLINE, guest.read(&mut chunk))
                .await
                .expect("the gate answers within the deadline")
                .expect("reading the gate's answer");
            assert!(n > 0, "the gate closed without answering");
            answer.extend_from_slice(&chunk[..n]);
        }
        drop(guest);
        expect_switch_closed(&mut switch, "an unrelayed round").await;
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn a_second_outstanding_range_probe_round_is_refused() {
        let h = gate_connected(BoxRegistry::new(SUBNET)).await;
        relayed_and_answered(&h, &probe_round("127.0.64.1", true)).await;

        let refused = answered_unrelayed(&h, &probe_round("127.0.64.2", true)).await;
        assert!(
            refused.starts_with("HTTP/1.1 409 "),
            "a second round is refused with an HTTP refusal, got: {refused}"
        );
        wait_for_log(&h.log, super::RANGE_PROBE_RULE).await;
        let other = answered_unrelayed(&h, &probe_round("127.0.64.2", false)).await;
        assert!(
            other.starts_with("HTTP/1.1 200 "),
            "a release of a listener no round holds is answered as done, got: {other}"
        );

        relayed_and_answered(&h, &probe_round("127.0.64.1", false)).await;
        relayed_and_answered(&h, &probe_round("127.0.64.2", true)).await;
    }

    /// A round at an address a box holds is answered as a held listener, which the guest's walk
    /// counts as present, and is never relayed.
    #[tokio::test]
    async fn a_range_probe_round_at_a_boxs_address_is_answered_held_and_not_relayed() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::from(LEASE),
            Ipv4Addr::new(127, 0, 64, 9),
        ));
        let h = gate_connected(registry).await;
        let held = answered_unrelayed(&h, &probe_round("127.0.64.9", true)).await;
        assert!(
            held.starts_with("HTTP/1.1 500 ") && held.contains("proxy already running"),
            "the round is answered as a held listener, got: {held}"
        );
        relayed_and_answered(&h, &probe_round("127.0.64.10", true)).await;
    }

    #[tokio::test]
    async fn a_range_probe_round_left_bound_is_released_after_its_hold() {
        let h = gate_connected(BoxRegistry::new(SUBNET)).await;
        relayed_and_answered(&h, &probe_round("127.0.64.1", true)).await;

        let (mut release, _) = tokio::time::timeout(
            super::RANGE_PROBE_HOLD + DEADLINE,
            h.switch_listener.accept(),
        )
        .await
        .expect("the gate dials the switch to release the round")
        .expect("accepting the gate's release");
        let mut request = Vec::new();
        let mut chunk = [0u8; 512];
        while !String::from_utf8_lossy(&request).contains(r#""protocol":"tcp"}"#) {
            let n = tokio::time::timeout(DEADLINE, release.read(&mut chunk))
                .await
                .expect("the unexpose arrives within the deadline")
                .expect("reading the unexpose");
            assert!(n > 0, "the gate closed before its unexpose was whole");
            request.extend_from_slice(&chunk[..n]);
        }
        let request = String::from_utf8_lossy(&request);
        assert!(
            request.starts_with("POST /services/forwarder/unexpose HTTP/1.1\r\n")
                && request.ends_with(&format!(
                    r#"{{"local":"127.0.64.1:{}","protocol":"tcp"}}"#,
                    switch::loopback::RANGE_PROBE_PORT
                )),
            "the gate releases the round it admitted, got: {request}"
        );
        release
            .write_all(super::forward_revoke::bound_answer())
            .await
            .expect("answering the release");
        drop(release);
        wait_for_log(&h.log, "left bound past its hold").await;
        relayed_and_answered(&h, &probe_round("127.0.64.2", true)).await;
    }

    /// The gate's release of a round leaves a listener alone once a box's publish holds it: that
    /// forward could bind only after the round's was gone.
    #[tokio::test]
    async fn the_hold_never_releases_a_listener_a_box_now_holds() {
        use super::{ControlVerb, PublishedForwards, names_probe_listener};
        let port = switch::loopback::RANGE_PROBE_PORT;
        let forwards = std::sync::Arc::new(PublishedForwards::new());
        let listener = ([127, 0, 64, 7], port);
        let generation = forwards
            .begin_probe(listener)
            .expect("no round is outstanding");
        forwards
            .note_published(
                listener,
                LEASE,
                port,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row,
            )
            .expect("the ledger has room");
        // No switch listens at this path: a release that dialed it would fail and ask again until
        // the bound below.
        let dir = TempDir::new().unwrap();
        tokio::time::timeout(
            super::RANGE_PROBE_HOLD * 3,
            super::release_probe_after_hold(
                dir.path().join("no-switch.sock"),
                std::sync::Arc::downgrade(&forwards),
                generation,
            ),
        )
        .await
        .expect("the release ends without asking the switch");
        assert_eq!(forwards.outstanding_probe(), None, "the round is over");

        let box_publish =
            format!(r#"{{"local":"127.0.64.7:{port}","remote":"100.64.0.9:80","protocol":"tcp"}}"#);
        assert!(names_probe_listener(
            ControlVerb::Expose,
            box_publish.as_bytes()
        ));
        let elsewhere = r#"{"local":"127.0.64.7:8080","remote":"100.64.0.9:80","protocol":"tcp"}"#;
        assert!(!names_probe_listener(
            ControlVerb::Expose,
            elsewhere.as_bytes()
        ));
    }

    #[tokio::test]
    async fn the_holds_release_ends_with_the_gate_and_gives_up_bounded() {
        use super::PublishedForwards;
        let dir = TempDir::new().unwrap();
        let listener = ([127, 0, 64, 7], switch::loopback::RANGE_PROBE_PORT);

        let forwards = std::sync::Arc::new(PublishedForwards::new());
        let generation = forwards
            .begin_probe(listener)
            .expect("no round is outstanding");
        let gone = std::sync::Arc::downgrade(&forwards);
        drop(forwards);
        tokio::time::timeout(
            super::RANGE_PROBE_HOLD * 2,
            super::release_probe_after_hold(dir.path().join("no-switch.sock"), gone, generation),
        )
        .await
        .expect("the release ends with the gate");

        let forwards = std::sync::Arc::new(PublishedForwards::new());
        let generation = forwards
            .begin_probe(listener)
            .expect("no round is outstanding");
        let attempts = u32::try_from(super::RANGE_PROBE_RELEASE_ATTEMPTS).unwrap();
        tokio::time::timeout(
            super::RANGE_PROBE_HOLD * (attempts + 2),
            super::release_probe_after_hold(
                dir.path().join("no-switch.sock"),
                std::sync::Arc::downgrade(&forwards),
                generation,
            ),
        )
        .await
        .expect("the release gives up after a bounded number of attempts");
        assert_eq!(
            forwards.outstanding_probe(),
            Some((listener, generation)),
            "a round the switch never confirmed released stays accounted"
        );
        assert!(
            forwards.begin_probe(([127, 0, 64, 8], listener.1)).is_err(),
            "and no other round is admitted"
        );
    }

    #[test]
    fn the_range_probe_rule_reads_only_the_probes_own_shape() {
        use super::{ControlVerb, PublishedForwards, range_address_held, range_probe_listener};
        let port = switch::loopback::RANGE_PROBE_PORT;
        let remote = switch::loopback::RANGE_PROBE_REMOTE;
        let expose = |local: &str, remote: &str, protocol: &str| {
            format!(r#"{{"local":"{local}","remote":"{remote}","protocol":"{protocol}"}}"#)
        };
        let round = format!("127.0.64.7:{port}");
        assert_eq!(
            range_probe_listener(
                ControlVerb::Expose,
                expose(&round, remote, "tcp").as_bytes()
            ),
            Some(([127, 0, 64, 7], port))
        );
        assert_eq!(
            range_probe_listener(
                ControlVerb::Unexpose,
                format!(r#"{{"local":"{round}","protocol":"tcp"}}"#).as_bytes()
            ),
            Some(([127, 0, 64, 7], port))
        );
        for (local, remote, protocol) in [
            (format!("127.0.0.1:{port}"), remote, "tcp"),
            (format!("127.0.64.7:{}", port + 1), remote, "tcp"),
            (round.clone(), "100.64.0.9:1", "tcp"),
            (round.clone(), remote, "udp"),
        ] {
            assert_eq!(
                range_probe_listener(
                    ControlVerb::Expose,
                    expose(&local, remote, protocol).as_bytes()
                ),
                None,
                "{local} {remote} {protocol} is not a probe round"
            );
        }

        let registry = BoxRegistry::new(SUBNET);
        registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::from(LEASE),
            Ipv4Addr::new(127, 0, 64, 9),
        ));
        let table = registry.table();
        let forwards = PublishedForwards::new();
        assert!(!range_address_held(&table, &forwards, [127, 0, 64, 7]));
        assert!(
            range_address_held(&table, &forwards, [127, 0, 64, 9]),
            "a row's own loopback address is held"
        );
        forwards
            .note_published(
                ([127, 0, 64, 7], 8080),
                LEASE,
                8080,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row,
            )
            .expect("the ledger has room");
        assert!(
            range_address_held(&table, &forwards, [127, 0, 64, 7]),
            "an address a publish's listener is bound at is held"
        );
    }

    /// The host-side forwarder binds where the daemon's client says, and only two loopback
    /// spellings say anywhere. Any other `local` is refused as malformed before the row decision,
    /// even for a port the row declares.
    #[tokio::test]
    async fn a_local_outside_the_daemons_two_loopback_spellings_is_refused_as_malformed() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let body = br#"{"local":"127.0.0.2:8080","remote":"100.64.0.9:8080","protocol":"tcp"}"#;
        let request = daemon_request("/services/forwarder/expose", body);
        let mut h = gate_connected(registry).await;
        h.guest
            .write_all(&request)
            .await
            .expect("writing the expose");

        wait_for_log(&h.log, MALFORMED_PUBLISH_RULE).await;
        let logged = h.log.contents();
        assert!(
            logged.contains("rule_matched=\"egress-malformed-publish\""),
            "the refusal names its own class, got: {logged}"
        );
        assert!(
            logged.contains("port_or_name=127.0.0.2:8080"),
            "the refusal names the local it refused, got: {logged}"
        );
        assert!(
            !logged.contains(UNDECLARED_PUBLISH_RECORD_RULE),
            "a malformed body never reaches the decision, got: {logged}"
        );

        expect_switch_closed(&mut h.switch, "a malformed publish").await;
        expect_teardown(&mut h.guest).await;
    }

    /// A retraction body names only the listener, so the ledger keys it at the address its publish
    /// was applied at. A retraction for a listener no applied publish names is keyed at the
    /// unspecified address, which no row holds.
    #[tokio::test]
    async fn a_retraction_is_keyed_at_the_address_its_publication_was_applied_at() {
        for phase in [
            UnregisteredSourcePhase::Announced,
            UnregisteredSourcePhase::InForce,
        ] {
            let registry = BoxRegistry::new(SUBNET);
            tcp_lan_box(&registry, LEASE);
            let mut h = gate_connected_with_phase(registry, phase).await;

            let body = br#"{"local":"127.0.0.1:8080","remote":"100.64.0.9:8080","protocol":"tcp"}"#;
            let expose = daemon_request("/services/forwarder/expose", body);
            h.guest
                .write_all(&expose)
                .await
                .expect("writing the expose");
            let mut spoken = vec![0u8; expose.len()];
            read_within(&mut h.switch, &mut spoken).await;
            assert_eq!(spoken, expose, "the admitted expose reached the switch");

            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            h.switch
                .write_all(answer)
                .await
                .expect("writing gvproxy's answer");
            let mut seen = vec![0u8; answer.len()];
            read_within(&mut h.guest, &mut seen).await;
            assert_eq!(
                seen, answer,
                "the publish's answer reaches the guest verbatim"
            );

            let body = br#"{"local":"127.0.0.1:8080","protocol":"tcp"}"#;
            let unexpose = daemon_request("/services/forwarder/unexpose", body);
            let (mut guest, mut switch) = connect_control(&h).await;
            guest
                .write_all(&unexpose)
                .await
                .expect("writing the retraction");
            wait_for_log(&h.log, UNDECLARED_RETRACT_RULE).await;
            let logged = h.log.contents();
            assert!(
                logged.contains("rule_matched=\"egress-undeclared-retract\"")
                    && logged.contains("source=100.64.0.9")
                    && logged.contains("port_or_name=port 8080"),
                "a retraction is keyed at the address its publication was applied at, got: \
                 {logged}"
            );
            expect_switch_closed(&mut switch, "a refused retraction").await;
            expect_teardown(&mut guest).await;

            let body = br#"{"local":"127.0.0.1:9999","protocol":"tcp"}"#;
            let stray = daemon_request("/services/forwarder/unexpose", body);
            let (mut guest, mut switch) = connect_control(&h).await;
            guest
                .write_all(&stray)
                .await
                .expect("writing the stray retraction");
            wait_for_log(&h.log, "source=0.0.0.0").await;
            let logged = h.log.contents();
            assert!(
                logged.contains("rule_matched=\"egress-undeclared-retract\""),
                "the refusal names its own class, got: {logged}"
            );
            assert!(
                logged.contains("source=0.0.0.0"),
                "a retraction no publish attributes is keyed at the unspecified \
                 address, got: {logged}"
            );
            assert!(
                logged.contains("port_or_name=port 9999"),
                "the refusal names the listener it was refused for, got: {logged}"
            );
            assert!(
                logged.contains("nothing published at its address admits what it retracts"),
                "the refusal says no publication is there to retract, got: {logged}"
            );
            expect_switch_closed(&mut switch, "a refused retraction").await;
            expect_teardown(&mut guest).await;
        }
    }

    /// A forwarder listener is its loopback address and port, not the port: two boxes publishing
    /// one port at their own leases are two listeners, and each retraction is attributed to the
    /// address its own publish was applied at.
    #[test]
    fn two_boxes_publishing_one_port_keep_their_own_attribution() {
        let (network, _) = switch::RESERVED_LOCAL_RANGE;
        let base = u32::from(network);
        let first = Ipv4Addr::from(base + 9);
        let second = Ipv4Addr::from(base + 10);
        let expose = |host: Ipv4Addr| {
            format!(r#"{{"local":"{host}:8080","remote":"100.64.0.9:18080","protocol":"tcp"}}"#)
        };
        let unexpose = |host: Ipv4Addr| format!(r#"{{"local":"{host}:8080","protocol":"tcp"}}"#);

        let a = super::forward_listener(super::ControlVerb::Expose, expose(first).as_bytes())
            .expect("the first box's listener parses");
        let b = super::forward_listener(super::ControlVerb::Expose, expose(second).as_bytes())
            .expect("the second box's listener parses");
        assert_ne!(a, b, "one port at two leases is two listeners");
        assert_eq!(
            super::forward_listener(super::ControlVerb::Unexpose, unexpose(second).as_bytes()),
            Some(b),
            "a teardown names the listener its publish named"
        );

        let ledger = super::PublishedForwards::new();
        assert_eq!(
            ledger.note_published(
                a,
                [100, 64, 0, 9],
                18080,
                super::egress::IPPROTO_TCP,
                boxes::core::switch_request::Applied::Row
            ),
            Ok(true)
        );
        assert_eq!(
            ledger.note_published(
                b,
                [100, 64, 0, 10],
                18081,
                super::egress::IPPROTO_UDP,
                boxes::core::switch_request::Applied::Row
            ),
            Ok(true)
        );
        assert_eq!(ledger.address_of(a), Some([100, 64, 0, 9]));
        assert_eq!(
            ledger.address_of(b),
            Some([100, 64, 0, 10]),
            "the second box's publish is its own, not a duplicate of the first"
        );
        assert!(ledger.inside_published([100, 64, 0, 9], 18080));
        assert!(ledger.inside_published([100, 64, 0, 10], 18081));
        assert!(
            !ledger.inside_published([100, 64, 0, 9], 18081),
            "one box's inside end does not answer for the other's publish"
        );
        assert!(
            !ledger.inside_published([100, 64, 0, 9], 8080),
            "the mapping's external port opens nothing: no publish dials it"
        );

        assert_eq!(
            ledger.note_retracted(b),
            Some(([100, 64, 0, 10], 18081, super::egress::IPPROTO_UDP)),
            "a retraction hands back the protocol its publish was noted under"
        );
        assert_eq!(
            ledger.address_of(b),
            None,
            "the second box's publish is gone"
        );
        assert!(
            !ledger.inside_published([100, 64, 0, 10], 18081),
            "retraction retires the recording's bound with the attribution"
        );
        assert_eq!(
            ledger.address_of(a),
            Some([100, 64, 0, 9]),
            "retracting one box's listener leaves the other box's attribution"
        );
    }

    /// At its bound the ledger refuses the next publish with a typed error instead of evicting the
    /// oldest one: an evicted entry would be a forward still bound that its box's end could no
    /// longer unbind.
    #[test]
    fn the_ledger_refuses_a_publish_at_its_bound_and_evicts_nothing() {
        let tcp = super::egress::IPPROTO_TCP;
        let addr = [100, 64, 0, 9];
        let ledger = super::PublishedForwards::new();
        let listener = |n: usize| -> super::Listener {
            let n = u16::try_from(n).expect("the bound fits a port range");
            ([127, 0, 64, 9], 10000 + n)
        };
        for n in 0..super::PUBLISHED_FORWARDS_TRACKED {
            assert_eq!(
                ledger.note_published(
                    listener(n),
                    addr,
                    18080,
                    tcp,
                    boxes::core::switch_request::Applied::Row
                ),
                Ok(true)
            );
        }
        let past = listener(super::PUBLISHED_FORWARDS_TRACKED);
        assert_eq!(
            ledger.note_published(
                past,
                addr,
                18080,
                tcp,
                boxes::core::switch_request::Applied::Row
            ),
            Err(super::LedgerFull),
            "the publish past the bound is refused"
        );
        assert_eq!(
            ledger.address_of(listener(0)),
            Some(addr),
            "the oldest forward is still attributed, so its box's end can still unbind it"
        );
        assert_eq!(
            ledger.published_at(addr).len(),
            super::PUBLISHED_FORWARDS_TRACKED
        );
        assert_eq!(
            ledger.note_published(
                listener(0),
                addr,
                18080,
                tcp,
                boxes::core::switch_request::Applied::Row
            ),
            Ok(false),
            "a held listener is answered as held, not refused"
        );
        assert!(ledger.note_retracted(listener(0)).is_some());
        assert_eq!(
            ledger.note_published(
                past,
                addr,
                18080,
                tcp,
                boxes::core::switch_request::Applied::Row
            ),
            Ok(true)
        );
    }

    /// Interim publishes are counted apart from row-held ones. No row's withdrawal names their
    /// address, so only a guest retraction releases them, and counting them together would let
    /// them fill the bound and refuse every box's publish.
    #[test]
    fn interim_publishes_never_block_a_row_held_publish() {
        use boxes::core::switch_request::Applied;
        let tcp = super::egress::IPPROTO_TCP;
        let rowless = [100, 64, 0, 20];
        let row_addr = [100, 64, 0, 9];
        let listener = |base: u16, n: usize| -> super::Listener {
            let n = u16::try_from(n).expect("the bound fits a port range");
            ([127, 0, 0, 1], base + n)
        };
        let ledger = super::PublishedForwards::new();
        for n in 0..=super::INTERIM_PUBLISHES_TRACKED {
            assert_eq!(
                ledger.note_published(listener(10000, n), rowless, 18080, tcp, Applied::Interim),
                Ok(true),
                "an interim publish is never refused"
            );
        }
        assert_eq!(
            ledger.address_of(listener(10000, 0)),
            None,
            "the oldest interim publish was evicted at the interim bound"
        );
        assert_eq!(
            ledger.published_at(rowless).len(),
            super::INTERIM_PUBLISHES_TRACKED
        );
        for n in 0..super::PUBLISHED_FORWARDS_TRACKED {
            assert_eq!(
                ledger.note_published(listener(20000, n), row_addr, 18080, tcp, Applied::Row),
                Ok(true),
                "the interim publishes take none of the row-held bound"
            );
        }
        assert_eq!(
            ledger.note_published(([127, 0, 64, 9], 8080), row_addr, 18080, tcp, Applied::Row),
            Err(super::LedgerFull),
            "the row-held bound still refuses"
        );
        assert_eq!(
            ledger.address_of(listener(20000, 0)),
            Some(row_addr),
            "no row-held publish was evicted"
        );
        assert_eq!(
            ledger.note_published(listener(40000, 0), rowless, 18080, tcp, Applied::Interim),
            Ok(true),
            "a full row-held side does not refuse an interim publish"
        );
    }

    #[test]
    fn retraction_keeps_records_a_sibling_publish_still_dials() {
        let tcp = super::egress::IPPROTO_TCP;
        let addr = [100, 64, 0, 9];
        let ledger = super::PublishedForwards::new();
        assert_eq!(
            ledger.note_published(
                ([127, 0, 0, 1], 8080),
                addr,
                18080,
                tcp,
                boxes::core::switch_request::Applied::Row
            ),
            Ok(true)
        );
        assert_eq!(
            ledger.note_published(
                ([127, 0, 0, 1], 8081),
                addr,
                18080,
                tcp,
                boxes::core::switch_request::Applied::Row
            ),
            Ok(true)
        );
        assert_eq!(
            ledger.note_published(
                ([127, 0, 0, 1], 8082),
                addr,
                18080,
                super::egress::IPPROTO_UDP,
                boxes::core::switch_request::Applied::Row
            ),
            Ok(true)
        );

        assert_eq!(
            ledger.note_retracted(([127, 0, 0, 1], 8080)),
            Some((addr, 18080, tcp))
        );
        assert!(
            ledger.still_published(addr, 18080, tcp),
            "the sibling listener's publication still dials the port"
        );
        assert_eq!(
            ledger.note_retracted(([127, 0, 0, 1], 8081)),
            Some((addr, 18080, tcp))
        );
        assert!(
            !ledger.still_published(addr, 18080, tcp),
            "a publication in another protocol does not keep the TCP records"
        );
    }

    /// A declared port's forward is unbound only by host-side ingress revocation, never by a guest
    /// request.
    #[tokio::test]
    async fn retract_of_declared_port_refused() {
        for phase in [
            UnregisteredSourcePhase::Announced,
            UnregisteredSourcePhase::InForce,
        ] {
            let registry = BoxRegistry::new(SUBNET);
            tcp_lan_box(&registry, LEASE);
            let mut h = gate_connected_with_phase(registry, phase).await;

            let body = br#"{"local":"127.0.0.1:8080","remote":"100.64.0.9:8080","protocol":"tcp"}"#;
            let expose = daemon_request("/services/forwarder/expose", body);
            h.guest
                .write_all(&expose)
                .await
                .expect("writing the expose");
            let mut spoken = vec![0u8; expose.len()];
            read_within(&mut h.switch, &mut spoken).await;
            assert_eq!(
                spoken, expose,
                "the declared forward's publish reached the switch"
            );
            let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            h.switch
                .write_all(answer)
                .await
                .expect("writing gvproxy's answer");
            let mut seen = vec![0u8; answer.len()];
            read_within(&mut h.guest, &mut seen).await;
            assert_eq!(seen, answer, "the publish's answer reaches the guest");

            let body = br#"{"local":"127.0.0.1:8080","protocol":"tcp"}"#;
            let unexpose = daemon_request("/services/forwarder/unexpose", body);
            let (mut guest, mut switch) = connect_control(&h).await;
            guest
                .write_all(&unexpose)
                .await
                .expect("writing the retraction");
            wait_for_log(&h.log, UNDECLARED_RETRACT_RULE).await;
            let logged = h.log.contents();
            assert!(
                logged.contains("rule_matched=\"egress-undeclared-retract\""),
                "the refusal is the retraction's own rule, got: {logged}"
            );
            assert!(
                logged.contains("source=100.64.0.9"),
                "the refusal names the box whose declared forward was asked for, got: {logged}"
            );
            assert!(
                logged.contains("port_or_name=port 8080"),
                "the refusal names the declared port, got: {logged}"
            );
            assert!(
                logged.contains("nothing published at its address admits what it retracts"),
                "the refusal says the row's runtime published nothing to withdraw, got: \
                 {logged}"
            );
            expect_switch_closed(&mut switch, "a declared port's retraction").await;
            expect_teardown(&mut guest).await;

            let row = h
                .table
                .by_source(LEASE)
                .expect("the box's row is still published");
            assert_eq!(
                row.admitted_ports(),
                [8080],
                "a refused retraction leaves the row's declared port in place"
            );
            let (mut guest, mut switch) = connect_control(&h).await;
            guest
                .write_all(&expose)
                .await
                .expect("writing the second expose");
            let mut spoken = vec![0u8; expose.len()];
            read_within(&mut switch, &mut spoken).await;
            assert_eq!(
                spoken, expose,
                "the declared forward still publishes after its refused withdrawal"
            );
        }
    }

    /// The gate's admitted set for a box is its declared ports plus the runtime ports its row
    /// recorded.
    #[tokio::test]
    async fn admitted_runtime_port_reaches_the_box_through_the_gate() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_dynamic_ingress(boxes::DynamicIngress::Allow, Some((3000, 3999))),
        );
        let mut h = gate_connected(registry.clone()).await;

        registry
            .admit_runtime_port(
                Ipv4Addr::from(LEASE),
                3000,
                boxes::IpProto::Tcp,
                std::time::Instant::now(),
            )
            .expect("the report is inside the grant the row holds");

        let expose = expose_request("127.0.0.1:3000", "100.64.0.9:3000", "tcp");
        h.guest
            .write_all(&expose)
            .await
            .expect("writing the runtime-admitted port's publish");
        let mut spoken = vec![0u8; expose.len()];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(
            spoken, expose,
            "the runtime-admitted port's publish reached the switch"
        );
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        h.switch
            .write_all(answer)
            .await
            .expect("writing gvproxy's answer");
        let mut seen = vec![0u8; answer.len()];
        read_within(&mut h.guest, &mut seen).await;
        assert_eq!(seen, answer, "the publish's answer reaches the guest");

        let (mut guest, mut switch) = connect_control(&h).await;
        let unreported = expose_request("127.0.0.1:3500", "100.64.0.9:3500", "tcp");
        guest
            .write_all(&unreported)
            .await
            .expect("writing the unreported port's publish");
        wait_for_log(&h.log, "port_or_name=port 3500").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("rule_matched=\"egress-undeclared-publish-record\""),
            "the refusal names its own class, got: {logged}"
        );
        assert!(
            logged.contains("source=100.64.0.9"),
            "the refusal names the box whose row refused the record, got: {logged}"
        );
        expect_switch_closed(&mut switch, "the refused publish").await;
        expect_teardown(&mut guest).await;

        // This refusal is the second for this box and rule inside the drops' rate window, so its
        // warn line is suppressed. The proof is behavioural.
        registry.withdraw_runtime_port(Ipv4Addr::from(LEASE), 3000, boxes::IpProto::Tcp);
        let row = h
            .table
            .by_source(LEASE)
            .expect("the box's row is still published");
        assert!(
            row.runtime_port_numbers().is_empty(),
            "the withdrawal report removed the row's runtime port: {:?}",
            row.runtime_port_numbers()
        );
        let (mut guest, mut switch) = connect_control(&h).await;
        guest
            .write_all(&expose)
            .await
            .expect("writing the withdrawn port's publish");
        expect_teardown(&mut guest).await;
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, switch.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!(
                "{n} byte(s) of the withdrawn port's publish reached the switch; \
                 the admission outlived the row's hold on the port"
            ),
            Ok(Err(e)) => panic!("reading the switch end failed: {e}"),
            Err(_) => panic!("the gate left the switch side hanging"),
        }
    }

    /// The gate keys a runtime admission on the (port, protocol) pair the report named.
    #[tokio::test]
    async fn admitted_runtime_udp_port_does_not_admit_tcp() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_dynamic_ingress(boxes::DynamicIngress::Allow, Some((3000, 3999))),
        );
        let mut h = gate_connected(registry.clone()).await;
        registry
            .admit_runtime_port(
                Ipv4Addr::from(LEASE),
                3000,
                boxes::IpProto::Udp,
                std::time::Instant::now(),
            )
            .expect("the udp report is inside the grant the row holds");

        let udp = expose_request("127.0.0.1:3000", "100.64.0.9:3000", "udp");
        h.guest
            .write_all(&udp)
            .await
            .expect("writing the udp publish");
        let mut spoken = vec![0u8; udp.len()];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(spoken, udp, "the admitted udp publish reached the switch");

        let (mut guest, mut switch) = connect_control(&h).await;
        let tcp = expose_request("127.0.0.1:3000", "100.64.0.9:3000", "tcp");
        guest
            .write_all(&tcp)
            .await
            .expect("writing the tcp publish");
        wait_for_log(&h.log, "rule_matched=\"egress-undeclared-publish-record\"").await;
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, switch.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!(
                "{n} byte(s) of the tcp publish reached the switch; a udp admission \
                 admitted tcp"
            ),
            Ok(Err(e)) => panic!("reading the switch end failed: {e}"),
            Err(_) => panic!("the gate left the switch side hanging"),
        }
        expect_teardown(&mut guest).await;
    }

    /// A publish the interim applied at an in-plan lease no row holds leaves its listener in the
    /// ledger, and its retraction is keyed at that lease, where the announced interim applies it.
    #[tokio::test]
    async fn an_interim_publications_teardown_is_keyed_at_its_own_address() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_connected_with_phase(registry, UnregisteredSourcePhase::Announced).await;

        let body = br#"{"local":"127.0.0.1:8080","remote":"100.64.0.10:8080","protocol":"tcp"}"#;
        let expose = daemon_request("/services/forwarder/expose", body);
        h.guest
            .write_all(&expose)
            .await
            .expect("writing the expose");
        let mut spoken = vec![0u8; expose.len()];
        read_within(&mut h.switch, &mut spoken).await;
        assert_eq!(spoken, expose, "the interim's publish reached the switch");
        wait_for_log(&h.log, UNREGISTERED_PUBLISH_RULE).await;
        let logged = h.log.contents();
        assert!(
            logged.contains("interim=true"),
            "an applied interim says so on its own line, got: {logged}"
        );
        assert!(
            logged.contains("source=100.64.0.10"),
            "the interim's line names the address the publish went out at, got: {logged}"
        );

        let body = br#"{"local":"127.0.0.1:8080","protocol":"tcp"}"#;
        let unexpose = daemon_request("/services/forwarder/unexpose", body);
        let (mut guest, mut switch) = connect_control(&h).await;
        guest
            .write_all(&unexpose)
            .await
            .expect("writing the retraction");
        let mut spoken = vec![0u8; unexpose.len()];
        read_within(&mut switch, &mut spoken).await;
        assert_eq!(
            spoken, unexpose,
            "the interim publication's teardown reaches the switch"
        );
    }

    async fn detach_then_pass_the_grace(table: &BoxTable, clock: &BoxRegistry) {
        let deadline = tokio::time::Instant::now() + DEADLINE;
        while !table.by_source(LEASE).is_some_and(|row| row.is_detached()) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the row did not detach at its shuttle connection's end within {DEADLINE:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        clock.advance_clock(crate::box_registry::DETACH_GRACE);
    }

    /// A box's row is withdrawn when its shuttle connection ends: the gate files the report at the
    /// relay's end and the drainer withdraws the row once the detach grace passes.
    #[tokio::test]
    async fn host_table_row_withdrawn_within_60s_of_box_end() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        registry.spawn_withdrawal_drainer(|_| {});
        let clock = registry.clone();
        let mut h = gate_over(registry).await;

        let frame = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &frame).await;
        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(seen, frame, "the declared frame reaches the switch");

        h.guest.shutdown().await.expect("closing the guest's side");

        detach_then_pass_the_grace(&h.table, &clock).await;
        let deadline = tokio::time::Instant::now() + DEADLINE;
        while h.table.by_source(LEASE).is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the row outlived its shuttle connection past {DEADLINE:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The gratuitous ARP the guest's relay sends at every box attach is the one frame an idle
    /// reloaded box sends, so it is admitted and stands the row past
    /// [`RESUME_ATTACH_BOUND`](crate::box_registry::RESUME_ATTACH_BOUND).
    #[tokio::test]
    async fn an_idle_reloaded_box_s_attach_announce_stands_its_row_past_the_bound() {
        use crate::box_registry::{
            ClientBoxSpec, DETACH_SWEEP_INTERVAL, REGISTRY_FILE, RESUME_ATTACH_BOUND,
        };
        let dir = TempDir::new().expect("a temp dir");
        let path = dir.path().join(REGISTRY_FILE);
        let web = BoxRegistry::new(SUBNET)
            .persisting_to(path.clone())
            .register_client_box(ClientBoxSpec {
                name: "web".to_string(),
                ingress_ports: vec![8080],
                egress: None,
                credentialed_upstream: None,
                dynamic_ingress: None,
                dynamic_allowed_range: None,
            })
            .expect("the plan has an address for the box");
        let addr = web.switch_addr().octets();

        let registry = BoxRegistry::new(SUBNET).persisting_to(path);
        registry.spawn_withdrawal_drainer(|_| {});
        let clock = registry.clone();
        let mut h = gate_over(registry).await;

        let announce = arp_frame(addr);
        send_frame(&mut h.guest, &announce).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            announce,
            "the announcement reaches the switch"
        );

        clock.advance_clock(RESUME_ATTACH_BOUND);
        tokio::time::sleep(DETACH_SWEEP_INTERVAL * 2 + Duration::from_millis(200)).await;
        assert!(
            h.table.by_source(addr).is_some(),
            "the announced row stands past its resume bound with no client traffic"
        );
    }

    /// The row is withdrawn when the switch closes first too: the egress leg is dropped
    /// un-drained, and the withdrawal must still be filed.
    #[tokio::test]
    async fn host_table_row_withdrawn_when_the_switch_closes_first() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        registry.spawn_withdrawal_drainer(|_| {});
        let clock = registry.clone();
        let mut h = gate_over(registry).await;

        let frame = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &frame).await;
        let seen = expect_frame(&mut h.switch).await;
        assert_eq!(seen, frame, "the declared frame reaches the switch");

        h.switch
            .shutdown()
            .await
            .expect("closing the switch's side");

        detach_then_pass_the_grace(&h.table, &clock).await;
        let deadline = tokio::time::Instant::now() + DEADLINE;
        while h.table.by_source(LEASE).is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the row outlived its shuttle connection past {DEADLINE:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The pins retire when the switch closes first too, beside the withdrawal report. No drainer
    /// runs, so the row stays published.
    #[tokio::test]
    async fn pins_retired_when_the_switch_closes_first() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        let reports = registry
            .take_withdrawal_reports()
            .expect("the withdrawal reports' receiver is taken once");
        let mut h = gate_over(registry).await;

        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let lookup = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        let reply = answer_toward(Ipv4Addr::from(LEASE), 40000, "example.com", answer);
        send_frame(&mut h.guest, &lookup).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            lookup,
            "the box's own query reaches the switch"
        );
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the box in full"
        );
        wait_for_log(&h.log, "filled the box's host-side DNS admission table").await;
        assert!(
            kernel_admits(&h, LEASE, answer.octets()),
            "before the close, the box's own answer admits for its row"
        );

        h.switch
            .shutdown()
            .await
            .expect("closing the switch's side");

        // The report is filed after the retire, so waiting for it is waiting
        // for the retire.
        let deadline = tokio::time::Instant::now() + DEADLINE;
        let report = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the withdrawal report is not filed within {DEADLINE:?}"
            );
            match reports.try_recv() {
                Ok(report) => break report,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    panic!("the withdrawal channel is down; nothing will file a report")
                }
            }
        };
        assert_eq!(
            report.iter().map(|&(addr, _, _)| addr).collect::<Vec<_>>(),
            vec![LEASE],
            "the report names the box"
        );
        assert!(
            !kernel_admits(&h, LEASE, answer.octets()),
            "the switch-side close retired the pins the connection filled"
        );
    }

    /// The node's row is the host's own registration for the VM's lifetime and no connection files
    /// it, so a relay's end files no report for it. Retiring it would leave the in-VM daemon
    /// frameless, since the announced interim reaches lease-run addresses only.
    #[tokio::test]
    async fn node_row_survives_the_relay_that_carried_its_frames() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let node = registry.register_node_namespace(7654);
        registry.spawn_withdrawal_drainer(|_| {});
        let clock = registry.clone();
        let mut h = gate_over(registry).await;

        let node_frame = ipv4_frame(
            SUBNET.daemon_ip().octets(),
            17,
            SUBNET.dns_server().octets(),
            53,
        );
        send_frame(&mut h.guest, &node_frame).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            node_frame,
            "the node's frame reaches the switch by the node-plane baseline set"
        );
        let box_frame = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &box_frame).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            box_frame,
            "the box's frame reaches the switch by its row"
        );

        h.guest.shutdown().await.expect("closing the guest's side");

        detach_then_pass_the_grace(&h.table, &clock).await;
        let deadline = tokio::time::Instant::now() + DEADLINE;
        while h.table.by_source(LEASE).is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the box's row outlived its shuttle connection past {DEADLINE:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            h.table.by_source(node.switch_addr().octets()).is_some(),
            "the node's row stands after the relay that carried its frames ended"
        );

        let (mut guest, mut switch) = connect_over(&h).await;
        send_frame(&mut guest, &node_frame).await;
        assert_eq!(
            expect_frame(&mut switch).await,
            node_frame,
            "the node's frames still pass after the earlier relay's end"
        );
    }

    /// The withdrawal report names the lease-run address only. The node's row is the host's own
    /// registration, filed once at boot, and a report that named it would retire the row that
    /// decides the in-VM daemon's frames for the rest of the VM's life.
    #[tokio::test]
    async fn node_row_survives_relay_end() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let node = registry.register_node_namespace(7654);
        let reports = registry
            .take_withdrawal_reports()
            .expect("the withdrawal reports' receiver is taken once");

        let mut h = gate_over(registry).await;

        // The node's frame is its own lookup, which the baseline set admits through the resolver
        // carve-out.
        let node_frame = ipv4_frame(
            SUBNET.daemon_ip().octets(),
            17,
            SUBNET.dns_server().octets(),
            53,
        );
        send_frame(&mut h.guest, &node_frame).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            node_frame,
            "the node's frame reaches the switch by the node-plane baseline set"
        );
        let box_frame = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &box_frame).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            box_frame,
            "the box's frame reaches the switch by its row"
        );

        h.guest.shutdown().await.expect("closing the guest's side");

        // The gate's task files the report on this runtime, so the read polls around yields instead
        // of blocking the thread the filing runs on.
        let deadline = tokio::time::Instant::now() + DEADLINE;
        let report = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the withdrawal report is not filed within {DEADLINE:?}"
            );
            match reports.try_recv() {
                Ok(report) => break report,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    panic!("the withdrawal channel is down; nothing will file a report")
                }
            }
        };
        assert_eq!(
            report.iter().map(|&(addr, _, _)| addr).collect::<Vec<_>>(),
            vec![LEASE],
            "the withdrawal report names only the lease-run address"
        );
        assert!(
            h.table.by_source(node.switch_addr().octets()).is_some(),
            "the node's row survives the relay's end"
        );
    }

    /// A refused query is dropped before its source is attributed, so the withdrawal report of a
    /// connection whose only frame from that row was the refused query omits the row.
    #[tokio::test]
    async fn a_refused_query_neither_attributes_nor_carries_its_source() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("sealed", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        let carrier = [100, 64, 0, 10];
        tcp_lan_box(&registry, carrier);
        let reports = registry
            .take_withdrawal_reports()
            .expect("the withdrawal reports' receiver is taken once");
        let mut h = gate_over(registry).await;

        // The carrier's frame arriving proves the refused query was decided first.
        let refused = query_from(Ipv4Addr::from(LEASE), 40000, "example.com.");
        send_frame(&mut h.guest, &refused).await;
        let admitted = ipv4_frame(carrier, 6, [10, 1, 2, 3], 80);
        send_frame(&mut h.guest, &admitted).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            admitted,
            "the refused query never reached the switch; the carrier's frame did"
        );

        h.guest.shutdown().await.expect("closing the guest's side");
        let deadline = tokio::time::Instant::now() + DEADLINE;
        let report = loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the withdrawal report is not filed within {DEADLINE:?}"
            );
            match reports.try_recv() {
                Ok(report) => break report,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    panic!("the withdrawal channel is down; nothing will file a report")
                }
            }
        };
        assert_eq!(
            report.iter().map(|&(addr, _, _)| addr).collect::<Vec<_>>(),
            vec![carrier],
            "the report names the carrier alone: the refused query attributed nothing"
        );
    }

    fn kernel_holds_record(
        h: &super::test_support::GateHarness,
        box_addr: [u8; 4],
        box_port: u16,
        client: [u8; 4],
        client_port: u16,
    ) -> bool {
        let now = h.table.kernel_now();
        let conversation = netcore::flow::Conversation {
            proto: boxes::core::egress::IPPROTO_TCP,
            client: u32::from_be_bytes(client),
            client_port,
            box_addr: u32::from_be_bytes(box_addr),
            box_port,
        };
        h.table
            .kernel_for_tests()
            .with_tables_at(box_addr, |t| t.flows.has_live(conversation, now))
            .unwrap_or(false)
    }

    fn kernel_admits(h: &super::test_support::GateHarness, src: [u8; 4], addr: [u8; 4]) -> bool {
        let now = h.table.kernel_now();
        h.table
            .kernel_for_tests()
            .with_tables_at(src, |t| t.pins.admitted_live(u32::from_be_bytes(addr), now))
            .unwrap_or(false)
    }

    fn naming_row(registry: &BoxRegistry) {
        registry.register(
            BoxRegistration::new("naming", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                    allow_dns_hosts: Some(vec!["example.org".to_string()]),
                    allow_protocols: None,
                    deny_subnets: None,
                }),
        );
    }

    /// Reads frames until `wanted` arrives, so a check does not depend on whether earlier frames
    /// passed or were dropped.
    async fn read_until(stream: &mut UnixStream, wanted: &[u8], most: usize) {
        for _ in 0..most {
            if expect_frame(stream).await == wanted {
                return;
            }
        }
        panic!("the frame waited for did not arrive among {most}");
    }

    #[tokio::test]
    async fn a_question_to_another_hosts_port_53_is_not_asked_in_the_kernels_table() {
        let registry = BoxRegistry::new(SUBNET);
        naming_row(&registry);
        let mut h = gate_over(registry.clone()).await;
        let lease = Ipv4Addr::from(LEASE);
        let query = dns_pins::tests::dns_query("example.org.");
        let elsewhere =
            dns_pins::tests::udp_payload_frame(lease, 40000, Ipv4Addr::new(8, 8, 8, 8), 53, &query);
        let resolver =
            dns_pins::tests::udp_payload_frame(lease, 40001, SUBNET.dns_server(), 53, &query);
        send_frame(&mut h.guest, &elsewhere).await;
        send_frame(&mut h.guest, &resolver).await;
        read_until(&mut h.switch, &resolver, 2).await;

        let now = h.table.kernel_now();
        let asked = |port: u16| {
            registry
                .kernel_for_tests()
                .with_row_pins(lease, |pins| pins.asked_live(0, 0x522a, port, now))
                .expect("the kernel holds the row's tables")
        };
        assert!(
            !asked(40000),
            "the question to 8.8.8.8:53 is not outstanding in the kernel's table"
        );
        assert!(
            asked(40001),
            "the question to the resolver is outstanding in the kernel's table"
        );
    }

    #[tokio::test]
    async fn an_answer_from_another_hosts_port_53_admits_nothing_in_the_kernels_table() {
        let registry = BoxRegistry::new(SUBNET);
        naming_row(&registry);
        let mut h = gate_over(registry.clone()).await;
        let lease = Ipv4Addr::from(LEASE);
        let question = query_from(lease, 40001, "example.org.");
        send_frame(&mut h.guest, &question).await;
        read_until(&mut h.switch, &question, 1).await;

        let forged_at = Ipv4Addr::new(203, 0, 113, 30);
        let answered_at = Ipv4Addr::new(203, 0, 113, 31);
        let forged = dns_pins::tests::udp_payload_frame(
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            lease,
            40001,
            &dns_pins::tests::dns_response("example.org.", &[forged_at]),
        );
        let answer = answer_toward(lease, 40001, "example.org.", answered_at);
        send_frame(&mut h.switch, &forged).await;
        send_frame(&mut h.switch, &answer).await;
        read_until(&mut h.guest, &answer, 2).await;

        let now = h.table.kernel_now();
        let kernel_admits = |addr: Ipv4Addr| {
            registry
                .kernel_for_tests()
                .with_row_pins(lease, |pins| pins.admitted_live(u32::from(addr), now))
                .expect("the kernel holds the row's tables")
        };
        assert!(
            !kernel_admits(forged_at),
            "the answer from 8.8.8.8:53 admits nothing in the kernel's table"
        );
        assert!(
            kernel_admits(answered_at),
            "the resolver's answer admits its address in the kernel's table"
        );
    }

    /// The answer is observed only because the kernel's configuration names the node address as a
    /// row's, as the registry's does.
    #[tokio::test]
    async fn an_answer_toward_the_node_for_a_cohort_members_question_pins_for_the_cohort() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let member = boxes::SessionId::from_bytes([0x34; 16]);
        let names = EgressPolicy {
            allow_subnets: Some(vec![]),
            allow_dns_hosts: Some(vec!["example.org".to_string()]),
            allow_protocols: None,
            deny_subnets: None,
        };
        assert!(registry.admit_host_ip_box(member, Some(&names)));
        let mut h = gate_over(registry).await;
        let node = SUBNET.daemon_ip();
        let answer = Ipv4Addr::new(203, 0, 113, 30);
        let fetch = box_cohort_frame(ipv4_frame(node.octets(), 6, answer.octets(), 443));

        let question = box_cohort_frame(query_from(node, 40000, "example.org."));
        send_frame(&mut h.guest, &fetch).await;
        send_frame(&mut h.guest, &question).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            question,
            "the unpinned fetch never reached the switch; the member's question did"
        );

        let reply = answer_toward(node, 40000, "example.org.", answer);
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the answer reaches the node address in full"
        );

        send_frame(&mut h.guest, &fetch).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            fetch,
            "the box-marked fetch to the answered address is admitted by the cohort's pin"
        );
    }

    #[tokio::test]
    async fn a_gate_decides_the_nodes_frames_by_the_baseline_it_was_spawned_with() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let mut h = gate_over(registry).await;
        let node = SUBNET.daemon_ip();
        let unpinned = ipv4_frame(node.octets(), 6, [203, 0, 113, 10], 443);
        let marker = query_from(node, 40000, "example.org.");
        send_frame(&mut h.guest, &unpinned).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the unpinned frame never reached the switch; the node's own query did"
        );
        wait_for_log(&h.log, "egress-node-plane-unpinned").await;
    }

    #[tokio::test]
    async fn a_cohorts_refused_query_is_said_with_its_name_and_no_box() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let member = boxes::SessionId::from_bytes([0x35; 16]);
        assert!(registry.admit_host_ip_box(member, Some(&EgressPolicy::deny_all())));
        let mut h = gate_over(registry).await;
        let node = SUBNET.daemon_ip();
        let marked_query = |port: u16, name: &str| box_cohort_frame(query_from(node, port, name));
        let refused = marked_query(40000, "example.org.");
        let marker = marked_query(40001, "web.min.internal.");
        send_frame(&mut h.guest, &refused).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the refused query never reached the switch; the zone query did"
        );
        wait_for_log(&h.log, "egress-deny-all-dns-query").await;
        let logged = h.log.contents();
        let line = logged
            .lines()
            .find(|line| line.contains("egress-deny-all-dns-query"))
            .expect("the refusal's line was written");
        assert!(
            line.contains("source=100.64.255.253")
                && line.contains("name=\"example.org\"")
                && line.contains("query_type=\"A\""),
            "the line names the cohort's question: {line}"
        );
        assert!(
            !line.contains("namespace="),
            "the line names no box for the node address: {line}"
        );
    }

    /// A deny-all box's query for a name outside the box zone is dropped at the relay with one
    /// rate-limited warn line. Zone lookups of any type pass byte for byte.
    #[tokio::test]
    async fn deny_all_row_query_outside_zone_dropped_host_side() {
        use hickory_proto::rr::RecordType;

        use super::DENY_ALL_DNS_RULE;
        use crate::net::dns_pins::tests::{dns_query_of, qname, udp_payload_frame};

        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("sealed", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        let lister = [100, 64, 0, 10];
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(lister), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(Vec::new()),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        let mut h = gate_over(registry).await;
        let query_from = |lease: [u8; 4], port: u16, payload: &[u8]| {
            udp_payload_frame(
                Ipv4Addr::from(lease),
                port,
                SUBNET.dns_server(),
                53,
                payload,
            )
        };
        // A zone lookup is the one query shape a deny-all box's resolver traffic may carry.
        let marker = query_from(
            LEASE,
            40100,
            &dns_query_of(&[(qname("web.min.internal."), RecordType::A)]),
        );

        let outside = query_from(
            LEASE,
            40000,
            &dns_query_of(&[(qname("example.com."), RecordType::A)]),
        );
        send_frame(&mut h.guest, &outside).await;
        send_frame(&mut h.guest, &outside).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the outside lookup never reached the switch; the zone A marker did"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, DENY_ALL_DNS_RULE).await;
        let logged = h.log.contents();
        assert!(
            logged.contains("source=100.64.0.9")
                && logged.contains("namespace=\"sealed\"")
                && logged.contains("name=\"example.com\""),
            "the drop line names the box and the name: {logged}"
        );
        assert_eq!(
            logged
                .matches(&format!("rule_matched=\"{DENY_ALL_DNS_RULE}\""))
                .count(),
            1,
            "one line for the name's burst, not one per drop: {logged}"
        );
        expect_silence(&mut h.guest).await;

        for (port, name, kind) in [
            (40001, "host.min.internal.", RecordType::A),
            (40002, "db.min.internal.", RecordType::A),
            (40003, "host.min.internal.", RecordType::TXT),
        ] {
            let zone = query_from(LEASE, port, &dns_query_of(&[(qname(name), kind)]));
            send_frame(&mut h.guest, &zone).await;
            assert_eq!(
                expect_frame(&mut h.switch).await,
                zone,
                "a {kind} lookup of {name} reaches the switch"
            );
        }

        let dropped = [
            query_from(
                LEASE,
                40004,
                &dns_query_of(&[
                    (qname("web.min.internal."), RecordType::A),
                    (qname("leak.example.com."), RecordType::A),
                ]),
            ),
            query_from(LEASE, 40005, &[0xde, 0xad, 0xbe, 0xef]),
            ipv4_frame(LEASE, 6, SUBNET.dns_server().octets(), 53),
        ];
        for frame in &dropped {
            send_frame(&mut h.guest, frame).await;
        }
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "none of the dropped shapes reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, "name=\"<unparseable>\"").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("name=\"leak.example.com\""),
            "the dropped name says so: {logged}"
        );

        for (port, rtype) in [(40006, RecordType::A), (40007, RecordType::TXT)] {
            let query = query_from(
                lister,
                port,
                &dns_query_of(&[(qname("example.com."), rtype)]),
            );
            send_frame(&mut h.guest, &query).await;
            assert_eq!(
                expect_frame(&mut h.switch).await,
                query,
                "an allow-list row's {rtype} lookup of its declared name is forwarded"
            );
        }
    }

    /// A query for a name the row's DNS host list does not match is dropped at the relay with one
    /// rate-limited line per name. A box with unrestricted egress resolves any name.
    #[tokio::test]
    async fn allow_list_row_unmatched_name_never_reaches_the_switch() {
        use hickory_proto::rr::RecordType;

        use super::UNMATCHED_NAME_DNS_RULE;
        use crate::net::dns_pins::tests::{dns_query_of, qname, udp_payload_frame};

        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(Vec::new()),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        let unrestricted = [100, 64, 0, 10];
        registry.register(
            BoxRegistration::new(
                "unrestricted",
                Ipv4Addr::from(unrestricted),
                Ipv4Addr::LOCALHOST,
            )
            .with_egress_policy(EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
        );
        let mut h = gate_over(registry).await;
        let query = |lease: [u8; 4], port: u16, questions: &[(&str, RecordType)]| {
            let questions: Vec<_> = questions
                .iter()
                .map(|(name, kind)| (qname(name), *kind))
                .collect();
            udp_payload_frame(
                Ipv4Addr::from(lease),
                port,
                SUBNET.dns_server(),
                53,
                &dns_query_of(&questions),
            )
        };
        let marker = query(LEASE, 40100, &[("example.com.", RecordType::A)]);

        let unmatched = query(LEASE, 40000, &[("example.org.", RecordType::A)]);
        send_frame(&mut h.guest, &unmatched).await;
        send_frame(&mut h.guest, &unmatched).await;
        let behind = query(
            LEASE,
            40001,
            &[
                ("example.com.", RecordType::A),
                ("leak.example.net.", RecordType::A),
            ],
        );
        send_frame(&mut h.guest, &behind).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "no unmatched lookup reached the switch; the declared name did"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, "name=\"leak.example.net\"").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("source=100.64.0.9")
                && logged.contains("box=\"weather\"")
                && logged.contains("name=\"example.org\""),
            "the drop line names the box and the name: {logged}"
        );
        assert_eq!(
            logged
                .matches(&format!("rule_matched=\"{UNMATCHED_NAME_DNS_RULE}\""))
                .count(),
            2,
            "one line per name, not one per drop: {logged}"
        );
        expect_silence(&mut h.guest).await;

        for (lease, port, name, kind) in [
            (LEASE, 40002, "host.min.internal.", RecordType::A),
            (LEASE, 40003, "web.min.internal.", RecordType::TXT),
            (unrestricted, 40004, "example.org.", RecordType::A),
        ] {
            let frame = query(lease, port, &[(name, kind)]);
            send_frame(&mut h.guest, &frame).await;
            assert_eq!(
                expect_frame(&mut h.switch).await,
                frame,
                "the {kind} lookup of {name} reaches the switch"
            );
        }
    }

    /// TCP to the resolver's port from a row that declares DNS hosts is dropped at the relay and
    /// said under the unmatched-name rule. TCP to another address at port 53 passes, and so does
    /// TCP to the resolver from an unrestricted row.
    #[tokio::test]
    async fn allow_list_rows_tcp_to_the_resolver_never_reaches_the_switch() {
        use hickory_proto::rr::RecordType;

        use super::UNMATCHED_NAME_DNS_RULE;
        use crate::net::dns_pins::tests::{dns_query_of, qname, udp_payload_frame};

        const SYN: u8 = 0x02;
        const PSH_ACK: u8 = 0x18;
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        let unrestricted = [100, 64, 0, 10];
        registry.register(
            BoxRegistration::new(
                "unrestricted",
                Ipv4Addr::from(unrestricted),
                Ipv4Addr::LOCALHOST,
            )
            .with_egress_policy(EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
        );
        let mut h = gate_over(registry).await;
        let resolver = SUBNET.dns_server().octets();
        let declared = dns_query_of(&[(qname("example.com."), RecordType::A)]);
        let query = tcp_dns_message(&declared);
        let marker = udp_payload_frame(
            Ipv4Addr::from(LEASE),
            40100,
            SUBNET.dns_server(),
            53,
            &declared,
        );

        for segment in [
            tcp_transport(53, SYN, &[]),
            tcp_transport(53, PSH_ACK, &query),
        ] {
            send_frame(&mut h.guest, &whole_frame(LEASE, resolver, 6, &segment, 0)).await;
        }
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "no TCP segment to the resolver reached the switch; the marker did"
        );
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, UNMATCHED_NAME_DNS_RULE).await;
        let logged = h.log.contents();
        let line = logged
            .lines()
            .find(|line| line.contains(UNMATCHED_NAME_DNS_RULE))
            .expect("the drop's line was written");
        assert!(
            line.contains("source=100.64.0.9")
                && line.contains("box=\"weather\"")
                && line.contains("TCP segment"),
            "the line names the box and says what was dropped: {line}"
        );
        expect_silence(&mut h.guest).await;

        for frame in [
            whole_frame(LEASE, [203, 0, 113, 53], 6, &tcp_transport(53, SYN, &[]), 0),
            whole_frame(unrestricted, resolver, 6, &tcp_transport(53, SYN, &[]), 0),
            whole_frame(
                unrestricted,
                resolver,
                6,
                &tcp_transport(53, PSH_ACK, &query),
                0,
            ),
        ] {
            send_frame(&mut h.guest, &frame).await;
            assert_eq!(
                expect_frame(&mut h.switch).await,
                frame,
                "the segment reaches the switch"
            );
        }
    }

    /// A guest that never reads does not stall the switch side. A bounded queue splits each
    /// direction's reader from its writer, so the excess is dropped and said once per destination.
    #[tokio::test]
    async fn stalled_guest_keeps_switch_side_draining() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        // Inbound TCP segments to the box's published port, the shape the flow retention reads.
        let inbound = dns_pins::tests::tcp_frame(
            Ipv4Addr::new(10, 1, 2, 3),
            40000,
            Ipv4Addr::from(LEASE),
            8080,
            boxes::core::egress::TCP_SYN,
        );
        // About 10 MB of frames, far past the queue's budget.
        let rounds = 10 * 1024 * 1024 / (inbound.len() + 2);
        let pushed = tokio::time::timeout(DEADLINE, async {
            for _ in 0..rounds {
                send_frame(&mut h.switch, &inbound).await;
            }
        })
        .await;
        assert!(
            pushed.is_ok(),
            "the switch side keeps draining; it does not wedge"
        );

        wait_for_log(&h.log, "ingress-backpressure").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("destination=100.64.0.9")
                && logged.contains("toward=\"guest\"")
                && logged.contains("rule_matched=\"ingress-backpressure\""),
            "the drop line carries the box's address, the stalled end and the rule, \
             got: {logged}"
        );
        assert!(
            !logged.contains("egress-backpressure"),
            "only the guest-bound queue dropped, got: {logged}"
        );
    }

    #[tokio::test]
    async fn stalled_switch_keeps_guest_side_draining() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        let declared = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        let rounds = 10 * 1024 * 1024 / (declared.len() + 2);
        let pushed = tokio::time::timeout(DEADLINE, async {
            for _ in 0..rounds {
                send_frame(&mut h.guest, &declared).await;
            }
        })
        .await;
        assert!(
            pushed.is_ok(),
            "the guest side keeps draining; it does not wedge"
        );

        wait_for_log(&h.log, "egress-backpressure").await;
        let logged = h.log.contents();
        assert!(
            logged.contains("source=100.64.0.9")
                && logged.contains("toward=\"switch\"")
                && logged.contains("rule_matched=\"egress-backpressure\""),
            "the drop line carries the source address, the stalled end and the rule, \
             got: {logged}"
        );
        assert!(
            !logged.contains("ingress-backpressure"),
            "only the switch-bound queue dropped, got: {logged}"
        );
    }

    /// With neither side stalled, every frame arrives intact and in order on both legs and the
    /// queue drops nothing.
    #[tokio::test]
    async fn fast_path_delivers_every_frame_in_order() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        for round in 0u16..64 {
            let frame = ipv4_frame(LEASE, 6, [10, 1, 2, round.rem_euclid(200) as u8], 80);
            send_frame(&mut h.guest, &frame).await;
            assert_eq!(
                expect_frame(&mut h.switch).await,
                frame,
                "frame {round} reaches the switch intact and in order"
            );
        }

        for round in 0u16..64 {
            let frame = dns_pins::tests::tcp_frame(
                Ipv4Addr::new(10, 1, 2, 3),
                40000,
                Ipv4Addr::from(LEASE),
                8080 + round % 7,
                boxes::core::egress::TCP_SYN,
            );
            send_frame(&mut h.switch, &frame).await;
            assert_eq!(
                expect_frame(&mut h.guest).await,
                frame,
                "frame {round} reaches the guest intact and in order"
            );
        }

        assert!(
            !h.log.contents().contains("backpressure"),
            "a flowing relay drops nothing, got: {}",
            h.log.contents()
        );
    }

    async fn push_frames(stream: &mut UnixStream, frame: &[u8], rounds: usize) -> bool {
        tokio::time::timeout(DEADLINE, async {
            for _ in 0..rounds {
                send_frame(stream, frame).await;
            }
        })
        .await
        .is_ok()
    }

    /// Reads whole frames until `stream` stays silent for `QUIET`, so the next frame read is the
    /// next frame sent.
    async fn drain_until_quiet(stream: &mut UnixStream) -> Vec<Vec<u8>> {
        let mut drained = Vec::new();
        let mut len = [0u8; 2];
        while tokio::time::timeout(super::test_support::QUIET, stream.read_exact(&mut len))
            .await
            .is_ok_and(|read| read.is_ok())
        {
            let mut frame = vec![0u8; u16::from_le_bytes(len) as usize];
            read_within(stream, &mut frame).await;
            drained.push(frame);
        }
        drained
    }

    /// A reply the guest-bound queue drops pins nothing, because the ingress leg takes the queue's
    /// room before it records anything about a frame.
    #[tokio::test]
    async fn a_reply_dropped_at_the_queue_pins_nothing() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        let mut h = gate_over(registry).await;

        let query = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the box's own query reaches the switch, byte for byte"
        );

        let filler = dns_pins::tests::tcp_frame(
            Ipv4Addr::new(10, 1, 2, 3),
            40000,
            Ipv4Addr::from(LEASE),
            8080,
            boxes::core::egress::TCP_SYN,
        );
        let rounds = 10 * 1024 * 1024 / (filler.len() + 2);
        assert!(
            push_frames(&mut h.switch, &filler, rounds).await,
            "the switch side keeps draining; it does not wedge"
        );
        wait_for_log(&h.log, "ingress-backpressure").await;

        // The frames behind the reply exceed any socket buffer, so the ingress leg has read past it
        // when the push completes.
        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let reply = answer_toward(Ipv4Addr::from(LEASE), 40000, "example.com", answer);
        send_frame(&mut h.switch, &reply).await;
        assert!(
            push_frames(&mut h.switch, &filler, rounds / 2).await,
            "the switch side keeps draining past the reply"
        );

        let to_answer = ipv4_frame(LEASE, 6, answer.octets(), 443);
        send_frame(&mut h.guest, &to_answer).await;
        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the answer a dropped reply named stays the host's drop; the marker did"
        );
        assert!(
            !h.log
                .contents()
                .contains("filled the box's host-side DNS admission table"),
            "a reply the box never received pins nothing, got: {}",
            h.log.contents()
        );
    }

    /// The egress leg observes a query only after the queue took it, so a reply to a dropped query
    /// pins nothing.
    #[tokio::test]
    async fn a_query_dropped_at_the_queue_is_not_observed() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("weather", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        let mut h = gate_over(registry).await;

        let marker = ipv4_frame(LEASE, 6, [203, 0, 113, 7], 443);
        let rounds = 10 * 1024 * 1024 / (marker.len() + 2);
        assert!(
            push_frames(&mut h.guest, &marker, rounds).await,
            "the guest side keeps draining; it does not wedge"
        );
        wait_for_log(&h.log, "egress-backpressure").await;

        // The frames behind the query exceed any socket buffer, so the egress leg has read past it
        // when the push completes.
        let query = query_from(Ipv4Addr::from(LEASE), 40000, "example.com");
        send_frame(&mut h.guest, &query).await;
        assert!(
            push_frames(&mut h.guest, &marker, rounds / 2).await,
            "the guest side keeps draining past the query"
        );

        let drained = drain_until_quiet(&mut h.switch).await;
        assert!(
            !drained.contains(&query),
            "the query was dropped at the full queue, so it never reached the switch"
        );

        let answer = Ipv4Addr::new(93, 184, 216, 34);
        let reply = answer_toward(Ipv4Addr::from(LEASE), 40000, "example.com", answer);
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the reply reaches the box in full"
        );
        send_frame(&mut h.guest, &ipv4_frame(LEASE, 6, answer.octets(), 443)).await;
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "a reply to a query the switch never saw pins nothing; the marker did"
        );
    }

    /// The ingress leg takes the queue's room before it records a flow, so a dropped dial spends no
    /// slot under the box's cap.
    #[tokio::test]
    async fn a_dial_dropped_at_the_queue_records_no_reply_flow() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let h = gate_over_control(
            registry,
            expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp"),
        )
        .await;
        let (mut guest, mut switch) = connect_over(&h).await;

        // The filler is mid-stream segments at a port no publish dials, so it opens no flow whether
        // delivered or not.
        let filler = dns_pins::tests::tcp_frame(
            Ipv4Addr::new(10, 1, 2, 3),
            40000,
            Ipv4Addr::from(LEASE),
            9999,
            boxes::core::egress::TCP_ACK,
        );
        let rounds = 10 * 1024 * 1024 / (filler.len() + 2);
        assert!(
            push_frames(&mut switch, &filler, rounds).await,
            "the switch side keeps draining; it does not wedge"
        );
        wait_for_log(&h.log, "ingress-backpressure").await;

        let dial = dns_pins::tests::tcp_frame(
            SUBNET.gateway(),
            40000,
            Ipv4Addr::from(LEASE),
            18080,
            boxes::core::egress::TCP_SYN,
        );
        send_frame(&mut switch, &dial).await;
        assert!(
            push_frames(&mut switch, &filler, rounds / 2).await,
            "the switch side keeps draining past the dial"
        );
        assert!(
            matches!(kernel_records(&h, LEASE), None | Some(0)),
            "a dial the box never received records no flow, got {:?}",
            kernel_records(&h, LEASE)
        );

        let drained = drain_until_quiet(&mut guest).await;
        assert!(
            !drained.contains(&dial),
            "the dial was dropped at the full queue, so it never reached the box"
        );
        assert!(
            matches!(kernel_records(&h, LEASE), None | Some(0)),
            "nothing the queue held recorded a flow either"
        );
        send_frame(&mut switch, &dial).await;
        assert_eq!(
            expect_frame(&mut guest).await,
            dial,
            "the dial reaches the box once the guest reads again"
        );
        wait_for_log(
            &h.log,
            "recorded the box's first inbound flow at its published port",
        )
        .await;
        assert_eq!(
            kernel_records(&h, LEASE),
            Some(1),
            "the delivered dial is the one flow the box holds a record for"
        );
    }

    #[tokio::test]
    async fn a_stalled_relay_leaves_another_relay_flowing() {
        const OTHER: [u8; 4] = [100, 64, 0, 10];
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        registry.register(
            BoxRegistration::new("api", Ipv4Addr::from(OTHER), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8081])
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
        let mut h = gate_over(registry).await;
        let (mut other_guest, mut other_switch) = connect_over(&h).await;

        let inbound = dns_pins::tests::tcp_frame(
            Ipv4Addr::new(10, 1, 2, 3),
            40000,
            Ipv4Addr::from(LEASE),
            8080,
            boxes::core::egress::TCP_ACK,
        );
        let rounds = 10 * 1024 * 1024 / (inbound.len() + 2);
        assert!(
            push_frames(&mut h.switch, &inbound, rounds).await,
            "the stalled box's switch side keeps draining; it does not wedge"
        );
        wait_for_log(&h.log, "ingress-backpressure").await;

        for round in 0u8..32 {
            let egress = ipv4_frame(OTHER, 6, [10, 1, 2, round], 80);
            send_frame(&mut other_guest, &egress).await;
            assert_eq!(
                expect_frame(&mut other_switch).await,
                egress,
                "the flowing box's frame {round} reaches the switch"
            );
            let ingress = dns_pins::tests::tcp_frame(
                Ipv4Addr::new(10, 1, 2, round),
                40000,
                Ipv4Addr::from(OTHER),
                8081,
                boxes::core::egress::TCP_ACK,
            );
            send_frame(&mut other_switch, &ingress).await;
            assert_eq!(
                expect_frame(&mut other_guest).await,
                ingress,
                "the flowing box's inbound frame {round} reaches it"
            );
        }

        let logged = h.log.contents();
        assert!(
            logged.contains("destination=100.64.0.9")
                && !logged.contains("destination=100.64.0.10")
                && !logged.contains("source=100.64.0.10"),
            "the backpressure line names the stalled box only, got: {logged}"
        );
    }

    #[tokio::test]
    async fn drain_frames_writes_its_queue_then_exits_when_the_queue_closes() {
        let (ours, mut theirs) = UnixStream::pair().expect("a socket pair");
        let (_read, write) = ours.into_split();
        let (queue, drain) = mpsc::channel(4);
        queue
            .send(b"one".to_vec())
            .await
            .expect("the queue is open");
        queue
            .send(b"two".to_vec())
            .await
            .expect("the queue is open");
        drop(queue);
        let result = tokio::time::timeout(DEADLINE, super::drain_frames(drain, write))
            .await
            .expect("the writer exits once its queue closes");
        assert!(result.is_ok(), "a closed queue is a clean exit: {result:?}");
        let mut written = [0u8; 6];
        read_within(&mut theirs, &mut written).await;
        assert_eq!(
            &written, b"onetwo",
            "every queued frame is written, in order"
        );
    }

    #[tokio::test]
    async fn drain_frames_reports_a_write_the_peer_refuses() {
        let (ours, theirs) = UnixStream::pair().expect("a socket pair");
        drop(theirs);
        let (_read, write) = ours.into_split();
        let (queue, drain) = mpsc::channel(4);
        queue.send(vec![0u8; 64]).await.expect("the queue is open");
        let result = tokio::time::timeout(DEADLINE, super::drain_frames(drain, write))
            .await
            .expect("the writer exits on the refused write");
        assert!(result.is_err(), "a refused write is the writer's error");
        drop(queue);
    }

    /// Full-size frames sent into a far end that is not reading: more bytes than a socket buffer
    /// holds, and fewer frames than either queue holds, so neither drops any of them.
    const CLOSING_FRAMES: u16 = 400;

    fn full_size(mut frame: Vec<u8>) -> Vec<u8> {
        frame.resize(super::max_frame(), 0);
        frame
    }

    /// The switch is not reading while the guest sends, so the frames the egress leg admitted wait
    /// in the switch-bound queue. The relay's teardown lets the writer finish its queue before it
    /// goes.
    #[tokio::test]
    async fn a_guest_close_still_delivers_what_it_sent_first() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        let frames: Vec<Vec<u8>> = (0..CLOSING_FRAMES)
            .map(|round| {
                let [high, low] = round.to_be_bytes();
                full_size(ipv4_frame(LEASE, 6, [10, 1, high, low], 80))
            })
            .collect();
        for frame in &frames {
            send_frame(&mut h.guest, frame).await;
        }
        // Do not run `shutdown` and the receive loop concurrently. The peer must read nothing until
        // the sender has closed, so the frames are provably still in the relay's queue at the
        // close. On this current-thread runtime `UnixStream::shutdown` resolves without yielding,
        // so the relay observes the close only when the first `expect_frame` yields, with the
        // receive already in progress.
        h.guest
            .shutdown()
            .await
            .expect("the guest closes its sending side");
        for (round, frame) in frames.iter().enumerate() {
            assert_eq!(
                &expect_frame(&mut h.switch).await,
                frame,
                "frame {round}, sent before the close, reaches the switch"
            );
        }
        assert!(
            !h.log.contents().contains("backpressure"),
            "the queue held every frame, got: {}",
            h.log.contents()
        );
    }

    #[tokio::test]
    async fn a_switch_close_still_delivers_what_it_sent_first() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        let frames: Vec<Vec<u8>> = (0..CLOSING_FRAMES)
            .map(|round| {
                let [high, low] = round.to_be_bytes();
                full_size(dns_pins::tests::tcp_frame(
                    Ipv4Addr::new(10, 1, high, low),
                    40000,
                    Ipv4Addr::from(LEASE),
                    8080,
                    boxes::core::egress::TCP_ACK,
                ))
            })
            .collect();
        for frame in &frames {
            send_frame(&mut h.switch, frame).await;
        }
        h.switch
            .shutdown()
            .await
            .expect("the switch closes its sending side");
        for (round, frame) in frames.iter().enumerate() {
            assert_eq!(
                &expect_frame(&mut h.guest).await,
                frame,
                "frame {round}, sent before the close, reaches the guest"
            );
        }
        assert!(
            !h.log.contents().contains("backpressure"),
            "the queue held every frame, got: {}",
            h.log.contents()
        );
    }

    /// The guest reads nothing until the whole burst is sent, so all of it waits in the guest-bound
    /// queue, apart from what the socket buffers hold.
    #[tokio::test]
    async fn a_burst_of_tcp_windows_toward_a_box_waits_for_the_guest() {
        const BURST_FRAMES: u16 = 3000;
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        let segment = |round: u16| {
            let [high, low] = round.to_be_bytes();
            full_size(dns_pins::tests::tcp_frame(
                Ipv4Addr::new(10, 1, high, low),
                40000,
                Ipv4Addr::from(LEASE),
                8080,
                boxes::core::egress::TCP_ACK,
            ))
        };
        for round in 0..BURST_FRAMES {
            send_frame(&mut h.switch, &segment(round)).await;
        }
        for round in 0..BURST_FRAMES {
            assert_eq!(
                expect_frame(&mut h.guest).await,
                segment(round),
                "frame {round} of the burst reaches the guest, in order"
            );
        }
        assert!(
            !h.log.contents().contains("backpressure"),
            "the queue held the burst, got: {}",
            h.log.contents()
        );
    }

    /// The flush a clean close earns is bounded and the writer is aborted past the bound, so a
    /// stalled switch cannot hold the relay's teardown.
    #[tokio::test]
    async fn a_stalled_switch_does_not_hold_the_relay_past_a_guest_close() {
        let registry = BoxRegistry::new(SUBNET);
        tcp_lan_box(&registry, LEASE);
        let mut h = gate_over(registry).await;

        let declared = ipv4_frame(LEASE, 6, [10, 1, 2, 3], 80);
        let rounds = 10 * 1024 * 1024 / (declared.len() + 2);
        assert!(
            push_frames(&mut h.guest, &declared, rounds).await,
            "the guest side keeps draining; it does not wedge"
        );
        h.guest
            .shutdown()
            .await
            .expect("the guest closes its sending side");
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(DEADLINE, h.guest.read_to_end(&mut rest)).await;
        assert!(
            closed.is_ok_and(|read| read.is_ok()),
            "the relay ends, and closes the guest's connection, while the switch stays stalled"
        );
    }

    /// A failed writer says its own error at teardown, because the leg feeding it can end the relay
    /// first on the closed queue. An aborted writer says nothing.
    #[tokio::test]
    async fn end_writer_says_the_error_of_a_writer_that_already_failed() {
        let (log, _guard) = super::test_support::capture_log();
        let mut failed = tokio::spawn(async {
            Err::<(), _>(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the peer refused the bytes",
            ))
        });
        while !failed.is_finished() {
            tokio::task::yield_now().await;
        }
        super::end_writer(&mut failed, false, super::SWITCH_WRITER_FAILED).await;
        let logged = log.contents();
        assert!(
            logged.contains(super::SWITCH_WRITER_FAILED)
                && logged.contains("the peer refused the bytes"),
            "the failed writer's own error is said, got: {logged}"
        );

        let mut stalled = tokio::spawn(std::future::pending::<io::Result<()>>());
        tokio::time::timeout(
            DEADLINE,
            super::end_writer(&mut stalled, true, super::GUEST_WRITER_FAILED),
        )
        .await
        .expect("a writer that never finishes is aborted past the flush bound");
        assert!(stalled.is_finished(), "the stalled writer is gone");
        assert!(
            !log.contents().contains(super::GUEST_WRITER_FAILED),
            "an aborted writer is not a failed write, got: {}",
            log.contents()
        );
    }

    /// Dropping the guard aborts the tasks it holds, so a relay aborted from outside, which never
    /// reaches its own teardown, detaches none of them.
    #[tokio::test]
    async fn abort_on_drop_ends_the_tasks_it_holds() {
        let tasks = [
            tokio::spawn(std::future::pending::<()>()),
            tokio::spawn(std::future::pending::<()>()),
            tokio::spawn(std::future::pending::<()>()),
        ];
        let guard = super::AbortOnDrop(tasks.each_ref().map(tokio::task::JoinHandle::abort_handle));
        drop(guard);
        for task in tasks {
            let ended = tokio::time::timeout(DEADLINE, task)
                .await
                .expect("an aborted task ends");
            assert!(
                ended.is_err_and(|error| error.is_cancelled()),
                "the guard's drop cancelled the task"
            );
        }
    }

    fn row_naming(names: &[&str]) -> BoxRegistry {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("probe", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: Some(names.iter().map(ToString::to_string).collect()),
                    deny_subnets: None,
                }),
        );
        registry
    }

    async fn ask_through(h: &mut super::test_support::GateHarness, name: &str, port: u16) {
        let query = query_from(Ipv4Addr::from(LEASE), port, name);
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the box's query reaches the switch"
        );
    }

    async fn answer_through(h: &mut super::test_support::GateHarness, port: u16, datagram: &[u8]) {
        let reply = dns_pins::tests::udp_payload_frame(
            SUBNET.dns_server(),
            53,
            Ipv4Addr::from(LEASE),
            port,
            datagram,
        );
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the answer reaches the box"
        );
    }

    #[tokio::test]
    async fn an_answer_with_another_id_admits_nothing() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        ask_through(&mut h, "example.com", 40000).await;
        let forged = dns_pins::tests::dns_response_with(0x1234, "example.com", &[site]);
        answer_through(&mut h, 40000, &forged).await;
        assert!(
            !kernel_admits(&h, LEASE, site.octets()),
            "an answer with another id admits nothing"
        );
        let own = dns_pins::tests::dns_response("example.com", &[site]);
        answer_through(&mut h, 40000, &own).await;
        assert!(
            kernel_admits(&h, LEASE, site.octets()),
            "the answer with the question's id admits its address"
        );
    }

    #[tokio::test]
    async fn an_answer_to_another_port_admits_nothing() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        ask_through(&mut h, "example.com", 40000).await;
        let answer = dns_pins::tests::dns_response("example.com", &[site]);
        answer_through(&mut h, 40001, &answer).await;
        assert!(
            !kernel_admits(&h, LEASE, site.octets()),
            "an answer to another port admits nothing"
        );
        answer_through(&mut h, 40000, &answer).await;
        assert!(
            kernel_admits(&h, LEASE, site.octets()),
            "the answer to the question's port admits its address"
        );
    }

    #[tokio::test]
    async fn a_second_answer_to_a_question_already_answered_admits_nothing() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        let other = Ipv4Addr::new(93, 184, 216, 35);
        ask_through(&mut h, "example.com", 40000).await;
        let first = dns_pins::tests::dns_response("example.com", &[site]);
        answer_through(&mut h, 40000, &first).await;
        assert!(
            kernel_admits(&h, LEASE, site.octets()),
            "the first answer admits its address"
        );
        let replayed = dns_pins::tests::dns_response("example.com", &[other]);
        answer_through(&mut h, 40000, &replayed).await;
        assert!(
            !kernel_admits(&h, LEASE, other.octets()),
            "an answer to a question already answered admits nothing"
        );
    }

    /// A box-zone name answered with another box's address admits nothing, because reach to another
    /// box is the box-name rule's.
    #[tokio::test]
    async fn a_box_zone_name_answered_with_a_boxs_address_admits_nothing() {
        let mut h = gate_over(row_naming(&["web.min.internal"])).await;
        let other_box = Ipv4Addr::new(100, 64, 0, 10);
        let public = Ipv4Addr::new(93, 184, 216, 34);
        ask_through(&mut h, "web.min.internal", 40000).await;
        let answer = dns_pins::tests::dns_response("web.min.internal", &[other_box, public]);
        answer_through(&mut h, 40000, &answer).await;
        // The plane address is kept out by the floor; the public address is
        // admitted only because box_zone is false: with it true, a box-zone
        // name admits only plane addresses, which the floor then removes.
        assert!(
            !kernel_admits(&h, LEASE, other_box.octets()),
            "a box's address named by a box-zone name is admitted for no box"
        );
        assert!(
            kernel_admits(&h, LEASE, public.octets()),
            "the answer was taken: its public address is admitted"
        );
    }

    /// A row allowing no subnet, so a frame the box sends to the forwarder passes only on a reply
    /// record. The gateway is otherwise the control surface.
    fn web_registration() -> BoxRegistration {
        BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
            .with_admitted_ports([8080])
            .with_egress_policy(EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(vec![]),
                allow_dns_hosts: None,
                deny_subnets: None,
            })
    }

    async fn published_web() -> (
        super::test_support::GateHarness,
        UnixStream,
        UnixStream,
        BoxRegistry,
    ) {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(web_registration());
        let publish = expose_request("127.0.0.1:8080", "100.64.0.9:18080", "tcp");
        let h = gate_over_control(registry.clone(), publish).await;
        let (guest, switch) = connect_over(&h).await;
        (h, guest, switch, registry)
    }

    fn forwarded(port: u16, toward_box: bool, flags: u8) -> Vec<u8> {
        let forwarder = SUBNET.gateway();
        let lease = Ipv4Addr::from(LEASE);
        if toward_box {
            dns_pins::tests::tcp_frame(forwarder, port, lease, 18080, flags)
        } else {
            dns_pins::tests::tcp_frame(lease, 18080, forwarder, port, flags)
        }
    }

    async fn delivered(switch: &mut UnixStream, guest: &mut UnixStream, frame: &[u8]) {
        send_frame(switch, frame).await;
        assert_eq!(
            expect_frame(guest).await,
            frame,
            "the frame is delivered toward the box"
        );
    }

    async fn passes(guest: &mut UnixStream, switch: &mut UnixStream, frame: &[u8], what: &str) {
        send_frame(guest, frame).await;
        assert_eq!(expect_frame(switch).await, frame, "{what}");
    }

    fn forwarded_record(h: &super::test_support::GateHarness, port: u16) -> bool {
        kernel_holds_record(h, LEASE, 18080, SUBNET.gateway().octets(), port)
    }

    /// Both FINs leave the record in its closed window, and no frame of the conversation removes
    /// it.
    #[tokio::test]
    async fn the_boxs_last_ack_and_a_retransmitted_fin_pass_after_both_fins() {
        use boxes::core::egress::{TCP_ACK, TCP_FIN, TCP_SYN};
        let (h, mut guest, mut switch, _registry) = published_web().await;
        delivered(&mut switch, &mut guest, &forwarded(40000, true, TCP_SYN)).await;
        let answer = forwarded(40000, false, TCP_SYN | TCP_ACK);
        passes(&mut guest, &mut switch, &answer, "the box's answer passes").await;
        delivered(
            &mut switch,
            &mut guest,
            &forwarded(40000, true, TCP_FIN | TCP_ACK),
        )
        .await;
        let fin = forwarded(40000, false, TCP_FIN | TCP_ACK);
        passes(&mut guest, &mut switch, &fin, "the box's FIN passes").await;
        assert!(
            forwarded_record(&h, 40000),
            "both FINs leave the record for its closed window"
        );
        let last_ack = forwarded(40000, false, TCP_ACK);
        passes(
            &mut guest,
            &mut switch,
            &last_ack,
            "the box's last acknowledgement passes",
        )
        .await;
        passes(
            &mut guest,
            &mut switch,
            &fin,
            "a retransmitted FIN from the box passes",
        )
        .await;
    }

    #[tokio::test]
    async fn the_box_is_heard_for_the_closed_window_after_the_clients_reset() {
        use boxes::core::egress::{TCP_ACK, TCP_RST, TCP_SYN};
        let (h, mut guest, mut switch, _registry) = published_web().await;
        delivered(&mut switch, &mut guest, &forwarded(40000, true, TCP_SYN)).await;
        let answer = forwarded(40000, false, TCP_SYN | TCP_ACK);
        passes(&mut guest, &mut switch, &answer, "the box's answer passes").await;
        delivered(&mut switch, &mut guest, &forwarded(40000, true, TCP_RST)).await;
        assert!(
            forwarded_record(&h, 40000),
            "the client's reset leaves the record for its closed window"
        );
        let late = forwarded(40000, false, TCP_ACK);
        passes(
            &mut guest,
            &mut switch,
            &late,
            "the box is heard after the client's reset",
        )
        .await;
    }

    #[tokio::test]
    async fn a_full_tables_finished_conversation_gives_its_place_to_a_new_dial_at_once() {
        use boxes::core::egress::{TCP_ACK, TCP_FIN, TCP_SYN};
        let (h, mut guest, mut switch, _registry) = published_web().await;
        h.table.kernel_shrink_reply_cap_for_tests(LEASE, 2);
        for port in [40000, 40001] {
            delivered(&mut switch, &mut guest, &forwarded(port, true, TCP_SYN)).await;
            let answer = forwarded(port, false, TCP_SYN | TCP_ACK);
            passes(&mut guest, &mut switch, &answer, "the box's answer passes").await;
        }
        // Port 40000 finishes on both sides and port 40001 on the client's side alone.
        for frame in [
            forwarded(40000, true, TCP_FIN | TCP_ACK),
            forwarded(40001, true, TCP_FIN | TCP_ACK),
        ] {
            delivered(&mut switch, &mut guest, &frame).await;
        }
        let fin = forwarded(40000, false, TCP_FIN | TCP_ACK);
        passes(&mut guest, &mut switch, &fin, "the box's FIN passes").await;

        delivered(&mut switch, &mut guest, &forwarded(40002, true, TCP_SYN)).await;
        assert!(
            forwarded_record(&h, 40002),
            "the new dial takes the finished conversation's place at once"
        );
        let answer = forwarded(40002, false, TCP_SYN | TCP_ACK);
        passes(
            &mut guest,
            &mut switch,
            &answer,
            "the box's answer to the new dial passes",
        )
        .await;

        let marker = forwarded(40001, true, TCP_ACK);
        send_frame(&mut switch, &forwarded(40003, true, TCP_SYN)).await;
        delivered(&mut switch, &mut guest, &marker).await;
        assert!(
            !forwarded_record(&h, 40003),
            "no place is free: no record for a further dial"
        );
        assert!(
            forwarded_record(&h, 40001),
            "the conversation one side has not finished keeps its place"
        );
        wait_for_log(
            &h.log,
            "refused an inbound flow at the box's reply-flow cap",
        )
        .await;
        assert_eq!(
            h.table.kernel_for_tests().refused_at_cap_of(LEASE),
            Some(1),
            "the refusal is counted for the box"
        );
    }

    #[tokio::test]
    async fn conversations_the_box_closes_never_fill_the_reply_table() {
        use boxes::core::egress::{TCP_ACK, TCP_FIN, TCP_SYN};
        let (h, mut guest, mut switch, _registry) = published_web().await;
        h.table.kernel_shrink_reply_cap_for_tests(LEASE, 2);
        for port in [40000, 40001, 40002] {
            delivered(&mut switch, &mut guest, &forwarded(port, true, TCP_SYN)).await;
            let answer = forwarded(port, false, TCP_SYN | TCP_ACK);
            passes(&mut guest, &mut switch, &answer, "the box's answer passes").await;
            let fin = forwarded(port, false, TCP_FIN | TCP_ACK);
            passes(&mut guest, &mut switch, &fin, "the box's FIN passes").await;
            delivered(
                &mut switch,
                &mut guest,
                &forwarded(port, true, TCP_FIN | TCP_ACK),
            )
            .await;
        }
        assert!(
            !h.log
                .contents()
                .contains("refused an inbound flow at the box's reply-flow cap"),
            "no refusal at the cap is said"
        );
        assert_eq!(
            h.table.kernel_for_tests().refused_at_cap_of(LEASE),
            Some(0),
            "and none is counted"
        );
    }

    /// The relay cannot reach this, because the kernel's reading chooses the tables by the frame's
    /// destination. The check hands the decision another box's tables directly.
    #[test]
    fn a_frame_meeting_another_boxs_tables_is_dropped_and_said_as_an_error() {
        use netcore::flow::Inbound;
        use netcore::ingress::Seen;
        let (log, _guard) = capture_log();
        let registry = BoxRegistry::new(SUBNET);
        registry.register(web_registration());
        let other = [100, 64, 0, 10];
        registry.register(BoxRegistration::new(
            "other",
            Ipv4Addr::from(other),
            Ipv4Addr::LOCALHOST,
        ));
        let table = registry.table();
        let dial = forwarded(40000, true, boxes::core::egress::TCP_SYN);
        let said = table
            .kernel_for_tests()
            .record_toward_guest_into(&dial, true, table.kernel_now(), other)
            .expect("the other box's tables take the frame's reading");
        assert_eq!(said.seen, Seen::Flow(Inbound::NotThisBox));
        let pkt = parse_l4(&dial).expect("the dial is a whole segment");
        let record = table.by_source(LEASE).expect("the box's row is held");
        assert!(
            !super::deliver_toward_guest(&said, Some((&pkt, Some(&record))), &DropLimiter::new()),
            "the frame is dropped"
        );
        assert!(
            log.contents().contains(
                "the network kernel's tables for the frame's destination belong to another box"
            ),
            "the drop is said as an error: {}",
            log.contents()
        );
    }

    /// A refusal at the reply table's cap and the proxy's opening packet are said naming the
    /// address and no box when the registry holds no row there by the time of the line. A frame
    /// whose destination had no tables is delivered and nothing is said.
    #[test]
    fn a_refused_delivery_is_said_when_no_row_is_held_at_its_destination() {
        use netcore::flow::Inbound;
        use netcore::ingress::Seen;
        let (log, _guard) = capture_log();
        let registry = BoxRegistry::new(SUBNET);
        registry.register(web_registration());
        let table = registry.table();
        let dial = forwarded(40000, true, boxes::core::egress::TCP_SYN);
        let mut toward = table
            .kernel_ingress(&dial, true, table.kernel_now())
            .expect("no lock is poisoned");
        assert!(toward.observed, "the destination has tables");
        let mut said = toward.recorded.expect("the box's tables take the frame");
        assert!(registry.withdraw(Ipv4Addr::from(LEASE)).is_some());
        let limiter = DropLimiter::new();
        for (seen, line) in [
            (
                Seen::Flow(Inbound::TableFull),
                "refused an inbound flow at the box's reply-flow cap",
            ),
            (
                Seen::ProxyOpening,
                "dropped an opening TCP packet from the box egress proxy's address",
            ),
        ] {
            said.seen = seen;
            toward.recorded = Some(said);
            let pkt = parse_l4(&dial).expect("the dial is a whole segment");
            assert!(
                super::settle_toward_guest(&toward, Some(pkt), &table, &limiter).is_none(),
                "the frame is dropped"
            );
            assert!(log.contents().contains(line), "{}", log.contents());
        }
        let unheld = table
            .kernel_ingress(&dial, true, table.kernel_now())
            .expect("no lock is poisoned");
        assert_eq!(
            (unheld.observed, unheld.recorded),
            (false, None),
            "the destination has no tables now"
        );
        let pkt = parse_l4(&dial).expect("the dial is a whole segment");
        assert!(
            matches!(
                super::settle_toward_guest(&unheld, Some(pkt), &table, &limiter),
                Some((None, None))
            ),
            "a frame for no box is delivered"
        );
    }

    #[tokio::test]
    async fn at_a_full_notes_table_another_clients_connect_is_refused_a_note() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("web", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_admitted_ports([8080])
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        let mut h = gate_over(registry).await;
        h.table.kernel_shrink_notes_cap_for_tests(LEASE, 1, 1);
        let first = sibling_syn([100, 64, 0, 10], LEASE, 18121, 1000);
        let second = sibling_syn([100, 64, 0, 11], LEASE, 18122, 2000);
        for syn in [&first, &second] {
            send_frame(&mut h.switch, syn).await;
            assert_eq!(
                &expect_frame(&mut h.guest).await,
                syn,
                "the connect at a port no publish dials is delivered"
            );
        }
        send_frame(&mut h.guest, &refusal_of(&second)).await;
        let answer = refusal_of(&first);
        send_frame(&mut h.guest, &answer).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            answer,
            "the first client's reset passes on its note; the second's, noted nowhere, did not"
        );
        expect_silence(&mut h.switch).await;
    }

    #[tokio::test]
    async fn a_row_registered_again_holds_no_record_from_before() {
        use boxes::core::egress::{TCP_ACK, TCP_SYN};
        let (h, mut guest, mut switch, registry) = published_web().await;
        delivered(&mut switch, &mut guest, &forwarded(40000, true, TCP_SYN)).await;
        let answer = forwarded(40000, false, TCP_SYN | TCP_ACK);
        passes(&mut guest, &mut switch, &answer, "the box's answer passes").await;
        registry.register(web_registration());
        assert!(
            !forwarded_record(&h, 40000),
            "the row registered again holds no record"
        );
        send_frame(&mut guest, &forwarded(40000, false, TCP_ACK)).await;
        expect_silence(&mut switch).await;
    }

    fn with_response_code(mut datagram: Vec<u8>, code: u8) -> Vec<u8> {
        datagram[3] = (datagram[3] & 0xf0) | code;
        datagram
    }

    fn with_last_record_in_ch(mut datagram: Vec<u8>) -> Vec<u8> {
        // The A record's tail: class (2), TTL (4), length (2), address (4).
        let class = datagram.len() - 12;
        datagram[class..class + 2].copy_from_slice(&3u16.to_be_bytes());
        datagram
    }

    fn with_the_question_twice(datagram: &[u8]) -> Vec<u8> {
        let mut end = 12;
        while datagram[end] != 0 {
            end += 1 + usize::from(datagram[end]);
        }
        end += 1 + 4;
        let mut twice = datagram[..end].to_vec();
        twice[4..6].copy_from_slice(&2u16.to_be_bytes());
        twice.extend_from_slice(&datagram[12..end]);
        twice.extend_from_slice(&datagram[end..]);
        twice
    }

    #[tokio::test]
    async fn an_answer_the_kernels_reader_refuses_admits_nothing() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        let site = |last| Ipv4Addr::new(93, 184, 216, last);
        let answer = |last| dns_pins::tests::dns_response("example.com", &[site(last)]);
        // Each case its own address and its own question, so no case reads
        // another's admission.
        let refused = [
            (
                "an error code",
                40000,
                31,
                with_response_code(answer(31), 2),
            ),
            (
                "a record in class CH",
                40001,
                32,
                with_last_record_in_ch(answer(32)),
            ),
            (
                "two questions",
                40002,
                33,
                with_the_question_twice(&answer(33)),
            ),
        ];
        for (what, port, last, datagram) in refused {
            ask_through(&mut h, "example.com", port).await;
            answer_through(&mut h, port, &datagram).await;
            assert!(
                !kernel_admits(&h, LEASE, site(last).octets()),
                "an answer with {what} admits nothing"
            );
        }
        ask_through(&mut h, "example.com", 40003).await;
        answer_through(&mut h, 40003, &answer(34)).await;
        assert!(
            kernel_admits(&h, LEASE, site(34).octets()),
            "the well-formed answer admits its address"
        );
    }

    #[tokio::test]
    async fn a_rebinding_answers_refused_addresses_are_admitted_nowhere_and_said() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("probe", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: Some(vec!["198.51.100.0/24".to_string()]),
                }),
        );
        let mut h = gate_over(registry).await;
        let denied = Ipv4Addr::new(198, 51, 100, 7);
        let private = Ipv4Addr::new(10, 0, 0, 5);
        let public = Ipv4Addr::new(93, 184, 216, 34);
        ask_through(&mut h, "example.com", 40000).await;
        let answer = dns_pins::tests::dns_response("example.com", &[denied, private, public]);
        answer_through(&mut h, 40000, &answer).await;
        assert!(
            !kernel_admits(&h, LEASE, denied.octets()),
            "an address in the denied range is admitted nowhere"
        );
        assert!(
            !kernel_admits(&h, LEASE, private.octets()),
            "a private address the row does not allow is admitted nowhere"
        );
        assert!(
            kernel_admits(&h, LEASE, public.octets()),
            "the answer's public address is admitted"
        );
        wait_for_log(&h.log, "dns-rebinding-denied-subnet").await;
        wait_for_log(&h.log, "dns-rebinding-infrastructure").await;
    }

    #[tokio::test]
    async fn an_address_past_the_admission_tables_room_is_not_admitted() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        let held: Vec<Ipv4Addr> = (1..=32)
            .map(|last| Ipv4Addr::new(93, 184, 216, last))
            .collect();
        ask_through(&mut h, "example.com", 40000).await;
        let filling = dns_pins::tests::dns_response("example.com", &held);
        answer_through(&mut h, 40000, &filling).await;
        assert!(
            held.iter()
                .all(|address| kernel_admits(&h, LEASE, address.octets())),
            "one name's 32 addresses fill the table"
        );
        let past = Ipv4Addr::new(93, 184, 216, 100);
        ask_through(&mut h, "example.com", 40001).await;
        let answer = dns_pins::tests::dns_response("example.com", &[past]);
        answer_through(&mut h, 40001, &answer).await;
        assert!(
            !kernel_admits(&h, LEASE, past.octets()),
            "an address past the table's room is not admitted"
        );
        assert!(
            held.iter()
                .all(|address| kernel_admits(&h, LEASE, address.octets())),
            "the addresses held keep their places"
        );
    }

    /// Read at debug, which the relay harness's log does not keep.
    #[test]
    fn an_address_refused_for_room_is_said_and_counted() {
        let log = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let registry = row_naming(&["example.com"]);
        let table = registry.table();
        let resolver = SUBNET.dns_server();
        let exchange = |port: u16, addrs: &[Ipv4Addr]| {
            let asked = table.kernel_question(
                LEASE,
                table.asked_now(LEASE),
                false,
                resolver.octets(),
                "example.com",
                0x522a,
                port,
                table.kernel_now(),
            );
            assert!(matches!(asked, Ok(Some(_))), "the box asks its name");
            let datagram = dns_pins::tests::dns_response("example.com", addrs);
            let said = table.kernel_answer_said(
                std::net::SocketAddrV4::new(resolver, 53),
                LEASE,
                port,
                &datagram,
                table.kernel_now(),
            );
            super::say_answer(&said, &table, LEASE, &datagram, &DropLimiter::new());
        };
        let held: Vec<Ipv4Addr> = (1..=32)
            .map(|last| Ipv4Addr::new(93, 184, 216, last))
            .collect();
        exchange(40000, &held);
        exchange(40001, &[Ipv4Addr::new(93, 184, 216, 100)]);
        let logged = log.contents();
        let room = "refused a resolved name's answers past the per-name cap on the host";
        assert_eq!(logged.matches(room).count(), 1, "said once: {logged}");
        let line = logged
            .lines()
            .find(|line| line.contains(room))
            .expect("the room line was written");
        assert!(
            line.contains("switch_addr=100.64.0.9")
                && line.contains("name=\"example.com\"")
                && line.contains("over_cap=[93.184.216.100]")
                && line.contains("cap=32"),
            "the line names the box, the name, the refused and the quota: {line}"
        );
        assert_eq!(
            table.kernel_for_tests().refused_for_room_of(LEASE),
            Some(1),
            "the refusal is counted for the box"
        );
    }

    fn register_naming_again(registry: &BoxRegistry, names: &[&str]) {
        registry.register(
            BoxRegistration::new("probe", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: Some(names.iter().map(ToString::to_string).collect()),
                    deny_subnets: None,
                }),
        );
    }

    /// Read at debug, which the relay harness's log does not keep, so the line functions are called
    /// as the relay calls them.
    #[test]
    fn a_refusal_is_said_naming_no_box_once_the_row_at_the_address_is_another_one() {
        let log = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let registry = row_naming(&["example.com"]);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        table.adopt_node_baseline(&baseline);
        let garbage = [0x12, 0x34, 0x01];
        let frame = dns_pins::tests::udp_payload_frame(
            Ipv4Addr::from(LEASE),
            40000,
            SUBNET.dns_server(),
            53,
            &garbage,
        );
        let facts = netcore::frame::parse_frame(&frame);
        let (query, datagram) = super::kernel_facts::udp_datagram(&frame, &facts)
            .expect("the query is a whole datagram");
        let unreadable = "passing an unparseable DNS query through unrecorded on the host";
        let lines = || {
            log.contents()
                .lines()
                .filter(|line| line.contains(unreadable))
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };

        let decided = super::guest_frame(&frame, &table, &baseline, table.kernel_now());
        super::say_question(
            &table,
            &decided,
            LEASE,
            &query,
            datagram,
            false,
            table.kernel_now(),
        );
        assert!(
            lines()
                .last()
                .is_some_and(|line| line.contains("namespace=probe")),
            "while the row is the one decided for, the line names it: {:?}",
            lines()
        );

        let decided = super::guest_frame(&frame, &table, &baseline, table.kernel_now());
        register_naming_again(&registry, &["example.com"]);
        super::say_question(
            &table,
            &decided,
            LEASE,
            &query,
            datagram,
            false,
            table.kernel_now(),
        );
        let said = lines();
        assert_eq!(said.len(), 2, "the refusal is said again: {said:?}");
        assert!(
            !said[1].contains("namespace="),
            "with another row at the address, it names no box: {}",
            said[1]
        );

        let question = query_from(Ipv4Addr::from(LEASE), 40001, "example.com");
        let facts = netcore::frame::parse_frame(&question);
        let (query, datagram) = super::kernel_facts::udp_datagram(&question, &facts)
            .expect("the question is a whole datagram");
        let decided = super::guest_frame(&question, &table, &baseline, table.kernel_now());
        register_naming_again(&registry, &["example.com"]);
        super::say_question(
            &table,
            &decided,
            LEASE,
            &query,
            datagram,
            true,
            table.kernel_now(),
        );
        let moved =
            "not recorded: the row the question was decided for is no longer at its address";
        let line = log
            .contents()
            .lines()
            .find(|line| line.contains(moved))
            .map(ToString::to_string)
            .expect("the unrecorded question is said");
        assert!(
            line.contains("name=example.com") && !line.contains("namespace="),
            "the line names the question and no box: {line}"
        );
    }

    /// Read at debug, which the relay harness's log does not keep, so the line function is called
    /// as the relay calls it.
    #[test]
    fn a_query_to_another_hosts_dns_port_says_no_oversized_or_unreadable_line() {
        let log = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let registry = row_naming(&["example.com"]);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        table.adopt_node_baseline(&baseline);
        let garbage = [0x12, 0x34, 0x01];
        let oversized = vec![0u8; dns_pins::MAX_DATAGRAM + 1];
        let unreadable = "passing an unparseable DNS query through unrecorded on the host";
        let too_large = "ignoring an oversized DNS query at the host-side admission table";
        let count = |line: &str| log.contents().matches(line).count();
        let say_to = |dst: Ipv4Addr| {
            let frame =
                dns_pins::tests::udp_payload_frame(Ipv4Addr::from(LEASE), 40000, dst, 53, &garbage);
            let facts = netcore::frame::parse_frame(&frame);
            let (query, datagram) = super::kernel_facts::udp_datagram(&frame, &facts)
                .expect("the query is a whole datagram");
            let decided = super::guest_frame(&frame, &table, &baseline, table.kernel_now());
            for datagram in [datagram, &oversized[..]] {
                super::say_question(
                    &table,
                    &decided,
                    LEASE,
                    &query,
                    datagram,
                    false,
                    table.kernel_now(),
                );
            }
        };

        say_to(Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(
            (count(unreadable), count(too_large)),
            (0, 0),
            "a datagram to another host's port 53 says neither line: {}",
            log.contents()
        );

        say_to(SUBNET.dns_server());
        assert_eq!(
            (count(unreadable), count(too_large)),
            (1, 1),
            "the same datagrams to the resolver each say their line: {}",
            log.contents()
        );
    }

    #[tokio::test]
    async fn a_state_line_is_not_said_once_the_row_at_the_address_is_another_one() {
        use boxes::core::egress::TCP_SYN;
        let registry = Arc::new(row_naming(&["example.com"]));
        let mut h = gate_over_kept(&registry).await;
        h.table.kernel_shrink_dns_flow_cap_for_tests(LEASE, 1);
        let site = Ipv4Addr::new(93, 184, 216, 34);
        ask_through(&mut h, "example.com", 40000).await;
        let answer = dns_pins::tests::dns_response("example.com", &[site]);
        answer_through(&mut h, 40000, &answer).await;
        let lease = Ipv4Addr::from(LEASE);
        let first = dns_pins::tests::tcp_frame(lease, 50000, site, 443, TCP_SYN);
        send_frame(&mut h.guest, &first).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            first,
            "the first flow passes"
        );

        let again = Arc::clone(&registry);
        let mut fired = false;
        super::test_hooks::AFTER_DECIDED.set(Some(Box::new(move |_: &BoxTable, _: [u8; 4]| {
            if !fired {
                fired = true;
                register_naming_again(&again, &["example.com"]);
            }
        })));
        let second = dns_pins::tests::tcp_frame(lease, 50001, site, 443, TCP_SYN);
        // The row's resolver passes only a query for the declared name.
        let marker = dns_pins::tests::udp_payload_frame(
            lease,
            40001,
            SUBNET.dns_server(),
            53,
            &dns_pins::tests::dns_query("example.com"),
        );
        send_frame(&mut h.guest, &second).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            second,
            "at the capacity, the frame passes on the window"
        );
        super::test_hooks::AFTER_DECIDED.set(None);
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            marker,
            "the marker passes"
        );
        assert!(
            !h.log
                .contents()
                .contains("the box's flow table is at its cap"),
            "the at-capacity line is not said for the row registered again: {}",
            h.log.contents()
        );
    }

    #[tokio::test]
    async fn the_node_planes_pin_and_re_pin_lines_come_from_the_kernel() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let mut h = gate_over(registry).await;
        let node = SUBNET.daemon_ip();
        let resolver = SUBNET.dns_server();
        let cache = Ipv4Addr::new(203, 0, 113, 10);
        let name = crate::net::baseline::DAEMON_CACHE_ENDPOINT;
        for port in [40000, 40001] {
            let query = dns_pins::tests::udp_payload_frame(
                node,
                port,
                resolver,
                53,
                &dns_pins::tests::dns_query(name),
            );
            send_frame(&mut h.guest, &query).await;
            assert_eq!(
                expect_frame(&mut h.switch).await,
                query,
                "the node's query reaches the switch"
            );
            let reply = dns_pins::tests::udp_payload_frame(
                resolver,
                53,
                node,
                port,
                &dns_pins::tests::dns_response(name, &[cache]),
            );
            send_frame(&mut h.switch, &reply).await;
            assert_eq!(
                expect_frame(&mut h.guest).await,
                reply,
                "the answer reaches the node"
            );
        }
        wait_for_log(&h.log, "re-pinned a node-plane baseline entry's addresses").await;
        let logged = h.log.contents();
        let pin = logged
            .lines()
            .find(|line| {
                line.contains("pinned a node-plane baseline entry's addresses")
                    && !line.contains("re-pinned")
            })
            .expect("the first answer pins and says so");
        assert!(
            pin.contains("entry=cache")
                && pin.contains("addresses=[203.0.113.10]")
                && pin.contains(&format!("lookup_source={node}"))
                && pin.contains(&format!("resolver={resolver}")),
            "the pin line names the entry, the addresses, the source and the resolver: {pin}"
        );
    }

    #[tokio::test]
    async fn the_first_fill_line_is_said_once_per_box_from_the_kernel() {
        let registry = row_naming(&["example.com"]);
        let other = [100, 64, 0, 10];
        registry.register(
            BoxRegistration::new("other", Ipv4Addr::from(other), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: Some(vec!["other.example".to_string()]),
                    deny_subnets: None,
                }),
        );
        let mut h = gate_over(registry).await;
        let resolver = SUBNET.dns_server();
        for (lease, name, port, last) in [
            (LEASE, "example.com", 40000, 1),
            (LEASE, "example.com", 40001, 2),
            (other, "other.example", 40000, 3),
        ] {
            let query = dns_pins::tests::udp_payload_frame(
                Ipv4Addr::from(lease),
                port,
                resolver,
                53,
                &dns_pins::tests::dns_query(name),
            );
            send_frame(&mut h.guest, &query).await;
            assert_eq!(expect_frame(&mut h.switch).await, query, "the query passes");
            let reply = dns_pins::tests::udp_payload_frame(
                resolver,
                53,
                Ipv4Addr::from(lease),
                port,
                &dns_pins::tests::dns_response(name, &[Ipv4Addr::new(93, 184, 216, last)]),
            );
            send_frame(&mut h.switch, &reply).await;
            assert_eq!(expect_frame(&mut h.guest).await, reply, "the answer passes");
        }
        wait_for_log(&h.log, "name=\"other.example\"").await;
        let logged = h.log.contents();
        let first = "filled the box's host-side DNS admission table";
        assert_eq!(
            logged.matches(first).count(),
            2,
            "one first-fill line per box: {logged}"
        );
        assert!(
            logged.lines().any(|line| line.contains(first)
                && line.contains("switch_addr=100.64.0.9")
                && line.contains("namespace=probe")
                && line.contains("name=\"example.com\"")),
            "the first box's line names it and its name: {logged}"
        );
        assert!(
            logged.lines().any(|line| line.contains(first)
                && line.contains("switch_addr=100.64.0.10")
                && line.contains("name=\"other.example\"")),
            "the second box's line names it and its name: {logged}"
        );
    }

    #[tokio::test]
    async fn a_rebinding_answers_refusals_are_said_by_address_from_the_kernel() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("probe", Ipv4Addr::from(LEASE), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: Some(vec![
                        "example.com".to_string(),
                        "other.example".to_string(),
                    ]),
                    deny_subnets: Some(vec!["198.51.100.0/24".to_string()]),
                }),
        );
        let mut h = gate_over(registry).await;
        let denied = Ipv4Addr::new(198, 51, 100, 7);
        let link_local = Ipv4Addr::new(169, 254, 169, 254);
        let public = Ipv4Addr::new(93, 184, 216, 34);
        ask_through(&mut h, "example.com", 40000).await;
        let answer = dns_pins::tests::dns_response("example.com", &[denied, link_local, public]);
        answer_through(&mut h, 40000, &answer).await;
        let multicast = Ipv4Addr::new(224, 0, 0, 1);
        let other_public = Ipv4Addr::new(93, 184, 216, 35);
        ask_through(&mut h, "other.example", 40001).await;
        let answer = dns_pins::tests::dns_response("other.example", &[multicast, other_public]);
        answer_through(&mut h, 40001, &answer).await;
        wait_for_log(&h.log, "answer=224.0.0.1").await;
        let logged = h.log.contents();
        let said = |answer: Ipv4Addr, name: &str, rule: &str| {
            logged.lines().any(|line| {
                line.contains("an allowed name resolved into a refused range")
                    && line.contains(&format!("answer={answer}"))
                    && line.contains(&format!("name=\"{name}\""))
                    && line.contains(&format!("rule_matched=\"{rule}\""))
            })
        };
        assert!(
            said(denied, "example.com", "dns-rebinding-denied-subnet"),
            "the denied address is said from its fate: {logged}"
        );
        assert!(
            said(link_local, "example.com", "dns-rebinding-infrastructure"),
            "the link-local address is said under the rule the check gives it: {logged}"
        );
        assert!(
            said(multicast, "other.example", "dns-rebinding-infrastructure"),
            "the other name's multicast address is said under its name: {logged}"
        );
        assert!(
            kernel_admits(&h, LEASE, public.octets()),
            "the public address is admitted"
        );
        assert!(
            kernel_admits(&h, LEASE, other_public.octets()),
            "the other name's public address is admitted"
        );
    }

    /// The relay cannot carry a question past the bound, because its frames end at the MTU
    /// (`max_frame`, 1,518 bytes), below the bound of 4,096. The check calls `standard_query`
    /// directly.
    #[test]
    fn a_question_past_max_datagram_is_not_recorded() {
        let query = dns_pins::tests::dns_query("example.com");
        assert!(
            super::standard_query(&query),
            "a standard query is recorded"
        );
        let mut oversized = query;
        oversized.resize(dns_pins::MAX_DATAGRAM + 1, 0);
        assert!(
            !super::standard_query(&oversized),
            "a question past the size bound is not"
        );
    }

    #[tokio::test]
    async fn a_response_the_box_sends_is_not_recorded_and_the_answer_admits_nothing() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        let mut response = dns_pins::tests::dns_query("example.com");
        response[2] |= 0x80;
        let frame = dns_pins::tests::udp_payload_frame(
            Ipv4Addr::from(LEASE),
            40000,
            SUBNET.dns_server(),
            53,
            &response,
        );
        send_frame(&mut h.guest, &frame).await;
        expect_silence(&mut h.switch).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        let answer = dns_pins::tests::dns_response("example.com", &[site]);
        answer_through(&mut h, 40000, &answer).await;
        assert!(
            !kernel_admits(&h, LEASE, site.octets()),
            "a response the box sent is not recorded: the answer admits nothing"
        );
    }

    fn udp_claiming(sport: u16, dport: u16, payload: &[u8], extra: usize) -> Vec<u8> {
        let mut udp = sport.to_be_bytes().to_vec();
        udp.extend_from_slice(&dport.to_be_bytes());
        udp.extend_from_slice(
            &u16::try_from(8 + payload.len() + extra)
                .unwrap()
                .to_be_bytes(),
        );
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        udp
    }

    const MORE_FRAGMENTS: u16 = 0x2000;

    /// The gate reads a DNS answer only from a whole datagram.
    #[tokio::test]
    async fn a_reply_split_in_two_admits_nothing_and_the_same_reply_whole_admits() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        ask_through(&mut h, "example.com", 40000).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        let reply = dns_pins::tests::dns_response("example.com", &[site]);
        let first = whole_frame(
            SUBNET.dns_server().octets(),
            LEASE,
            17,
            &udp_claiming(53, 40000, &reply, 8),
            MORE_FRAGMENTS,
        );
        send_frame(&mut h.switch, &first).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            first,
            "the first fragment is delivered as any frame is"
        );
        assert!(
            !kernel_admits(&h, LEASE, site.octets()),
            "a fragment of a reply admits nothing"
        );
        answer_through(&mut h, 40000, &reply).await;
        assert!(
            kernel_admits(&h, LEASE, site.octets()),
            "the same reply whole admits its address"
        );
    }

    /// The kernel passes the fragment, and the gate's narrowing of a row that declares DNS hosts
    /// drops it, since no whole datagram can be read from it.
    #[tokio::test]
    async fn a_question_sent_as_a_first_fragment_is_not_recorded_and_its_answer_admits_nothing() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        let query = dns_pins::tests::dns_query("example.com");
        let first = whole_frame(
            LEASE,
            SUBNET.dns_server().octets(),
            17,
            &udp_claiming(40000, 53, &query, 8),
            MORE_FRAGMENTS,
        );
        send_frame(&mut h.guest, &first).await;
        expect_silence(&mut h.switch).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        let answer = dns_pins::tests::dns_response("example.com", &[site]);
        answer_through(&mut h, 40000, &answer).await;
        assert!(
            !kernel_admits(&h, LEASE, site.octets()),
            "a question read from no whole datagram is not recorded: its answer admits nothing"
        );
    }

    #[tokio::test]
    async fn a_reply_the_ingress_leg_drops_offers_nothing() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        ask_through(&mut h, "example.com", 40000).await;
        let short = whole_frame(
            SUBNET.dns_server().octets(),
            LEASE,
            17,
            &[0, 53, 0x9c, 0x40],
            0,
        );
        send_frame(&mut h.switch, &short).await;
        expect_silence(&mut h.guest).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        assert!(
            !kernel_admits(&h, LEASE, site.octets()),
            "the dropped reply admitted nothing"
        );
        let answer = dns_pins::tests::dns_response("example.com", &[site]);
        answer_through(&mut h, 40000, &answer).await;
        assert!(
            kernel_admits(&h, LEASE, site.octets()),
            "the question it left outstanding is answered by the whole reply"
        );
    }

    fn kernel_dns_flows(h: &super::test_support::GateHarness) -> usize {
        h.table
            .kernel_for_tests()
            .with_tables_at(LEASE, |t| t.pins.flow_count())
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn a_frame_at_the_dns_flow_capacity_passes_on_the_window_with_no_flow() {
        use boxes::core::egress::TCP_SYN;
        let mut h = gate_over(row_naming(&["example.com"])).await;
        h.table.kernel_shrink_dns_flow_cap_for_tests(LEASE, 1);
        let site = Ipv4Addr::new(93, 184, 216, 34);
        ask_through(&mut h, "example.com", 40000).await;
        let answer = dns_pins::tests::dns_response("example.com", &[site]);
        answer_through(&mut h, 40000, &answer).await;
        let lease = Ipv4Addr::from(LEASE);
        let first = dns_pins::tests::tcp_frame(lease, 50000, site, 443, TCP_SYN);
        send_frame(&mut h.guest, &first).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            first,
            "the first flow passes"
        );
        assert_eq!(kernel_dns_flows(&h), 1, "its flow is recorded");
        let second = dns_pins::tests::tcp_frame(lease, 50001, site, 443, TCP_SYN);
        send_frame(&mut h.guest, &second).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            second,
            "at the capacity, the second flow passes on the window"
        );
        assert_eq!(
            kernel_dns_flows(&h),
            1,
            "at the capacity, no flow is recorded for it"
        );
    }

    fn two_members() -> (BoxRegistry, boxes::SessionId, impl Fn(&str) -> EgressPolicy) {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let policy = |host: &str| EgressPolicy {
            allow_protocols: None,
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(vec![host.to_string()]),
            deny_subnets: None,
        };
        let box_a = boxes::SessionId::from_bytes([0x41; 16]);
        let box_b = boxes::SessionId::from_bytes([0x42; 16]);
        assert!(registry.admit_host_ip_box(box_a, Some(&policy("a.example.com"))));
        assert!(registry.admit_host_ip_box(box_b, Some(&policy("b.example.com"))));
        (registry, box_a, policy)
    }

    fn cohort_admits(table: &BoxTable, addr: Ipv4Addr) -> bool {
        let now = table.kernel_now();
        table
            .kernel_for_tests()
            .with_cohort_pins(|pins| pins.admitted_live(u32::from(addr), now))
    }

    #[test]
    fn an_equal_readmit_keeps_the_kernels_cohort_table_and_a_changed_one_empties_it() {
        let (registry, box_a, policy) = two_members();
        let table = registry.table();
        table.adopt_node_baseline(&NodePlaneBaseline::built_in(SUBNET));
        let node = SUBNET.daemon_ip().octets();
        let resolver = SUBNET.dns_server();
        let site = Ipv4Addr::new(203, 0, 113, 60);
        let now = table.kernel_now();
        let asked = table.kernel_question(
            node,
            table.asked_now(node),
            true,
            resolver.octets(),
            "b.example.com",
            0x522a,
            40000,
            now,
        );
        assert!(
            matches!(asked, Ok(Some(_))),
            "the cohort asks the second box's name"
        );
        let answer = dns_pins::tests::dns_response("b.example.com", &[site]);
        let _answered = table.kernel_answer_said(
            std::net::SocketAddrV4::new(resolver, 53),
            node,
            40000,
            &answer,
            now,
        );
        assert!(
            cohort_admits(&table, site),
            "the cohort holds the admission"
        );
        assert!(registry.admit_host_ip_box(box_a, Some(&policy("a.example.com"))));
        assert!(
            cohort_admits(&table, site),
            "a re-admit with equal rules keeps the cohort's table"
        );
        assert!(registry.admit_host_ip_box(box_a, Some(&policy("c.example.com"))));
        assert!(
            !cohort_admits(&table, site),
            "a re-admit with other rules empties the cohort's table"
        );
    }

    #[tokio::test]
    async fn the_cohorts_admission_survives_an_equal_readmit_at_the_relay() {
        let (registry, box_a, policy) = two_members();
        let mut h = gate_over(registry.clone()).await;
        let node = SUBNET.daemon_ip();
        let resolver = SUBNET.dns_server();
        let site = Ipv4Addr::new(203, 0, 113, 60);
        let query = box_cohort_frame(dns_pins::tests::udp_payload_frame(
            node,
            40000,
            resolver,
            53,
            &dns_pins::tests::dns_query("b.example.com"),
        ));
        send_frame(&mut h.guest, &query).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            query,
            "the cohort's query reaches the switch"
        );
        let reply = dns_pins::tests::udp_payload_frame(
            resolver,
            53,
            node,
            40000,
            &dns_pins::tests::dns_response("b.example.com", &[site]),
        );
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the answer reaches the node"
        );
        let frame = box_cohort_frame(ipv4_frame(node.octets(), 6, site.octets(), 443));
        send_frame(&mut h.guest, &frame).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            frame,
            "the cohort's frame to the admitted address passes"
        );
        assert!(registry.admit_host_ip_box(box_a, Some(&policy("a.example.com"))));
        send_frame(&mut h.guest, &frame).await;
        assert_eq!(
            expect_frame(&mut h.switch).await,
            frame,
            "after a re-admit with equal rules it still passes"
        );
        assert!(registry.admit_host_ip_box(box_a, Some(&policy("c.example.com"))));
        send_frame(&mut h.guest, &frame).await;
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, HOST_IP_BOXES_RULE).await;
    }

    /// The box's query for the name never reaches the switch, and the answer is sent as if it had.
    #[tokio::test]
    async fn an_answer_for_an_undeclared_name_admits_nothing_and_its_address_is_refused() {
        let mut h = gate_over(row_naming(&["example.com"])).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        send_frame(
            &mut h.guest,
            &query_from(Ipv4Addr::from(LEASE), 40000, "other.example"),
        )
        .await;
        expect_silence(&mut h.switch).await;
        let answer = dns_pins::tests::dns_response("other.example", &[site]);
        answer_through(&mut h, 40000, &answer).await;
        assert!(
            !kernel_admits(&h, LEASE, site.octets()),
            "an undeclared name's answer admits nothing"
        );
        send_frame(&mut h.guest, &ipv4_frame(LEASE, 6, site.octets(), 443)).await;
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, "egress-undeclared-subnet").await;
    }

    #[tokio::test]
    async fn an_answer_toward_another_box_admits_for_neither() {
        let registry = row_naming(&["example.com"]);
        let other = [100, 64, 0, 10];
        registry.register(
            BoxRegistration::new("other", Ipv4Addr::from(other), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: Some(vec!["example.com".to_string()]),
                    deny_subnets: None,
                }),
        );
        let mut h = gate_over(registry).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        ask_through(&mut h, "example.com", 40000).await;
        let answer = dns_pins::tests::dns_response("example.com", &[site]);
        let misaddressed = dns_pins::tests::udp_payload_frame(
            SUBNET.dns_server(),
            53,
            Ipv4Addr::from(other),
            40000,
            &answer,
        );
        send_frame(&mut h.switch, &misaddressed).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            misaddressed,
            "the misaddressed answer is delivered"
        );
        assert!(
            !kernel_admits(&h, other, site.octets()),
            "the box that did not ask holds nothing"
        );
        assert!(
            !kernel_admits(&h, LEASE, site.octets()),
            "the box that asked holds nothing from an answer to another box"
        );
        answer_through(&mut h, 40000, &answer).await;
        assert!(
            kernel_admits(&h, LEASE, site.octets()),
            "the answer to the box that asked admits for it"
        );
    }

    #[tokio::test]
    async fn an_unmarked_node_query_for_a_members_name_admits_no_cohort_frame() {
        let (registry, _box_a, _policy) = two_members();
        let mut h = gate_over(registry).await;
        let node = SUBNET.daemon_ip();
        let resolver = SUBNET.dns_server();
        let site = Ipv4Addr::new(203, 0, 113, 61);
        let query = dns_pins::tests::udp_payload_frame(
            node,
            40000,
            resolver,
            53,
            &dns_pins::tests::dns_query("b.example.com"),
        );
        send_frame(&mut h.guest, &query).await;
        let _ = expect_frame(&mut h.switch).await;
        let reply = dns_pins::tests::udp_payload_frame(
            resolver,
            53,
            node,
            40000,
            &dns_pins::tests::dns_response("b.example.com", &[site]),
        );
        send_frame(&mut h.switch, &reply).await;
        assert_eq!(
            expect_frame(&mut h.guest).await,
            reply,
            "the answer reaches the node"
        );
        assert!(
            !cohort_admits(&h.table, site),
            "an unmarked query admits nothing for the cohort"
        );
        let frame = box_cohort_frame(ipv4_frame(node.octets(), 6, site.octets(), 443));
        send_frame(&mut h.guest, &frame).await;
        expect_silence(&mut h.switch).await;
        wait_for_log(&h.log, HOST_IP_BOXES_RULE).await;
    }

    #[test]
    fn a_member_change_empties_the_cohorts_questions_and_an_equal_readmit_keeps_them() {
        let (registry, box_a, policy) = two_members();
        let table = registry.table();
        table.adopt_node_baseline(&NodePlaneBaseline::built_in(SUBNET));
        let node = SUBNET.daemon_ip().octets();
        let resolver = SUBNET.dns_server();
        let ask = |port: u16| {
            let asked = table.kernel_question(
                node,
                table.asked_now(node),
                true,
                resolver.octets(),
                "b.example.com",
                0x522a,
                port,
                table.kernel_now(),
            );
            assert!(
                matches!(asked, Ok(Some(_))),
                "the cohort asks the second box's name"
            );
        };
        let answer = |port: u16, site: Ipv4Addr| {
            let datagram = dns_pins::tests::dns_response("b.example.com", &[site]);
            let _answered = table.kernel_answer_said(
                std::net::SocketAddrV4::new(resolver, 53),
                node,
                port,
                &datagram,
                table.kernel_now(),
            );
        };
        let kept = Ipv4Addr::new(203, 0, 113, 62);
        ask(40000);
        assert!(registry.admit_host_ip_box(box_a, Some(&policy("a.example.com"))));
        answer(40000, kept);
        assert!(
            cohort_admits(&table, kept),
            "the question asked before an equal readmit is taken"
        );
        let dropped = Ipv4Addr::new(203, 0, 113, 63);
        ask(40001);
        assert!(registry.admit_host_ip_box(box_a, Some(&policy("c.example.com"))));
        answer(40001, dropped);
        assert!(
            !cohort_admits(&table, dropped),
            "the question asked before a member change went with the table"
        );
    }

    fn node_admits(table: &BoxTable, addr: Ipv4Addr) -> bool {
        let now = table.kernel_now();
        table
            .kernel_for_tests()
            .with_tables_at(SUBNET.daemon_ip().octets(), |t| {
                t.pins.admitted_live(u32::from(addr), now)
            })
            .unwrap_or(false)
    }

    #[test]
    fn the_nodes_baseline_names_admit_only_their_own_answers_within_the_cap() {
        let registry = row_naming(&["github.com"]);
        registry.register_node_namespace(7654);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        table.adopt_node_baseline(&baseline);
        let node = SUBNET.daemon_ip().octets();
        let resolver = SUBNET.dns_server();
        let name = crate::net::baseline::DAEMON_REGISTRY_ENDPOINT;
        let answer = |dst: [u8; 4], port: u16, addrs: &[Ipv4Addr]| {
            let datagram = dns_pins::tests::dns_response(name, addrs);
            let _answered = table.kernel_answer_said(
                std::net::SocketAddrV4::new(resolver, 53),
                dst,
                port,
                &datagram,
                table.kernel_now(),
            );
        };
        let ask = |src: [u8; 4], port: u16| {
            let asked = table.kernel_question(
                src,
                table.asked_now(src),
                false,
                resolver.octets(),
                name,
                0x522a,
                port,
                table.kernel_now(),
            );
            assert!(matches!(asked, Ok(Some(_))), "the question is asked");
        };

        let private = Ipv4Addr::new(10, 0, 0, 5);
        ask(node, 40000);
        answer(node, 40000, &[private]);
        assert!(
            !node_admits(&table, private),
            "a private answer for a baseline name admits nothing"
        );

        let unasked = Ipv4Addr::new(203, 0, 113, 70);
        answer(node, 40001, &[unasked]);
        assert!(
            !node_admits(&table, unasked),
            "a reply to no question admits nothing"
        );

        let boxs = Ipv4Addr::new(203, 0, 113, 71);
        ask(LEASE, 40002);
        answer(LEASE, 40002, &[boxs]);
        assert!(
            !node_admits(&table, boxs),
            "a box's lookup of the same name admits nothing for the node"
        );

        let held: Vec<Ipv4Addr> = (1..=32)
            .map(|last| Ipv4Addr::new(93, 184, 216, last))
            .collect();
        ask(node, 40003);
        answer(node, 40003, &held);
        assert!(
            held.iter().all(|address| node_admits(&table, *address)),
            "the node holds one name's 32 addresses"
        );
        let past = Ipv4Addr::new(93, 184, 216, 100);
        ask(node, 40004);
        answer(node, 40004, &[past]);
        assert!(
            !node_admits(&table, past),
            "a 33rd address for the name is not admitted"
        );
    }

    #[tokio::test]
    async fn the_guest_leg_reads_the_kernels_clock_once_a_frame() {
        let (registry, _table, _baseline) = one_row(Some(EgressPolicy {
            allow_protocols: None,
            allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
            allow_dns_hosts: None,
            deny_subnets: None,
        }));
        let mut h = gate_over(registry).await;
        let before = h.table.clock_reads();
        let stray = ipv4_frame([100, 64, 0, 77], 6, [93, 184, 216, 34], 443);
        send_frame(&mut h.guest, &stray).await;
        expect_silence(&mut h.switch).await;
        for port in [443, 444, 445] {
            let frame = ipv4_frame(LEASE, 6, [93, 184, 216, 34], port);
            send_frame(&mut h.guest, &frame).await;
            assert_eq!(
                expect_frame(&mut h.switch).await,
                frame,
                "the box's frame passes"
            );
        }
        assert_eq!(
            h.table.clock_reads() - before,
            4,
            "four frames, four readings of the kernel's clock"
        );
    }

    #[tokio::test]
    async fn the_switch_leg_reads_the_kernels_clock_once_a_frame() {
        let (registry, _table, _baseline) = one_row(None);
        let mut h = gate_over(registry).await;
        let before = h.table.clock_reads();
        for port in [40000, 40001, 40002] {
            let reply = answer_toward(
                Ipv4Addr::from(LEASE),
                port,
                "example.org",
                Ipv4Addr::new(203, 0, 113, 9),
            );
            send_frame(&mut h.switch, &reply).await;
            assert_eq!(
                expect_frame(&mut h.guest).await,
                reply,
                "the reply reaches the box"
            );
        }
        assert_eq!(
            h.table.clock_reads() - before,
            3,
            "three frames, three readings of the kernel's clock"
        );
    }

    #[test]
    fn a_frame_asked_again_is_decided_at_its_one_instant() {
        let registry = Arc::new(BoxRegistry::new(SUBNET));
        register_at_lease(&registry, false);
        let table = registry.table();
        let baseline = NodePlaneBaseline::built_in(SUBNET);
        table.adopt_node_baseline(&baseline);
        let frame = ipv4_frame(LEASE, 6, [93, 184, 216, 34], 443);
        let again = Arc::clone(&registry);
        let mut fired = false;
        super::test_hooks::BETWEEN_READS.set(Some(Box::new(move |_: &BoxTable, _: [u8; 4]| {
            if !fired {
                fired = true;
                register_at_lease(&again, true);
            }
        })));
        let before = table.clock_reads();
        let now = table.kernel_now();
        let decided = super::guest_frame(&frame, &table, &baseline, now);
        let reads = table.clock_reads() - before;
        super::test_hooks::BETWEEN_READS.set(None);
        let second = table.by_source(LEASE).expect("the new row is held");
        assert_eq!(
            decided.decided_for.row.as_ref().map(|row| row.generation()),
            Some(second.generation()),
            "the frame was asked again and decided for the new row"
        );
        assert_eq!(reads, 1, "one reading of the kernel's clock for the frame");
    }

    const OPEN_ROW: [u8; 4] = [100, 64, 0, 10];

    /// A source whose frames pass whatever another source's tables hold.
    fn register_open_row(registry: &BoxRegistry, addr: [u8; 4]) {
        registry.register(
            BoxRegistration::new("open", Ipv4Addr::from(addr), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: None,
                    allow_subnets: Some(vec!["0.0.0.0/0".to_string()]),
                    allow_dns_hosts: None,
                    deny_subnets: None,
                }),
        );
    }

    /// Runs `hold`, which panics while it holds one kernel table's lock, so that lock is poisoned
    /// and no other.
    fn poison_while<T>(hold: impl FnOnce() -> T) {
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(hold));
        assert!(caught.is_err(), "the closure panicked");
    }

    async fn expect_switch_closed(switch: &mut UnixStream, what: &str) {
        let mut probe = [0u8; 1];
        match tokio::time::timeout(DEADLINE, switch.read(&mut probe)).await {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("{n} byte(s) of {what} reached the switch"),
            Ok(Err(e)) => panic!("reading the switch end failed: {e}"),
            Err(_) => panic!("the gate left the switch side hanging"),
        }
    }

    fn query_from(src: Ipv4Addr, port: u16, name: &str) -> Vec<u8> {
        dns_pins::tests::udp_payload_frame(
            src,
            port,
            SUBNET.dns_server(),
            53,
            &dns_pins::tests::dns_query(name),
        )
    }

    fn answer_toward(dst: Ipv4Addr, port: u16, name: &str, site: Ipv4Addr) -> Vec<u8> {
        dns_pins::tests::udp_payload_frame(
            SUBNET.dns_server(),
            53,
            dst,
            port,
            &dns_pins::tests::dns_response(name, &[site]),
        )
    }

    async fn dropped_before(
        h: &mut super::test_support::GateHarness,
        dropped: &[u8],
        marker: &[u8],
    ) {
        send_frame(&mut h.guest, dropped).await;
        passes(
            &mut h.guest,
            &mut h.switch,
            marker,
            "the next frame on the switch is the other source's: the first was dropped",
        )
        .await;
    }

    async fn undelivered_before(
        h: &mut super::test_support::GateHarness,
        dropped: &[u8],
        marker: &[u8],
    ) {
        send_frame(&mut h.switch, dropped).await;
        delivered(&mut h.switch, &mut h.guest, marker).await;
    }

    async fn wait_for_poisoned_drop(log: &CaptureWriter, src: Ipv4Addr) {
        let cause = InternalCause::Poisoned.as_str();
        wait_for_log(log, cause).await;
        let logged = log.contents();
        let line = logged
            .lines()
            .find(|line| line.contains(cause))
            .expect("the drop's line was written");
        assert!(
            line.contains("rule_matched=\"internal\"") && line.contains(&format!("source={src}")),
            "the drop is said under the internal rule for its source: {line}"
        );
    }

    #[tokio::test]
    async fn a_rows_poisoned_tables_drop_its_frames_and_answers_and_another_row_passes() {
        let registry = row_naming(&["example.com"]);
        register_open_row(&registry, OPEN_ROW);
        let mut h = gate_over(registry).await;
        let site = Ipv4Addr::new(93, 184, 216, 34);
        ask_through(&mut h, "example.com", 40000).await;
        let answer = dns_pins::tests::dns_response("example.com", &[site]);
        answer_through(&mut h, 40000, &answer).await;
        let leaving = ipv4_frame(LEASE, 6, site.octets(), 443);
        passes(
            &mut h.guest,
            &mut h.switch,
            &leaving,
            "the box's frame passes on its admission",
        )
        .await;
        ask_through(&mut h, "example.com", 40001).await;

        poison_while(|| {
            h.table
                .kernel_for_tests()
                .with_row_pins(Ipv4Addr::from(LEASE), |_| {
                    panic!("a panic while the row's tables' lock is held");
                })
        });

        let other = ipv4_frame(OPEN_ROW, 6, [203, 0, 113, 7], 443);
        dropped_before(&mut h, &leaving, &other).await;
        wait_for_poisoned_drop(&h.log, Ipv4Addr::from(LEASE)).await;
        let later = Ipv4Addr::new(93, 184, 216, 35);
        let answer = answer_toward(Ipv4Addr::from(LEASE), 40001, "example.com", later);
        let toward_other = ipv4_frame([203, 0, 113, 7], 17, OPEN_ROW, 40000);
        undelivered_before(&mut h, &answer, &toward_other).await;
        assert!(
            !kernel_admits(&h, LEASE, later.octets()),
            "the answer that was not delivered admits nothing"
        );
    }

    #[tokio::test]
    async fn the_nodes_poisoned_tables_drop_the_nodes_and_the_cohorts_frames_and_a_row_passes() {
        let (registry, _box_a, _policy) = two_members();
        register_open_row(&registry, OPEN_ROW);
        let mut h = gate_over(registry).await;
        let node = SUBNET.daemon_ip();
        let site = Ipv4Addr::new(203, 0, 113, 60);
        let cohort_query = box_cohort_frame(query_from(node, 40000, "b.example.com"));
        passes(
            &mut h.guest,
            &mut h.switch,
            &cohort_query,
            "the cohort's query passes",
        )
        .await;
        let answer = answer_toward(node, 40000, "b.example.com", site);
        delivered(&mut h.switch, &mut h.guest, &answer).await;
        let cohort_frame = box_cohort_frame(ipv4_frame(node.octets(), 6, site.octets(), 443));
        passes(
            &mut h.guest,
            &mut h.switch,
            &cohort_frame,
            "the cohort's frame passes on its admission",
        )
        .await;
        let cache = crate::net::baseline::DAEMON_CACHE_ENDPOINT;
        let node_query = query_from(node, 40001, cache);
        passes(
            &mut h.guest,
            &mut h.switch,
            &node_query,
            "the node's query passes",
        )
        .await;

        poison_while(|| {
            h.table
                .kernel_for_tests()
                .with_tables_at(node.octets(), |_| {
                    panic!("a panic while the node's tables' lock is held");
                })
        });

        let other = ipv4_frame(OPEN_ROW, 6, [203, 0, 113, 7], 443);
        dropped_before(&mut h, &node_query, &other).await;
        wait_for_poisoned_drop(&h.log, node).await;
        dropped_before(&mut h, &cohort_frame, &other).await;
        let cache_site = Ipv4Addr::new(203, 0, 113, 10);
        let answer = answer_toward(node, 40001, cache, cache_site);
        let toward_other = ipv4_frame([203, 0, 113, 7], 17, OPEN_ROW, 40000);
        undelivered_before(&mut h, &answer, &toward_other).await;
        assert!(
            !node_admits(&h.table, cache_site),
            "the answer that was not delivered admits nothing"
        );
    }

    #[tokio::test]
    async fn the_cohorts_poisoned_dns_table_drops_its_frames_and_takes_no_answer_delivered_to_it() {
        let (registry, _box_a, _policy) = two_members();
        let mut h = gate_over(registry).await;
        let node = SUBNET.daemon_ip();
        let site = Ipv4Addr::new(203, 0, 113, 60);
        let first_query = box_cohort_frame(query_from(node, 40000, "b.example.com"));
        passes(
            &mut h.guest,
            &mut h.switch,
            &first_query,
            "the cohort's query passes",
        )
        .await;
        let answer = answer_toward(node, 40000, "b.example.com", site);
        delivered(&mut h.switch, &mut h.guest, &answer).await;
        let cohort_frame = box_cohort_frame(ipv4_frame(node.octets(), 6, site.octets(), 443));
        passes(
            &mut h.guest,
            &mut h.switch,
            &cohort_frame,
            "the cohort's frame passes on its admission",
        )
        .await;
        let second_query = box_cohort_frame(query_from(node, 40001, "b.example.com"));
        passes(
            &mut h.guest,
            &mut h.switch,
            &second_query,
            "the cohort's second query passes",
        )
        .await;
        let node_query = query_from(node, 40002, crate::net::baseline::DAEMON_CACHE_ENDPOINT);
        passes(
            &mut h.guest,
            &mut h.switch,
            &node_query,
            "the node's query passes",
        )
        .await;

        poison_while(|| {
            h.table.kernel_for_tests().with_cohort_pins(|_| {
                panic!("a panic while the cohort's DNS table's lock is held");
            })
        });

        dropped_before(&mut h, &cohort_frame, &node_query).await;
        wait_for_poisoned_drop(&h.log, node).await;
        let later = Ipv4Addr::new(203, 0, 113, 61);
        // Delivery toward the node's address is decided on the node's tables, which are sound. A
        // UDP datagram at a port nothing publishes is passed with nothing recorded (netcore's
        // `observe`), and the cohort's table is reached only by the answer offered after delivery,
        // which a poisoned lock skips.
        let answer = answer_toward(node, 40001, "b.example.com", later);
        delivered(&mut h.switch, &mut h.guest, &answer).await;
        assert!(
            !cohort_admits(&h.table, later),
            "the delivered answer admits nothing for the cohort"
        );
    }

    /// The relay drops the frames carrying the question and the answer before either call, so the
    /// calls are made directly.
    #[test]
    fn a_rows_poisoned_tables_record_no_question_and_take_no_answer() {
        let registry = row_naming(&["example.com"]);
        let table = registry.table();
        let resolver = SUBNET.dns_server();
        let ask = |port: u16| {
            table.kernel_question(
                LEASE,
                table.asked_now(LEASE),
                false,
                resolver.octets(),
                "example.com",
                0x522a,
                port,
                table.kernel_now(),
            )
        };
        assert!(matches!(ask(40000), Ok(Some(_))), "the box asks its name");
        poison_while(|| {
            table
                .kernel_for_tests()
                .with_row_pins(Ipv4Addr::from(LEASE), |_| {
                    panic!("a panic while the row's tables' lock is held");
                })
        });
        assert!(
            matches!(ask(40001), Err(crate::box_registry::NotRecorded::Poisoned)),
            "the question is recorded nowhere"
        );
        let site = Ipv4Addr::new(93, 184, 216, 34);
        let answered = table.kernel_answer_said(
            std::net::SocketAddrV4::new(resolver, 53),
            LEASE,
            40000,
            &dns_pins::tests::dns_response("example.com", &[site]),
            table.kernel_now(),
        );
        assert!(answered.taken.is_empty(), "no table takes the answer");
        assert!(
            !kernel_admits_at(&table, LEASE, site),
            "the answer's address is not admitted"
        );
    }

    #[test]
    fn the_nodes_poisoned_tables_record_no_question_and_take_no_answer() {
        let registry = BoxRegistry::new(SUBNET);
        registry.register_node_namespace(7654);
        let table = registry.table();
        table.adopt_node_baseline(&NodePlaneBaseline::built_in(SUBNET));
        let node = SUBNET.daemon_ip().octets();
        let resolver = SUBNET.dns_server();
        let cache = crate::net::baseline::DAEMON_CACHE_ENDPOINT;
        let ask = |port: u16| {
            table.kernel_question(
                node,
                table.asked_now(node),
                false,
                resolver.octets(),
                cache,
                0x522a,
                port,
                table.kernel_now(),
            )
        };
        assert!(
            matches!(ask(40000), Ok(Some(_))),
            "the node asks its baseline's name"
        );
        poison_while(|| {
            table.kernel_for_tests().with_tables_at(node, |_| {
                panic!("a panic while the node's tables' lock is held");
            })
        });
        assert!(
            matches!(ask(40001), Err(crate::box_registry::NotRecorded::Poisoned)),
            "the question is recorded nowhere"
        );
        let site = Ipv4Addr::new(203, 0, 113, 10);
        let answered = table.kernel_answer_said(
            std::net::SocketAddrV4::new(resolver, 53),
            node,
            40000,
            &dns_pins::tests::dns_response(cache, &[site]),
            table.kernel_now(),
        );
        assert!(answered.taken.is_empty(), "no table takes the answer");
        assert!(
            !node_admits(&table, site),
            "the answer's address is not admitted"
        );
    }

    #[test]
    fn the_cohorts_poisoned_dns_table_records_no_question() {
        let (registry, _box_a, _policy) = two_members();
        let table = registry.table();
        table.adopt_node_baseline(&NodePlaneBaseline::built_in(SUBNET));
        let node = SUBNET.daemon_ip().octets();
        let ask = |port: u16| {
            table.kernel_question(
                node,
                table.asked_now(node),
                true,
                SUBNET.dns_server().octets(),
                "b.example.com",
                0x522a,
                port,
                table.kernel_now(),
            )
        };
        assert!(
            matches!(ask(40000), Ok(Some(_))),
            "the cohort asks its member's name"
        );
        poison_while(|| {
            table.kernel_for_tests().with_cohort_pins(|_| {
                panic!("a panic while the cohort's DNS table's lock is held");
            })
        });
        assert!(
            matches!(ask(40001), Err(crate::box_registry::NotRecorded::Poisoned)),
            "the question is recorded nowhere"
        );
    }

    #[test]
    fn a_poisoned_configuration_records_no_question_and_takes_no_answer() {
        let registry = row_naming(&["example.com"]);
        let table = registry.table();
        let resolver = SUBNET.dns_server();
        let ask = |port: u16| {
            table.kernel_question(
                LEASE,
                table.asked_now(LEASE),
                false,
                resolver.octets(),
                "example.com",
                0x522a,
                port,
                table.kernel_now(),
            )
        };
        assert!(matches!(ask(40000), Ok(Some(_))), "the box asks its name");
        assert!(
            table.kernel_asks_names(LEASE, false),
            "its question meets a table that holds names"
        );
        registry.poison_kernel_for_tests();
        assert!(
            !table.kernel_asks_names(LEASE, false),
            "under a poisoned lock no line is said of a question"
        );
        assert!(
            matches!(ask(40001), Err(crate::box_registry::NotRecorded::Poisoned)),
            "the question is recorded nowhere"
        );
        let site = Ipv4Addr::new(93, 184, 216, 34);
        let answered = table.kernel_answer_said(
            std::net::SocketAddrV4::new(resolver, 53),
            LEASE,
            40000,
            &dns_pins::tests::dns_response("example.com", &[site]),
            table.kernel_now(),
        );
        assert!(answered.taken.is_empty(), "no table takes the answer");
        assert!(
            !kernel_admits_at(&table, LEASE, site),
            "the answer's address is not admitted"
        );
    }

    fn kernel_admits_at(table: &BoxTable, src: [u8; 4], addr: Ipv4Addr) -> bool {
        let now = table.kernel_now();
        table
            .kernel_for_tests()
            .with_tables_at(src, |t| t.pins.admitted_live(u32::from(addr), now))
            .unwrap_or(false)
    }
}

/// Frames a box sends when the check inside the VM never ran, written straight to the gate's guest
/// socket. The boxes are registered from their rules alone.
#[cfg(test)]
mod outside_vm_tests {
    use std::net::Ipv4Addr;

    use boxes::EgressPolicy;
    use boxes::core::egress::DropReason;
    use netcore::report;
    use switch::SwitchSubnet;

    use super::UNREGISTERED_SOURCE_PHASE;
    use super::test_support::{
        GateHarness, NC7_EXPOSURE, box_cohort_frame, expect_frame, expect_silence, gate_decides,
        gate_over_shipped, gate_over_with_node_baseline, send_frame, wait_for_log,
    };
    use crate::box_registry::{BoxRegistration, BoxRegistry};
    use crate::net::baseline::NodePlaneBaseline;
    use crate::net::kernel_config::unchecked::{
        TCP, UDP, a_query, allow_everything, always_refused, connection, ipv6_connection, register,
        table_name,
    };

    const SUBNET: SwitchSubnet = switch::DEFAULT_SUBNET;
    /// A box whose allow list names every address.
    const OPEN: [u8; 4] = [100, 64, 0, 9];
    /// A box that may reach `10.0.0.0/8` over TCP and nothing else.
    const TCP_LAN: [u8; 4] = [100, 64, 0, 10];
    /// A box that may reach `10.0.0.0/8` except `10.1.0.0/16`.
    const LAN_MINUS: [u8; 4] = [100, 64, 0, 11];
    /// A box declared deny-all.
    const DENY_ALL: [u8; 4] = [100, 64, 0, 12];
    const PUBLIC: [u8; 4] = [203, 0, 113, 7];

    fn strings(list: &[&str]) -> Option<Vec<String>> {
        Some(list.iter().map(ToString::to_string).collect())
    }

    /// One registry holding the four boxes the refusal cases come from.
    fn four_boxes() -> BoxRegistry {
        let registry = BoxRegistry::new(SUBNET);
        register(&registry, "open", OPEN, allow_everything());
        register(
            &registry,
            "tcp-lan",
            TCP_LAN,
            EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: strings(&["10.0.0.0/8"]),
                allow_dns_hosts: None,
                deny_subnets: None,
            },
        );
        register(
            &registry,
            "lan-minus",
            LAN_MINUS,
            EgressPolicy {
                allow_protocols: None,
                allow_subnets: strings(&["10.0.0.0/8"]),
                allow_dns_hosts: None,
                deny_subnets: strings(&["10.1.0.0/16"]),
            },
        );
        register(&registry, "deny-all", DENY_ALL, EgressPolicy::deny_all());
        registry
    }

    /// One frame for each reason a box's rules refuse a connection, with the rule the shared
    /// table reports it under.
    fn refusals() -> Vec<(&'static str, Vec<u8>, u8)> {
        let gateway = SUBNET.gateway().octets();
        let proxy = SUBNET.box_egress_proxy_address().octets();
        let alias = SUBNET.host_alias().octets();
        vec![
            (
                "link-local from an allow-everything box",
                connection(OPEN, TCP, [169, 254, 169, 254], 80, &[]),
                report::INFRASTRUCTURE,
            ),
            (
                "IPv6 from an allow-everything box",
                ipv6_connection(Ipv6Dst::DOCUMENTATION, 443),
                report::IPV6,
            ),
            (
                "UDP from a TCP-only box",
                connection(TCP_LAN, UDP, [10, 2, 3, 4], 123, &[0; 4]),
                report::UNDECLARED_PROTOCOL,
            ),
            (
                "a public address outside the allow list",
                connection(TCP_LAN, TCP, PUBLIC, 443, &[]),
                report::UNDECLARED_SUBNET,
            ),
            (
                "a denied subnet inside the allow list",
                connection(LAN_MINUS, TCP, [10, 1, 2, 3], 443, &[]),
                report::DENIED_SUBNET,
            ),
            (
                "the credential proxy from a box with no upstream",
                connection(OPEN, TCP, proxy, switch::bep_host::PROXY_PORT, &[]),
                report::PROXY_LANE,
            ),
            (
                "a host port nothing exposes",
                connection(OPEN, TCP, alias, 5432, &[]),
                report::HOST_ALIAS,
            ),
            (
                "the gateway off the DNS port",
                connection(OPEN, TCP, gateway, 443, &[]),
                report::SWITCH_CONTROL,
            ),
            (
                "a DNS query from a deny-all box",
                connection(DENY_ALL, UDP, gateway, 53, &a_query("example.org")),
                report::DENY_ALL_DNS,
            ),
        ]
    }

    /// IPv6 destinations the tests send to.
    struct Ipv6Dst;

    impl Ipv6Dst {
        const DOCUMENTATION: [u8; 16] =
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        const ALL: [[u8; 16]; 5] = [
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [
                0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54,
            ],
            Self::DOCUMENTATION,
            [
                0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
        ];
    }

    /// A connection the allow-everything box's rules admit, sent after the refused frames: once it
    /// arrives, the gate has decided every frame before it.
    fn marker() -> Vec<u8> {
        connection(OPEN, TCP, PUBLIC, 443, &[])
    }

    /// Sends every frame in `refused`, then [`marker`], and asserts the marker is the one frame
    /// that reached the switch.
    async fn only_the_marker_passes(h: &mut GateHarness, refused: &[Vec<u8>], what: &str) {
        for frame in refused {
            send_frame(&mut h.guest, frame).await;
        }
        let marker = marker();
        send_frame(&mut h.guest, &marker).await;
        assert_eq!(expect_frame(&mut h.switch).await, marker, "{what}");
        expect_silence(&mut h.switch).await;
    }

    #[tokio::test]
    async fn own_address_box_never_reaches_always_refused_ranges_outside_vm() {
        let decider = four_boxes();
        let mut refused = Vec::new();
        for dst in always_refused(SUBNET) {
            for (proto, port, payload) in
                [(TCP, 443, &[][..]), (UDP, 53, &a_query("example.org")[..])]
            {
                let frame = connection(OPEN, proto, dst, port, payload);
                assert_eq!(
                    gate_decides(&decider, &frame),
                    Err(table_name(report::INFRASTRUCTURE)),
                    "{} protocol {proto} port {port}: refused whatever the allow list says",
                    Ipv4Addr::from(dst)
                );
                refused.push(box_cohort_frame(frame.clone()));
                refused.push(frame);
            }
        }
        let mut h = gate_over_shipped(four_boxes()).await;
        only_the_marker_passes(
            &mut h,
            &refused,
            "no frame to link-local, loopback or the shared range outside the box network passed",
        )
        .await;
        wait_for_log(
            &h.log,
            &format!("rule_matched=\"{}\"", table_name(report::INFRASTRUCTURE)),
        )
        .await;
    }

    #[tokio::test]
    async fn own_address_box_sends_no_ipv6_outside_vm() {
        let decider = four_boxes();
        let refused: Vec<Vec<u8>> = Ipv6Dst::ALL
            .iter()
            .map(|dst| ipv6_connection(*dst, 443))
            .collect();
        for frame in &refused {
            assert_eq!(
                gate_decides(&decider, frame),
                Err(table_name(report::IPV6)),
                "an IPv6 frame is refused even when the allow list holds ::/0"
            );
        }
        let mut h = gate_over_shipped(four_boxes()).await;
        only_the_marker_passes(&mut h, &refused, "no IPv6 frame passed").await;
        wait_for_log(
            &h.log,
            &format!("rule_matched=\"{}\"", table_name(report::IPV6)),
        )
        .await;
    }

    #[tokio::test]
    async fn declared_openings_stay_reachable_outside_vm() {
        let laned = [100, 64, 0, 20];
        let names_host = [100, 64, 0, 21];
        let registry = BoxRegistry::new(SUBNET);
        registry.register(
            BoxRegistration::new("laned", Ipv4Addr::from(laned), Ipv4Addr::LOCALHOST)
                .with_credentialed_upstream(boxes::CredentialedUpstream::default())
                .with_egress_policy(EgressPolicy::deny_all()),
        );
        register(
            &registry,
            "names-host",
            names_host,
            EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(vec![]),
                allow_dns_hosts: strings(&["host.min.internal"]),
                deny_subnets: None,
            },
        );
        let gateway = SUBNET.gateway().octets();
        let proxy = SUBNET.box_egress_proxy_address().octets();
        let alias = SUBNET.host_alias().octets();
        let openings = [
            (
                "the credential proxy, for a deny-all box that declares an upstream",
                connection(laned, TCP, proxy, switch::bep_host::PROXY_PORT, &[]),
            ),
            (
                "the DNS resolver, for a box that names only the host",
                connection(names_host, UDP, gateway, 53, &a_query("host.min.internal")),
            ),
            (
                "the host port the host exposes, for a box that names only the host",
                connection(names_host, TCP, alias, NC7_EXPOSURE.port, &[]),
            ),
        ];
        let baseline = NodePlaneBaseline::built_in(SUBNET).with_host_exposure(vec![NC7_EXPOSURE]);
        let mut h =
            gate_over_with_node_baseline(registry, UNREGISTERED_SOURCE_PHASE, baseline).await;
        for (what, frame) in openings {
            send_frame(&mut h.guest, &frame).await;
            assert_eq!(expect_frame(&mut h.switch).await, frame, "{what}");
        }
        expect_silence(&mut h.switch).await;
    }

    #[tokio::test]
    async fn refusal_reason_names_match_the_table_outside_vm() {
        let shared = [
            (DropReason::Ipv6, report::IPV6),
            (DropReason::Truncated, report::TRUNCATED_IPV4),
            (
                DropReason::UndeclaredFamily(0x88cc),
                report::UNDECLARED_ETHERTYPE,
            ),
            (
                DropReason::UndeclaredProtocol { proto: UDP },
                report::UNDECLARED_PROTOCOL,
            ),
            (
                DropReason::DeniedSubnet {
                    dst: PUBLIC,
                    proto: TCP,
                },
                report::DENIED_SUBNET,
            ),
            (
                DropReason::UndeclaredSubnet {
                    dst: PUBLIC,
                    proto: TCP,
                },
                report::UNDECLARED_SUBNET,
            ),
            (
                DropReason::UncredentialedProxyDestination {
                    dst: PUBLIC,
                    proto: TCP,
                },
                report::PROXY_LANE,
            ),
            (
                DropReason::InfrastructureDestination {
                    dst: PUBLIC,
                    proto: TCP,
                },
                report::INFRASTRUCTURE,
            ),
        ];
        for (reason, rule) in shared {
            assert_eq!(
                reason.rule(),
                table_name(rule),
                "the daemon logs {reason:?} under the table's name"
            );
        }
        let decider = four_boxes();
        for (what, frame, rule) in refusals() {
            assert_eq!(
                gate_decides(&decider, &frame),
                Err(table_name(rule)),
                "{what}"
            );
        }
        let mut h = gate_over_shipped(four_boxes()).await;
        let frames: Vec<Vec<u8>> = refusals().into_iter().map(|(_, frame, _)| frame).collect();
        only_the_marker_passes(&mut h, &frames, "every refused frame stayed refused").await;
        for (_, _, rule) in refusals() {
            wait_for_log(&h.log, &format!("rule_matched=\"{}\"", table_name(rule))).await;
        }
    }

    #[tokio::test]
    async fn refusal_outside_vm_does_not_need_the_inner_check() {
        let mut refused = Vec::new();
        for (_, frame, _) in refusals() {
            refused.push(box_cohort_frame(frame.clone()));
            refused.push(frame.clone());
            refused.push(frame);
        }
        let mut h = gate_over_shipped(four_boxes()).await;
        only_the_marker_passes(
            &mut h,
            &refused,
            "the gate refused each frame from the boxes' rules alone, sent once, sent again and \
             sent with the box mark set",
        )
        .await;
        only_the_marker_passes(
            &mut h,
            &refused,
            "an admitted connection from the same box opens nothing for the refused ones",
        )
        .await;
    }
}

#[cfg(test)]
mod mirror_tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use super::forward_revoke::TcpSegment;
    use super::{PublishedForwards, egress};

    const NODE: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 2);
    const LISTENER: Ipv4Addr = Ipv4Addr::new(127, 0, 64, 40);

    /// A segment the switch's stack sends toward the node at `port`.
    fn toward_node(port: u16, peer_port: u16) -> TcpSegment {
        TcpSegment {
            dst_mac: [2, 0, 0, 0, 0, 2],
            src_mac: [2, 0, 0, 0, 0, 1],
            src: [192, 168, 127, 254],
            dst: NODE.octets(),
            src_port: peer_port,
            dst_port: port,
            seq: 1000,
            ack: 2000,
            flags: egress::TCP_ACK,
            advance: 0,
        }
    }

    #[tokio::test]
    async fn mirror_unbind_resets_tracked_flows() {
        let forwards = std::sync::Arc::new(PublishedForwards::new());
        let dir = tempfile::tempdir().expect("a temp dir");
        let ledger = super::MirrorLedger {
            forwards: std::sync::Arc::downgrade(&forwards),
            kernel: crate::box_registry::KernelPorts::unattached(),
            switch_sock: dir.path().join("no-switch.sock"),
            runtime: tokio::runtime::Handle::current(),
        };
        assert_eq!(ledger.note_bind(LISTENER, 8080, NODE), Ok(true));
        assert_eq!(ledger.note_bind(LISTENER, 8080, NODE), Ok(false));
        assert_eq!(ledger.note_bind(LISTENER, 9090, NODE), Ok(true));
        assert!(
            forwards.inside_published(NODE.octets(), 8080),
            "the gate admits the node's replies on a mirrored port"
        );
        assert!(
            ledger
                .note_bind(LISTENER, 8080, Ipv4Addr::new(192, 168, 127, 9))
                .is_err(),
            "a listener noted for the node is not another address's"
        );

        let now = Instant::now();
        forwards
            .flows
            .observe_toward_box(&toward_node(8080, 50_001), now);
        forwards
            .flows
            .observe_toward_box(&toward_node(8080, 50_002), now);
        forwards
            .flows
            .observe_toward_box(&toward_node(9090, 50_003), now);

        ledger.forget_bind(LISTENER, 8080, NODE);
        assert!(!forwards.inside_published(NODE.octets(), 8080));
        assert_eq!(
            ledger.reset_port(NODE, 8080),
            2,
            "the unbind resets both connections at its port"
        );
        assert_eq!(ledger.reset_port(NODE, 8080), 0, "none is left at the port");
        assert!(forwards.inside_published(NODE.octets(), 9090));
        assert_eq!(
            forwards.flows.take_at(NODE.octets()).len(),
            1,
            "the other port's connection is left"
        );
    }
}
