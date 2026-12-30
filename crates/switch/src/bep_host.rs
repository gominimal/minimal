//! The Box Egress Proxy's host leg: a smoltcp stack over the switch's L2 lane, and the listener pool
//! that hands each box connection to the proxy's acceptor.
//!
//! The stack answers ARP for the leg's address, resets TCP to unlistened ports and answers
//! port-unreachable for UDP with no socket. The pool listens at [`PROXY_PORT`] and
//! [`PROXY_TLS_PORT`] with [`BepWire::per_source_cap`] sockets per registered box
//! ([`BepBoxSource`]), and delivers each admitted connection to the acceptor's unix socket
//! ([`BepWire::proxy_sock`]) behind the per-boot token and a [`DeliveryHeader`]. The pre-screen
//! refuses a SYN from an unregistered source, a foreign MAC or a source at its cap, and charges the
//! shared audit ([`crate::refusal`]).
//!
//! The peer originates a frame only in answer to one addressed to it. It never emits an ARP
//! request: its stack's own ask is answered from the pin recorded when the pre-screen admitted the
//! box's SYN. Inbound ARP whose sender pair is neither a pin nor the address's switch-derived MAC
//! is dropped. smoltcp is built without `proto-ipv6`, so the stack emits no neighbour solicitation,
//! router solicitation or MLD either.
//!
//! The module is behind the `stack-peer` cargo feature. The `test-util` feature adds
//! [`test_util`]'s box-side client and channel-wired lane.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use crate::refusal;
use crate::{DEFAULT_MTU, MacAddr, SwitchSubnet};
use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::socket::tcp::SocketBuffer;
use smoltcp::time::Duration as StackDuration;
use smoltcp::time::Instant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Address,
    Ipv4Packet, TcpControl, TcpPacket, TcpRepr,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Notify;
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};
use tokio::sync::mpsc::{
    Receiver, Sender, UnboundedReceiver, UnboundedSender, channel, unbounded_channel,
};

/// The HTTP upgrade request that turns the switch connection into a raw Ethernet frame stream.
const CONNECT_REQUEST: &[u8] = b"POST /connect HTTP/1.0\r\nHost: localhost\r\n\r\n";

/// Maximum interval between stack polls even when no traffic arrives, so smoltcp
/// TCP timers still advance.
const POLL_DELAY: Duration = Duration::from_millis(100);

/// The port the proxy's listener answers on, on the leg's address.
pub const PROXY_PORT: u16 = 8118;

/// The port a `dns`-steered box opens TLS on at the leg's address. The pool listens here beside
/// [`PROXY_PORT`], and a box's share counts its connections at both ports as one lane.
pub const PROXY_TLS_PORT: u16 = 443;

/// The ports the pool listens at, in the order an idle slot binds them.
const POOL_PORTS: [u16; 2] = [PROXY_PORT, PROXY_TLS_PORT];

/// The per-boot token's length in bytes.
pub const TOKEN_LEN: usize = 32;

/// The delivery header's wire version, the first byte of the header.
pub const DELIVERY_HEADER_VERSION: u8 = 1;

/// The delivery header's length in bytes. The acceptor reads exactly this many before any flow
/// byte.
pub const DELIVERY_HEADER_LEN: usize = 1 + 16 + 4 + 2 + 4 + 2;

/// The per-source connection cap: the share each registered box's row holds in the listener pool.
/// One Pulumi preview opens dozens of parallel CONNECTs, so the value must stay above that. `minvmd`
/// can override it per Box Host.
pub const DEFAULT_PER_SOURCE_CAP: usize = 128;

/// The receive and transmit buffer length of every pool socket. The receive
/// buffer is the TCP window the box sees — the brake the flow runs under
/// when the acceptor stops reading.
const POOL_BUFFER_LEN: usize = 4096;

/// How many chunks each flow's channel to the acceptor may hold. With the socket buffers it bounds
/// how far a box can run ahead of a stalled acceptor.
const FLOW_CHANNEL_CAP: usize = 4;

/// The largest chunk one pump moves per read or socket take.
const FLOW_CHUNK_LEN: usize = 4096;

/// One warn line per class per interval, carrying how many events it swallowed.
const WARN_INTERVAL: StackDuration = StackDuration::from_secs(1);

/// A box's identity in a delivery: 16 opaque bytes. The all-zero id never names a box, and the
/// acceptor refuses it.
pub type BoxId = [u8; 16];

/// The reserved id a delivery from the `host_ip` cohort address carries. The cohort's members share
/// the node address, so a connection from it names no single box.
///
/// All 16 bytes are `0xff`: the max UUID, which a UUIDv7 mint never gives, so it never collides with
/// a box's own id. It is not all zero either, so the acceptor's zero-id refusal does not take it.
pub const COHORT_BOX_ID: BoxId = [0xff; 16];

/// The delivery header ahead of a flow's bytes, telling the proxy which box's connection it is.
///
/// One fixed layout, [`DELIVERY_HEADER_LEN`] bytes:
///
/// - byte 0: the wire version, [`DELIVERY_HEADER_VERSION`] (1)
/// - bytes 1..17: the box's id, filled from its attachment
/// - bytes 17..21: the box's switch address, the source the flow is
///   presented from
/// - bytes 21..23: the box's source port
/// - bytes 23..27: the destination address
/// - bytes 27..29: the destination port
///
/// Addresses and ports are in network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryHeader {
    /// The flow's box, named by the id its attachment holds.
    pub box_id: BoxId,
    /// The source the flow is presented from: the box's own switch address.
    pub source: IpEndpoint,
    /// The destination the box's connection asked for.
    pub destination: IpEndpoint,
}

impl DeliveryHeader {
    /// The header for a flow accepted from `source` to `destination`, for the box `box_id`.
    #[must_use]
    pub fn for_flow(box_id: BoxId, source: IpEndpoint, destination: IpEndpoint) -> Self {
        Self {
            box_id,
            source,
            destination,
        }
    }

    /// Append the header to `buf`, version byte first.
    pub fn emit_into(&self, buf: &mut Vec<u8>) {
        buf.push(DELIVERY_HEADER_VERSION);
        buf.extend_from_slice(&self.box_id);
        buf.extend_from_slice(&v4_octets(self.source.addr));
        buf.extend_from_slice(&self.source.port.to_be_bytes());
        buf.extend_from_slice(&v4_octets(self.destination.addr));
        buf.extend_from_slice(&self.destination.port.to_be_bytes());
    }

    /// Parse the header from the exact [`DELIVERY_HEADER_LEN`] bytes a peer sends after the token,
    /// or `None` if the slice is not that long. The caller checks the version byte.
    #[must_use]
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() != DELIVERY_HEADER_LEN {
            return None;
        }
        let box_id: BoxId = buf[1..17].try_into().ok()?;
        let source = IpEndpoint {
            addr: IpAddress::Ipv4(Ipv4Addr::new(buf[17], buf[18], buf[19], buf[20])),
            port: u16::from_be_bytes(buf[21..23].try_into().ok()?),
        };
        let destination = IpEndpoint {
            addr: IpAddress::Ipv4(Ipv4Addr::new(buf[23], buf[24], buf[25], buf[26])),
            port: u16::from_be_bytes(buf[27..29].try_into().ok()?),
        };
        Some(Self {
            box_id,
            source,
            destination,
        })
    }
}

/// The stack is IPv4-only: smoltcp is built without `proto-ipv6`, so `IpAddress` has one variant.
fn v4_octets(addr: IpAddress) -> [u8; 4] {
    match addr {
        IpAddress::Ipv4(ip) => ip.octets(),
    }
}

/// The registered boxes a peer's pool is partitioned by. The pool polls the source every stack turn,
/// so a row that goes takes its sockets with it within a turn.
pub trait BepBoxSource: Send + Sync {
    /// The switch addresses of every row currently registered, in row
    /// order.
    fn box_switch_addresses(&self) -> Vec<Ipv4Addr>;

    /// The box id the attachment holds for the box at `source`, or `None` when it holds no
    /// attachment, in which case the pool makes no delivery. Read fresh for every accepted flow, so
    /// a withdrawn attachment takes effect on the next dial.
    ///
    /// The default answers `None`, so a source with no attachments refuses every delivery.
    fn box_id_for_source(&self, _source: Ipv4Addr) -> Option<BoxId> {
        None
    }

    /// The address the `host_ip` cohort sends from (the node address) while the cohort's lane to
    /// the proxy is open, or `None` while it is closed. While open, the address holds a share of
    /// the pool like a registered box's row, and every delivery from it carries
    /// [`COHORT_BOX_ID`] whatever [`Self::box_id_for_source`] answers. A source that answers no id
    /// for it still gets no delivery.
    ///
    /// The default is a closed lane.
    fn cohort_source(&self) -> Option<Ipv4Addr> {
        None
    }
}

/// A box source with no rows: no share and no socket, so a box's connection to the proxy's address
/// meets the stack's own reset.
#[derive(Debug, Default)]
pub struct NoBoxes;

impl BepBoxSource for NoBoxes {
    fn box_switch_addresses(&self) -> Vec<Ipv4Addr> {
        Vec::new()
    }
}

/// A channel-backed smoltcp [`Device`] over the switch's Ethernet lane.
///
/// One unbounded channel in and one out, one raw Ethernet frame per message, never a length-prefixed
/// chunk. Frames wait on the device's queue until the interface's poll takes them, one per
/// `receive`.
#[derive(Debug)]
pub struct BepDevice {
    rx: UnboundedReceiver<Vec<u8>>,
    tx: UnboundedSender<Vec<u8>>,
    /// Frames waiting for the interface's `receive`: the channel's and the synthetic ARP replies
    /// the transmit tokens queue. Shared with the tokens because a reply must land in the receive
    /// queue the next poll reads, not on the transmit side.
    pending: Arc<StdMutex<VecDeque<Vec<u8>>>>,
    /// The neighbour answers, armed on the leg's device only. A box's device stays unarmed.
    answers: Option<Arc<NeighbourAnswers>>,
}

/// The peer ends of a [`BepDevice`]'s channels: what feeds the stack and what
/// drains it.
#[derive(Debug)]
pub struct BepDeviceEnds {
    /// Feed the device the frames that arrived from the switch lane, one raw
    /// Ethernet frame per message.
    pub inbound: UnboundedSender<Vec<u8>>,
    /// Take the frames the stack transmits onto the lane, one raw Ethernet
    /// frame per message.
    pub outbound: UnboundedReceiver<Vec<u8>>,
}

impl BepDevice {
    /// Pair a device with the ends that drive it.
    #[must_use]
    pub fn pair() -> (Self, BepDeviceEnds) {
        let (inbound_tx, inbound_rx) = unbounded_channel();
        let (outbound_tx, outbound_rx) = unbounded_channel();
        (
            Self {
                rx: inbound_rx,
                tx: outbound_tx,
                pending: Arc::new(StdMutex::new(VecDeque::new())),
                answers: None,
            },
            BepDeviceEnds {
                inbound: inbound_tx,
                outbound: outbound_rx,
            },
        )
    }

    fn enqueue(&mut self, frame: Vec<u8>) {
        self.pending
            .lock()
            .expect("the pending queue is uncontended")
            .push_back(frame);
    }
}

impl Device for BepDevice {
    type RxToken<'a>
        = BepRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = BepTxToken
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self
            .pending
            .lock()
            .expect("the pending queue is uncontended")
            .pop_front();
        frame.map(|frame| {
            (
                BepRxToken { frame },
                BepTxToken {
                    tx: self.tx.clone(),
                    answers: self.answers.clone(),
                },
            )
        })
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        // The outbound channel is unbounded, so a transmit slot is always
        // available; a send later fails only when the leg's lane is gone.
        Some(BepTxToken {
            tx: self.tx.clone(),
            answers: self.answers.clone(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        // The lane has no checksum or segmentation offload, so smoltcp computes and verifies in
        // software.
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = usize::from(DEFAULT_MTU);
        let mut checksum_caps = ChecksumCapabilities::default();
        checksum_caps.ipv4 = Checksum::Both;
        checksum_caps.tcp = Checksum::Both;
        checksum_caps.udp = Checksum::Both;
        checksum_caps.icmpv4 = Checksum::Both;
        caps.checksum = checksum_caps;
        caps
    }
}

/// One received frame, handed to the interface's poll as a receive token.
pub struct BepRxToken {
    frame: Vec<u8>,
}

impl smoltcp::phy::RxToken for BepRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.frame)
    }
}

/// One transmit slot; the interface writes the frame into the token's buffer
/// and the token sends it out the device's outbound channel.
pub struct BepTxToken {
    tx: UnboundedSender<Vec<u8>>,
    /// The device's neighbour answers, when the device is the leg's: the
    /// ARP requests the stack writes are answered from here instead of
    /// leaving. `None` on a box's device.
    answers: Option<Arc<NeighbourAnswers>>,
}

impl smoltcp::phy::TxToken for BepTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut frame = vec![0u8; len];
        let result = f(&mut frame);
        self.send_out(frame);
        result
    }
}

impl BepTxToken {
    fn send_out(&self, frame: Vec<u8>) {
        // An ARP request is never put on the lane. When the armed device's stack asks, the pin the
        // pre-screen recorded at SYN admission answers with a synthetic reply queued into the
        // receive queue. An address with no pin gets no answer and the request is dropped. A box's
        // token carries no answers, so its request goes out like any client's.
        if let Some(answers) = self.answers.as_ref()
            && let Some(target) = arp_request_target(&frame)
        {
            if let Some(mac) = answers.pinned_mac(target) {
                answers.feed_reply(target, mac);
            }
            return;
        }
        let _ = self.tx.send(frame);
    }
}

/// The peer's answers to its own stack's neighbour resolution: the pre-screen's pins, the leg's
/// identity and the device's receive queue. [`BepStack::new`] arms the leg's device alone.
#[derive(Debug)]
struct NeighbourAnswers {
    /// One pin per registered box's address, recorded when the pre-screen admits its SYN and
    /// dropped when its row withdraws.
    pins: StdMutex<BTreeMap<Ipv4Addr, EthernetAddress>>,
    /// The leg's MAC: the reply's Ethernet destination.
    own_mac: EthernetAddress,
    /// The leg's address: the reply's target protocol address.
    own_ip: Ipv4Addr,
    /// The device's receive queue, where the reply is queued.
    pending: Arc<StdMutex<VecDeque<Vec<u8>>>>,
}

impl NeighbourAnswers {
    /// The MAC pinned for `target`, if any.
    fn pinned_mac(&self, target: Ipv4Addr) -> Option<EthernetAddress> {
        self.pins
            .lock()
            .expect("the pins are uncontended")
            .get(&target)
            .copied()
    }

    /// Record the pin: `addr`'s admitted SYN came from `mac`.
    fn pin(&self, addr: Ipv4Addr, mac: EthernetAddress) {
        self.pins
            .lock()
            .expect("the pins are uncontended")
            .insert(addr, mac);
    }

    /// Drop `addr`'s pin. One that outlived its row would answer the next occupant of the address
    /// with the old occupant's MAC.
    fn unpin(&self, addr: Ipv4Addr) {
        self.pins
            .lock()
            .expect("the pins are uncontended")
            .remove(&addr);
    }

    /// Queue the ARP reply that resolves `target` as `mac` into the device's receive queue, written
    /// as if the box had sent it, unicast to the leg.
    fn feed_reply(&self, target: Ipv4Addr, mac: EthernetAddress) {
        let repr = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Reply,
            source_hardware_addr: mac,
            source_protocol_addr: target,
            target_hardware_addr: self.own_mac,
            target_protocol_addr: self.own_ip,
        };
        let len = EthernetFrame::<&[u8]>::buffer_len(repr.buffer_len());
        let mut buf = vec![0u8; len];
        let mut frame = EthernetFrame::new_unchecked(&mut buf);
        frame.set_dst_addr(self.own_mac);
        frame.set_src_addr(mac);
        frame.set_ethertype(EthernetProtocol::Arp);
        let mut packet = ArpPacket::new_unchecked(frame.payload_mut());
        repr.emit(&mut packet);
        self.pending
            .lock()
            .expect("the pending queue is uncontended")
            .push_back(buf);
    }
}

/// The address an outbound frame asks about, when the frame is an ARP request to the broadcast
/// address.
fn arp_request_target(frame: &[u8]) -> Option<Ipv4Addr> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.dst_addr() != EthernetAddress::BROADCAST || eth.ethertype() != EthernetProtocol::Arp {
        return None;
    }
    let packet = ArpPacket::new_checked(eth.payload()).ok()?;
    match ArpRepr::parse(&packet).ok()? {
        ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            target_protocol_addr,
            ..
        } => Some(target_protocol_addr),
        _ => None,
    }
}

/// The host leg's stack: one smoltcp [`Interface`] over a channel-backed [`BepDevice`], holding the
/// leg's address on the switch's plan. A bare host holds no sockets, and [`BepStack`] adds the pool.
pub struct BepHost {
    device: BepDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    ip: Ipv4Address,
    mac: EthernetAddress,
}

impl fmt::Debug for BepHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BepHost")
            .field("ip", &self.ip)
            .field("mac", &self.mac)
            .finish_non_exhaustive()
    }
}

impl BepHost {
    /// Build the leg's stack over `device`, holding `ip` on `subnet`'s plan.
    ///
    /// The MAC is derived the switch's way ([`MacAddr::for_switch_ip`]), so the switch's
    /// static-lease table carries the leg without a round trip.
    #[must_use]
    pub fn new(device: BepDevice, subnet: SwitchSubnet, ip: Ipv4Addr) -> Self {
        let mac = EthernetAddress(MacAddr::for_switch_ip(ip).0);
        let mut device = device;
        let mut iface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ethernet(mac)),
            &mut device,
            Instant::from_millis(0),
        );
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(ip), subnet.prefix()))
                .expect("the leg holds one address and the interface's address capacity is four");
        });
        // any_ip stays off: the interface owns this address and nothing else.
        debug_assert!(!iface.any_ip());
        Self {
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            ip,
            mac,
        }
    }

    /// The leg's address on the switch's plan.
    #[must_use]
    pub fn ip(&self) -> Ipv4Address {
        self.ip
    }

    /// The leg's MAC, as the stack presents it.
    #[must_use]
    pub fn mac(&self) -> EthernetAddress {
        self.mac
    }

    /// Step the stack at `now`: move every inbound frame onto the device's queue, then let the
    /// interface process them and dispatch what its sockets queued.
    pub fn poll(&mut self, now: Instant) {
        while let Ok(frame) = self.device.rx.try_recv() {
            self.device.enqueue(frame);
        }
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }

    /// Take every frame the lane has delivered, before the interface sees any. The pre-screen rules
    /// on each and queues back the admitted ones. A synthetic ARP reply a transmit token queued is
    /// lifted with the rest and passed straight back.
    fn take_inbound(&mut self) -> VecDeque<Vec<u8>> {
        let mut pending = self
            .device
            .pending
            .lock()
            .expect("the pending queue is uncontended");
        let mut inbound = std::mem::take(&mut *pending);
        drop(pending);
        while let Ok(frame) = self.device.rx.try_recv() {
            inbound.push_back(frame);
        }
        inbound
    }

    /// Arm the device's neighbour answers. Only [`BepStack::new`] arms one.
    fn arm_neighbour_answers(&mut self, answers: Arc<NeighbourAnswers>) {
        self.device.answers = Some(answers);
    }

    fn enqueue_inbound(&mut self, frame: Vec<u8>) {
        self.device.enqueue(frame);
    }

    /// Put `frame` straight onto the lane. The pre-screen's reset never enters the interface,
    /// because no socket exists to dispatch it.
    fn emit_frame(&mut self, frame: Vec<u8>) {
        let _ = self.device.tx.send(frame);
    }

    /// Whether every inbound sender is gone, so no frame will ever arrive.
    fn lane_closed(&self) -> bool {
        self.device.rx.is_closed()
    }
}

/// The delivery wiring a peer needs: where the proxy's acceptor listens, the per-boot token every
/// delivered connection presents, and the per-source cap each registered box's share holds.
#[derive(Debug, Clone)]
pub struct BepWire {
    proxy_sock: PathBuf,
    token: [u8; TOKEN_LEN],
    per_source_cap: usize,
}

impl BepWire {
    /// The wiring for a peer delivering to the acceptor at `proxy_sock` with
    /// `token`, each registered box holding [`DEFAULT_PER_SOURCE_CAP`]
    /// connections.
    #[must_use]
    pub fn new(proxy_sock: PathBuf, token: [u8; TOKEN_LEN]) -> Self {
        Self {
            proxy_sock,
            token,
            per_source_cap: DEFAULT_PER_SOURCE_CAP,
        }
    }

    /// The wiring with each box's share at `cap` instead of the default.
    #[must_use]
    pub fn with_per_source_cap(mut self, cap: usize) -> Self {
        self.per_source_cap = cap;
        self
    }

    /// The acceptor's unix socket: where every delivered flow dials.
    #[must_use]
    pub fn proxy_sock(&self) -> &Path {
        &self.proxy_sock
    }

    /// The per-source cap: the share each registered box holds.
    #[must_use]
    pub fn per_source_cap(&self) -> usize {
        self.per_source_cap
    }
}

/// One slot the pool owns: its socket in the set, the flow the socket
/// carries if any, and the arrival stamp the slot took that flow in — the
/// order a cap hit aborts against.
struct Slot {
    handle: SocketHandle,
    /// The idle slot's listener at the other pool port: `Some` while both
    /// of the slot's sockets listen, `None` once the slot took a
    /// connection at one of them ([`BepStack::settle_twins`]).
    twin: Option<SocketHandle>,
    /// `Some` from the turn the socket took a connection to the turn the
    /// flow ends; `None` while the slot listens.
    activated: Option<u64>,
    flow: Flow,
}

/// What a pool slot is doing.
#[derive(Debug)]
enum Flow {
    /// Listening for the next connection: no flow, no identity.
    Listening,
    /// The connection was accepted and passed its cap; the dial to the
    /// acceptor is in flight, matched to its answer by `ticket`.
    Dialing {
        ticket: u64,
        remote: IpEndpoint,
        local: IpEndpoint,
    },
    /// The acceptor answered; the two pumps move the flow's bytes.
    Live { pipes: FlowPipes },
    /// The socket was aborted (past its cap, its row withdrawn, or its dial refused) and waits in
    /// the set for its reset to be dispatched. The slot returns to the pool on the service pass
    /// after that dispatch, because removing the socket now would drop the undelivered reset and
    /// leave the box a half-open connection.
    Resetting,
}

/// A live flow's channel ends, and the bytes the socket's transmit buffer
/// could not take yet.
#[derive(Debug, Default)]
struct FlowPipes {
    /// The box's bytes out to the acceptor, dropped when the box's half
    /// closes so the pump hands the acceptor EOF.
    to_proxy: Option<Sender<Vec<u8>>>,
    /// The acceptor's bytes in to the box, dropped when the acceptor's half
    /// closes so the stack half-closes the box.
    from_proxy: Option<Receiver<Vec<u8>>>,
    /// Bytes the socket's window would not take this turn.
    backlog: Vec<u8>,
}

/// A dial's answer, from the delivery task to the stack.
struct DialDone {
    ticket: u64,
    result: io::Result<FlowEnds>,
}

/// What a successful dial hands the stack.
struct FlowEnds {
    to_proxy: Sender<Vec<u8>>,
    from_proxy: Receiver<Vec<u8>>,
}

/// The leg's listener pool and the delivery behind it: one [`BepHost`] whose socket set holds the
/// pool, partitioned per registered box so each share is the per-source cap.
///
/// The stack is not `Send` (the interface and socket set are not), so the peer runs it on a
/// dedicated runtime. Every per-flow delivery task lands on whatever runtime is current when
/// [`BepStack::poll`] runs.
pub struct BepStack {
    host: BepHost,
    /// Every socket the pool owns, each either listening or carrying one
    /// flow.
    slots: Vec<Slot>,
    /// The partition as last reconciled: the registered boxes' switch
    /// addresses, in row order, then the cohort's address while its lane
    /// is open.
    partition: Vec<Ipv4Address>,
    /// The cohort's address as last reconciled
    /// ([`BepBoxSource::cohort_source`]): a delivery from it carries
    /// [`COHORT_BOX_ID`].
    cohort: Option<Ipv4Address>,
    wire: BepWire,
    boxes: Arc<dyn BepBoxSource>,
    /// The pins behind the leg's neighbour answers: shared with the
    /// device's transmit tokens, which read them to answer the stack's
    /// own ARP asks (see [`NeighbourAnswers`]).
    answers: Arc<NeighbourAnswers>,
    /// Dial answers from the delivery tasks.
    done_rx: UnboundedReceiver<DialDone>,
    done_tx: UnboundedSender<DialDone>,
    /// Wakes the peer's poll loop when a dial answers or a pump hands a live
    /// flow bytes.
    notify: Arc<Notify>,
    next_ticket: u64,
    next_activation: u64,
    cap_warns: WarnThrottle,
    down_warns: WarnThrottle,
    neighbour_warns: WarnThrottle,
    /// The shared refusal audit ([`refusal::RefusalEmitter`]): every reset the pre-screen writes is
    /// charged to its source's quota.
    refusals: refusal::RefusalEmitter,
}

impl BepStack {
    /// The stack for `subnet.box_egress_proxy_address()`, delivering to the
    /// acceptor `wire` names, partitioned by the rows `boxes` holds.
    ///
    /// Must be built inside a tokio runtime context: the per-flow delivery
    /// tasks spawn when [`BepStack::poll`] runs.
    #[must_use]
    pub fn new(
        device: BepDevice,
        subnet: SwitchSubnet,
        wire: BepWire,
        boxes: Arc<dyn BepBoxSource>,
    ) -> Self {
        let (done_tx, done_rx) = unbounded_channel();
        let mut host = BepHost::new(device, subnet, subnet.box_egress_proxy_address());
        let answers = Arc::new(NeighbourAnswers {
            pins: StdMutex::new(BTreeMap::new()),
            own_mac: host.mac(),
            own_ip: host.ip(),
            pending: Arc::clone(&host.device.pending),
        });
        host.arm_neighbour_answers(Arc::clone(&answers));
        Self {
            host,
            slots: Vec::new(),
            partition: Vec::new(),
            cohort: None,
            wire,
            boxes,
            answers,
            done_rx,
            done_tx,
            notify: Arc::new(Notify::new()),
            next_ticket: 0,
            next_activation: 0,
            cap_warns: WarnThrottle::default(),
            down_warns: WarnThrottle::default(),
            neighbour_warns: WarnThrottle::default(),
            refusals: refusal::RefusalEmitter::default(),
        }
    }

    /// The wake source every delivery task and pump notifies: the peer's
    /// poll loop selects on it between turns.
    #[must_use]
    pub fn waker(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    /// How many sockets the pool owns, listening or carrying.
    #[must_use]
    pub fn pool_len(&self) -> usize {
        self.slots.len()
    }

    /// Whether every inbound sender is gone, so no frame will ever arrive.
    #[must_use]
    pub fn lane_closed(&self) -> bool {
        self.host.lane_closed()
    }

    /// One full turn of the pool at `now`. The partition is reconciled before the pre-screen, so a
    /// row that registers in the same turn as its first SYN is screened against the share that turn
    /// added. The stack is polled again after the cap pass, so every abort sends its reset while the
    /// socket is still in the set.
    pub fn poll(&mut self, now: Instant) {
        // Say the final count of windows that ended between turns before any refusal this turn opens
        // the next one. The audit is charged at the real clock, not the stepped `now`, so the sweep
        // reads that clock too. `poll` runs at least every [`POLL_DELAY`].
        for line in self.refusals.flush_expired(std::time::Instant::now()) {
            tracing::warn!("{line}");
        }
        self.reconcile();
        self.prescreen(now);
        self.host.poll(now);
        self.settle_twins();
        self.dispatch_dials(now);
        self.enforce_caps(now);
        self.host.poll(now);
        self.settle_twins();
        self.service();
        self.host.poll(now);
        self.settle_twins();
    }

    /// Settle every idle slot whose sockets the stack's poll moved. A slot whose socket at one port
    /// took a connection keeps it and closes its listener at the other port. When both sockets
    /// took one in the same poll, the slot keeps the first and hands the second to another idle
    /// slot, whose two listeners close. The pre-screen admits no more connections than the pool has
    /// idle slots, so there is one. A slot left listening at one port alone gets its other listener
    /// back.
    fn settle_twins(&mut self) {
        let mut spare: Vec<SocketHandle> = Vec::new();
        for idx in 0..self.slots.len() {
            if !matches!(self.slots[idx].flow, Flow::Listening) {
                continue;
            }
            let handle = self.slots[idx].handle;
            let first_taken = !self.socket_listens(handle);
            match self.slots[idx].twin {
                None if !first_taken => {
                    let port = self.socket_port(handle);
                    let other = POOL_PORTS
                        .into_iter()
                        .find(|p| Some(*p) != port)
                        .unwrap_or(PROXY_TLS_PORT);
                    self.slots[idx].twin = Some(self.add_listening(other));
                }
                None => {}
                Some(twin) => match (first_taken, !self.socket_listens(twin)) {
                    (false, false) => {}
                    (true, false) => {
                        self.host.sockets.remove(twin);
                        self.slots[idx].twin = None;
                    }
                    (false, true) => {
                        self.host.sockets.remove(handle);
                        self.slots[idx].handle = twin;
                        self.slots[idx].twin = None;
                    }
                    (true, true) => {
                        self.slots[idx].twin = None;
                        spare.push(twin);
                    }
                },
            }
        }
        for extra in spare {
            let idle = (0..self.slots.len()).find(|&idx| {
                matches!(self.slots[idx].flow, Flow::Listening)
                    && self.slots[idx]
                        .twin
                        .is_some_and(|twin| self.socket_listens(twin))
                    && self.socket_listens(self.slots[idx].handle)
            });
            if let Some(idx) = idle {
                let slot = &mut self.slots[idx];
                let (handle, twin) = (slot.handle, slot.twin.take());
                slot.handle = extra;
                self.host.sockets.remove(handle);
                if let Some(twin) = twin {
                    self.host.sockets.remove(twin);
                }
            } else {
                // The pre-screen keeps this from happening. If it does, the
                // connection gets a slot of its own: the cap pass still
                // bounds its box, and reconcile trims the slot once it is
                // idle again.
                tracing::warn!("box egress proxy pool: a connection took a slot past the shares");
                self.slots.push(Slot {
                    handle: extra,
                    twin: None,
                    activated: None,
                    flow: Flow::Listening,
                });
            }
        }
    }

    fn socket_listens(&self, handle: SocketHandle) -> bool {
        self.host.sockets.get::<tcp::Socket>(handle).is_listening()
    }

    /// The port the socket listens at or carries a connection at.
    fn socket_port(&self, handle: SocketHandle) -> Option<u16> {
        let socket = self.host.sockets.get::<tcp::Socket>(handle);
        socket
            .local_endpoint()
            .map(|local| local.port)
            .or_else(|| Some(socket.listen_endpoint().port))
    }

    /// Rule on the inbound frames before the interface sees them. A pool slot is anonymous once it
    /// is in the set, so refusing a box's burst before it reaches a listener is the only thing that
    /// keeps it out of a sibling's share. Every SYN in one drain is decided before any socket
    /// answers it.
    ///
    /// - A connection-opening SYN to a pool port at the leg's address is refused when its source
    ///   has no row, when its frame's source MAC is not its address's switch-derived MAC (a
    ///   connection from a row's address on another box's tap), or when its source already holds
    ///   [`BepWire::per_source_cap`] sockets. A source that has spent its audit quota is answered
    ///   with nothing. The reset is addressed to the MAC the SYN came from and written from the
    ///   leg's own.
    /// - A bare SYN whose `(source, port)` the pool already holds is dropped, neither refused nor
    ///   passed. smoltcp assigns an inbound SYN to any listening socket in arrival order, so a
    ///   retransmit let through would open a second connection on the tuple in a sibling's listener
    ///   and leave the sibling's same-turn SYN with no socket.
    /// - An inbound ARP request or reply is dropped, with a throttled warn, when its sender's claim
    ///   (see [`ArpClaim`]) is neither a pinned pair nor the address's switch-derived MAC, because
    ///   smoltcp fills its neighbour cache from any ARP aimed at the leg. A claim that holds passes,
    ///   so a box that has never connected can still find the leg.
    /// - Everything else passes to the interface.
    ///
    /// An admitted SYN pins its source address to the frame's source MAC. [`reconcile`] drops the
    /// pin when the row withdraws.
    ///
    /// [`enforce_caps`] is the second line: it catches a row withdrawn between turns and a
    /// connection that a later turn finds past its cap.
    fn prescreen(&mut self, now: Instant) {
        // The socket set's borrow does not survive the refusals the pass may issue, so read each
        // source's held connections and their endpoints first.
        let mut held: BTreeMap<Ipv4Addr, usize> = BTreeMap::new();
        let mut taken: Vec<(Ipv4Addr, u16)> = Vec::new();
        for slot in &self.slots {
            let socket = self.host.sockets.get::<tcp::Socket>(slot.handle);
            if socket.is_open()
                && socket.state() != tcp::State::Listen
                && let Some(remote) = socket.remote_endpoint()
                && let IpAddress::Ipv4(addr) = remote.addr
            {
                *held.entry(addr).or_default() += 1;
                taken.push((addr, remote.port));
            }
        }
        // The partition this turn's reconcile wrote, so a row registered in the same turn as its
        // first SYN is screened against the share added that turn. The clone releases the borrow,
        // since the refusals below mutate the host.
        let rows = self.partition.clone();
        let cap = self.wire.per_source_cap;
        let leg_ip = self.host.ip();
        for frame in self.host.take_inbound() {
            if let Some(claim) = ArpClaim::parse(&frame) {
                if claim.holds(&self.answers) {
                    self.host.enqueue_inbound(frame);
                } else {
                    self.neighbour_warns.hit(now, |suppressed| {
                        tracing::warn!(
                            source = %claim.addr,
                            mac = %claim.mac,
                            suppressed,
                            "box egress proxy: dropped an ARP claim whose sender \
                             pair is neither pinned nor the address's \
                             switch-derived MAC"
                        );
                    });
                }
                continue;
            }
            let Some(syn) = ScreenedSyn::parse(&frame, leg_ip) else {
                // Everything else passes through, UDP datagrams included.
                self.host.enqueue_inbound(frame);
                continue;
            };
            let share = held.get(&syn.source).copied().unwrap_or(0);
            if !rows.contains(&syn.source) {
                self.refuse_syn(&frame, &syn, refusal::NO_REGISTERED_ROW);
            } else if syn.mac != EthernetAddress(MacAddr::for_switch_ip(syn.source).0) {
                // The MAC is one the switch would never lease to this address. The reset goes to
                // the MAC the SYN came from.
                self.refuse_syn(&frame, &syn, refusal::FOREIGN_SOURCE_MAC);
            } else if taken.contains(&(syn.source, syn.source_port)) {
                // A retransmit of a connection the pool already carries, dropped so a sibling's
                // listener stays free.
                continue;
            } else if share >= cap {
                self.refuse_syn(&frame, &syn, refusal::SHARE_SPENT);
            } else {
                *held.entry(syn.source).or_default() += 1;
                taken.push((syn.source, syn.source_port));
                self.answers.pin(syn.source, syn.mac);
                self.host.enqueue_inbound(frame);
            }
        }
    }

    /// Answer one SYN the pre-screen refused: charge the refusal to the shared audit and write the
    /// shared builder's reset when the audit owes one.
    ///
    /// [`refusal::Outcome::Suppressed`] means the source has spent this window's quota, and the
    /// segment is dropped with nothing written back.
    fn refuse_syn(&mut self, frame: &[u8], syn: &ScreenedSyn, class: refusal::Class) {
        let refusal = refusal::Refusal {
            class,
            source: syn.source,
            address: Ipv4Addr::from(u32::from_be_bytes(self.host.ip().octets())),
            about: refusal::About::Port(syn.port),
        };
        // The pre-screen refuses a SYN it has parsed, so a reset is always
        // owed for this one.
        match self
            .refusals
            .refuse(&refusal, true, std::time::Instant::now())
        {
            refusal::Outcome::Suppressed => {}
            refusal::Outcome::Quiet => self.emit_reset(frame, syn),
            refusal::Outcome::Emit(line) => {
                self.emit_reset(frame, syn);
                tracing::warn!("{line}");
            }
        }
    }

    /// Write the reset the shared builder shapes for a refused SYN, from the leg's own MAC. A frame
    /// the builder cannot read is answered with nothing.
    fn emit_reset(&mut self, frame: &[u8], syn: &ScreenedSyn) {
        let leg_mac = self.host.mac().0;
        if let Some(reset) = syn.refused_reset(leg_mac, frame) {
            self.host.emit_frame(reset);
        }
    }

    /// Reconcile the pool against the box source: a new row adds its share of listening sockets, a
    /// withdrawn row's live flows are aborted so their reset leaves this turn, its pin is dropped,
    /// and the pool is trimmed to the registered shares, idle listeners first. A connection from a
    /// source with no row is the cap pass's to answer.
    ///
    /// The sockets end before the pin drops because the interface's neighbour cache keeps the
    /// withdrawn row's entry for up to 60 s after `unpin`. That is safe only because no socket is
    /// left to send into the stale entry (a released address wears the same derived MAC on its next
    /// occupant) and because the switch's address-reuse quarantine must stay longer than 60 s.
    fn reconcile(&mut self) {
        let mut desired: Vec<Ipv4Address> = self.boxes.box_switch_addresses();
        // While the cohort's lane is open, the node address holds a share of its own beside the
        // rows' and leaves with the lane.
        let cohort = self.boxes.cohort_source();
        if let Some(addr) = cohort
            && !desired.contains(&addr)
        {
            desired.push(addr);
        }
        if cohort != self.cohort {
            tracing::debug!(
                cohort_addr = ?cohort,
                "box egress proxy pool: the host_ip cohort's lane changed"
            );
        }
        self.cohort = cohort;
        let cap = self.wire.per_source_cap;
        for addr in &desired {
            if !self.partition.contains(addr) {
                for _ in 0..cap {
                    let slot = self.listening_slot();
                    self.slots.push(slot);
                }
                tracing::debug!(
                    box_addr = %addr,
                    slots = cap,
                    "box egress proxy pool: a registered box's share was added"
                );
            }
        }
        let withdrawn: Vec<Ipv4Address> = self
            .partition
            .iter()
            .copied()
            .filter(|addr| !desired.contains(addr))
            .collect();
        for addr in &withdrawn {
            self.abort_their_flows(*addr);
            self.answers.unpin(*addr);
            tracing::debug!(
                box_addr = %addr,
                "box egress proxy pool: a withdrawn box's share was removed"
            );
        }
        self.partition = desired;
        let target = self.partition.len() * cap;
        while self.slots.len() > target {
            let Some(idx) = (0..self.slots.len()).find(|&idx| {
                matches!(self.slots[idx].flow, Flow::Listening)
                    && self.slot_is_listening(idx)
                    && self.slots[idx]
                        .twin
                        .is_none_or(|twin| self.socket_listens(twin))
            }) else {
                break;
            };
            let handle = self.slots[idx].handle;
            self.host.sockets.remove(handle);
            if let Some(twin) = self.slots[idx].twin {
                self.host.sockets.remove(twin);
            }
            self.slots.remove(idx);
        }
    }

    /// Abort every live flow a withdrawn box holds: its reset leaves this turn, and its slot returns
    /// to the pool on the service pass after that. Slots already waiting to reset are left alone.
    fn abort_their_flows(&mut self, addr: Ipv4Address) {
        for idx in 0..self.slots.len() {
            if matches!(self.slots[idx].flow, Flow::Resetting) {
                continue;
            }
            let is_its_flow = self
                .slot_remote(idx)
                .is_some_and(|remote| remote.addr == IpAddress::Ipv4(addr));
            if is_its_flow {
                self.abort_slot(idx);
            }
        }
    }

    /// Take the dial answers: a live flow gets its pipes, and a failed dial aborts the socket, so
    /// the box sees a reset rather than a hang.
    fn dispatch_dials(&mut self, now: Instant) {
        while let Ok(done) = self.done_rx.try_recv() {
            let Some(idx) = self.slots.iter().position(
                |slot| matches!(&slot.flow, Flow::Dialing { ticket, .. } if *ticket == done.ticket),
            ) else {
                // The flow ended before the dial answered, say by a box's FIN or a withdrawal.
                // Dropping the pipes ends the pumps and closes the acceptor's connection, which is
                // never reused.
                continue;
            };
            match done.result {
                Ok(ends) => {
                    if let Flow::Dialing { remote, local, .. } = self.slots[idx].flow {
                        tracing::debug!(
                            source = %remote,
                            destination = %local,
                            acceptor = %self.wire.proxy_sock().display(),
                            "box egress proxy: connection delivered to the acceptor"
                        );
                        self.slots[idx].flow = Flow::Live {
                            pipes: FlowPipes {
                                to_proxy: Some(ends.to_proxy),
                                from_proxy: Some(ends.from_proxy),
                                backlog: Vec::new(),
                            },
                        };
                    }
                }
                Err(error) => {
                    let source = self
                        .slot_remote(idx)
                        .map(|remote| remote.to_string())
                        .unwrap_or_else(|| "an unconnected socket".to_owned());
                    self.down_warns.hit(now, |suppressed| {
                        tracing::warn!(
                            source = %source,
                            acceptor = %self.wire.proxy_sock().display(),
                            error = %error,
                            suppressed,
                            "box egress proxy: the acceptor is down; the box's \
                             connection was reset"
                        );
                    });
                    self.abort_slot(idx);
                }
            }
        }
    }

    /// Enforce the per-source cap across every active slot: a box keeps the first `cap` connections
    /// it opened by arrival stamp, so a flow the acceptor already took is never the one reset, and
    /// every later one is aborted. A source with no row holds nothing.
    fn enforce_caps(&mut self, now: Instant) {
        // The socket set's borrow does not survive the aborts the pass may issue.
        let mut facts: Vec<Option<IpEndpoint>> = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            let socket = self.host.sockets.get::<tcp::Socket>(slot.handle);
            let fact = if socket.is_open() && socket.state() != tcp::State::Listen {
                socket.remote_endpoint()
            } else {
                None
            };
            facts.push(fact);
        }
        for (slot, fact) in self.slots.iter_mut().zip(&facts) {
            if fact.is_some() && slot.activated.is_none() {
                slot.activated = Some(self.next_activation);
                self.next_activation += 1;
            }
        }
        let mut by_source: std::collections::BTreeMap<Ipv4Address, Vec<(u64, usize)>> =
            std::collections::BTreeMap::new();
        for ((idx, slot), fact) in self.slots.iter().enumerate().zip(&facts) {
            let (Some(activated), Some(remote)) = (slot.activated, fact) else {
                continue;
            };
            // The leg's stack is IPv4-only: the address is the one variant.
            let IpAddress::Ipv4(addr) = remote.addr;
            by_source.entry(addr).or_default().push((activated, idx));
        }
        let mut to_abort: Vec<(Ipv4Address, usize, usize)> = Vec::new();
        for (addr, mut group) in by_source {
            let cap = if self.partition.contains(&addr) {
                self.wire.per_source_cap
            } else {
                0
            };
            group.sort_unstable();
            let live = group.len();
            for (position, (_, idx)) in group.into_iter().enumerate() {
                if position >= cap {
                    to_abort.push((addr, live, idx));
                }
            }
        }
        for (addr, live, idx) in to_abort {
            self.cap_warns.hit(now, |suppressed| {
                tracing::warn!(
                    source = %addr,
                    live,
                    cap = self.wire.per_source_cap,
                    suppressed,
                    "box egress proxy: reset a connection at the per-source cap"
                );
            });
            self.abort_slot(idx);
        }
    }

    fn service(&mut self) {
        for idx in 0..self.slots.len() {
            self.service_slot(idx);
        }
    }

    fn service_slot(&mut self, idx: usize) {
        let handle = self.slots[idx].handle;
        let (state, is_open) = {
            let socket = self.host.sockets.get::<tcp::Socket>(handle);
            (socket.state(), socket.is_open())
        };
        if matches!(self.slots[idx].flow, Flow::Resetting) {
            if !is_open {
                self.retire_slot(idx);
            }
            return;
        }
        let is_listening_flow = matches!(self.slots[idx].flow, Flow::Listening);
        if !is_listening_flow && !is_open {
            self.retire_slot(idx);
            return;
        }
        if is_listening_flow && matches!(state, tcp::State::Established | tcp::State::CloseWait) {
            // The cap pass has already counted this connection and aborted it if past its share.
            // CloseWait is included because a handshake can complete straight into it: smoltcp
            // folds a FIN that arrives with the handshake's ACK past `Established` without a stop,
            // and the box's FIN always lands before the service pass. A box that finished sending
            // as it connected still owns a connection and can still receive the answer.
            let remote = self
                .slot_remote(idx)
                .expect("an accepted socket names the box it came from");
            let local = self
                .slot_local(idx)
                .expect("an accepted socket names the address it arrived at");
            // The delivery's id is the box's own, looked up from the attachment its row's source
            // resolves to. A source with a share but no attachment has nothing to attribute a
            // delivery to, so the connection is aborted and the refusal charged to the shared
            // audit.
            //
            // The cohort's address is shared by every `host_ip` box, so its header carries the
            // reserved cohort id whatever id the source answered.
            let IpAddress::Ipv4(source) = remote.addr;
            match self.boxes.box_id_for_source(source) {
                Some(_) if self.cohort == Some(source) => {
                    self.request_dial(idx, remote, local, COHORT_BOX_ID);
                }
                Some(box_id) => self.request_dial(idx, remote, local, box_id),
                None => self.refuse_without_attachment(idx, source),
            }
            return;
        }
        if let Flow::Live { pipes } = &mut self.slots[idx].flow {
            let socket = self.host.sockets.get_mut::<tcp::Socket>(handle);
            move_live_bytes(socket, pipes);
        }
    }

    /// Deliver the slot's connection: spawn the dial that connects to the acceptor, writes the
    /// per-boot token and the header, and starts the two pumps. The answer comes back on the
    /// stack's channel.
    fn request_dial(&mut self, idx: usize, remote: IpEndpoint, local: IpEndpoint, box_id: BoxId) {
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.slots[idx].flow = Flow::Dialing {
            ticket,
            remote,
            local,
        };
        let done_tx = self.done_tx.clone();
        let wire = self.wire.clone();
        let notify = self.waker();
        tokio::spawn(async move {
            let result = dial_acceptor(&wire, box_id, remote, local, Arc::clone(&notify)).await;
            let _ = done_tx.send(DialDone { ticket, result });
            // The poll loop takes the answer on its next turn, so wake it now.
            notify.notify_one();
        });
    }

    /// Abort the accepted connection of a source whose row holds a share but whose box no
    /// attachment names. The abort resets it, no flow byte moves, and the refusal is charged to the
    /// shared audit.
    fn refuse_without_attachment(&mut self, idx: usize, source: Ipv4Addr) {
        let port = self.slot_local(idx).map_or(PROXY_PORT, |local| local.port);
        let refusal = refusal::Refusal {
            class: refusal::NO_ATTACHMENT,
            source,
            address: Ipv4Addr::from(u32::from_be_bytes(self.host.ip().octets())),
            about: refusal::About::Port(port),
        };
        // The abort is this refusal's reply, so it is charged to the source's quota like the
        // pre-screen's reset. A source that has spent its window gets no reset, and its slot returns
        // to the pool without one.
        match self
            .refusals
            .refuse(&refusal, true, std::time::Instant::now())
        {
            refusal::Outcome::Suppressed => self.retire_slot(idx),
            refusal::Outcome::Quiet => self.abort_slot(idx),
            refusal::Outcome::Emit(line) => {
                self.abort_slot(idx);
                tracing::warn!("{line}");
            }
        }
    }

    fn slot_remote(&self, idx: usize) -> Option<IpEndpoint> {
        self.host
            .sockets
            .get::<tcp::Socket>(self.slots[idx].handle)
            .remote_endpoint()
    }

    fn slot_local(&self, idx: usize) -> Option<IpEndpoint> {
        self.host
            .sockets
            .get::<tcp::Socket>(self.slots[idx].handle)
            .local_endpoint()
    }

    fn slot_is_listening(&self, idx: usize) -> bool {
        self.host
            .sockets
            .get::<tcp::Socket>(self.slots[idx].handle)
            .is_listening()
    }

    /// An idle slot: one listening socket at each pool port.
    fn listening_slot(&mut self) -> Slot {
        let [first, second] = POOL_PORTS;
        Slot {
            handle: self.add_listening(first),
            twin: Some(self.add_listening(second)),
            activated: None,
            flow: Flow::Listening,
        }
    }

    fn add_listening(&mut self, port: u16) -> SocketHandle {
        let mut socket = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; POOL_BUFFER_LEN]),
            SocketBuffer::new(vec![0u8; POOL_BUFFER_LEN]),
        );
        socket
            .listen(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(self.host.ip())),
                port,
            })
            .expect("a pool port is a fixed, nonzero port on the leg's own address");
        self.host.sockets.add(socket)
    }

    /// Abort the slot's socket and hold the slot until its reset is dispatched. Removing the socket
    /// here would drop the undelivered reset and leave the box a half-open connection.
    fn abort_slot(&mut self, idx: usize) {
        self.host
            .sockets
            .get_mut::<tcp::Socket>(self.slots[idx].handle)
            .abort();
        self.slots[idx].flow = Flow::Resetting;
    }

    /// Return a finished slot to the pool with a fresh listening socket.
    fn retire_slot(&mut self, idx: usize) {
        self.refresh_slot(idx);
    }

    fn refresh_slot(&mut self, idx: usize) {
        let handle = self.slots[idx].handle;
        self.host.sockets.remove(handle);
        if let Some(twin) = self.slots[idx].twin {
            self.host.sockets.remove(twin);
        }
        self.slots[idx] = self.listening_slot();
    }
}

impl Drop for BepStack {
    /// Every count the audit still holds unsaid is said now, because nothing after the stack
    /// exists to carry one.
    fn drop(&mut self) {
        for line in self.refusals.flush_pending() {
            tracing::warn!("{line}");
        }
    }
}

/// The sender claim one inbound ARP frame makes: the address it speaks from and the MAC it wears.
/// smoltcp writes this pair into the neighbour cache from any ARP aimed at the leg, so a claim that
/// does not hold is dropped in the pre-screen.
struct ArpClaim {
    /// The address the ARP speaks from — claimed, not yet believed.
    addr: Ipv4Addr,
    /// The MAC the ARP says it wears — the claim's other half.
    mac: EthernetAddress,
}

impl ArpClaim {
    /// Recognize an inbound ARP request or reply, whatever it is aimed at. `None` for any other
    /// frame, which the caller rules on in its own arms.
    fn parse(frame: &[u8]) -> Option<Self> {
        let eth = EthernetFrame::new_checked(frame).ok()?;
        if eth.ethertype() != EthernetProtocol::Arp {
            return None;
        }
        let packet = ArpPacket::new_checked(eth.payload()).ok()?;
        match ArpRepr::parse(&packet).ok()? {
            ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Request | ArpOperation::Reply,
                source_hardware_addr: mac,
                source_protocol_addr: addr,
                ..
            } => Some(Self { addr, mac }),
            _ => None,
        }
    }

    /// Whether the claim holds: the pair is one the pre-screen pinned, or the MAC is the address's
    /// switch-derived one. A box's first ARP precedes any pin and must pass on that MAC for the box
    /// to connect. A claim wearing another box's MAC holds neither way.
    fn holds(&self, answers: &NeighbourAnswers) -> bool {
        answers.pinned_mac(self.addr) == Some(self.mac)
            || self.mac == EthernetAddress(MacAddr::for_switch_ip(self.addr).0)
    }
}

/// One inbound SYN the pool rules on before the interface sees it. Anything else passes through
/// untouched.
struct ScreenedSyn {
    /// The source the connection claims, the box's own switch address.
    source: Ipv4Addr,
    /// The source port, half of the endpoint a retransmit repeats.
    source_port: u16,
    /// The frame's Ethernet source MAC: the admission check holds it to the address's
    /// switch-derived MAC, the pin records it, and the refusal answers it.
    mac: EthernetAddress,
    /// The pool port the connection is for.
    port: u16,
}

impl ScreenedSyn {
    /// Recognize a TCP segment to [`PROXY_PORT`] or [`PROXY_TLS_PORT`] at `leg_ip` that opens a
    /// connection (SYN set, no ACK) and whose checksum verifies. `None` for everything else.
    fn parse(frame: &[u8], leg_ip: Ipv4Address) -> Option<Self> {
        let eth = EthernetFrame::new_checked(frame).ok()?;
        let mac = eth.src_addr();
        if eth.ethertype() != EthernetProtocol::Ipv4 {
            return None;
        }
        let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
        if ip.next_header() != IpProtocol::Tcp || ip.dst_addr() != leg_ip {
            return None;
        }
        let source = ip.src_addr();
        let destination = ip.dst_addr();
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        let repr = TcpRepr::parse(
            &tcp,
            &IpAddress::Ipv4(source),
            &IpAddress::Ipv4(destination),
            &ChecksumCapabilities::default(),
        )
        .ok()?;
        if repr.control != TcpControl::Syn
            || repr.ack_number.is_some()
            || !POOL_PORTS.contains(&repr.dst_port)
        {
            return None;
        }
        Some(Self {
            source,
            source_port: repr.src_port,
            mac,
            port: repr.dst_port,
        })
    }

    /// Build the reset that answers this SYN with the shared builder
    /// ([`refusal::refused_tcp_reset_from`]). It is addressed to the MAC the SYN came from and
    /// written from `leg_mac`, the leg's own MAC. The frame's Ethernet destination is not used,
    /// because it is the broadcast MAC when the SYN was broadcast, and a reset claiming that MAC
    /// would not be forwarded. `None` if the frame cannot be classified.
    fn refused_reset(&self, leg_mac: [u8; 6], frame: &[u8]) -> Option<Vec<u8>> {
        let segment = refusal::classify(frame)?;
        refusal::refused_tcp_reset_from(leg_mac, frame, &segment)
    }
}

/// Move one live flow's bytes for one turn: the box's bytes out of the socket into the flow's
/// channel while it has room, the acceptor's bytes the other way while the socket's transmit buffer
/// has room.
///
/// Full on either side means stop, not spin: the data stays where it is and the window behind it
/// closes on the sender. A closed channel half ends the other: the box's FIN drops the sender, so
/// the acceptor gets EOF, and the acceptor's EOF half-closes the box.
fn move_live_bytes(socket: &mut tcp::Socket, pipes: &mut FlowPipes) {
    if let Some(to_proxy) = pipes.to_proxy.as_mut() {
        let mut drop_sender = false;
        let mut brake = false;
        while !brake && socket.can_recv() {
            // Reserve the channel's slot before taking the bytes off the socket. `recv_slice` frees
            // receive buffer, which is the TCP window the box sees, so taking bytes with nowhere to
            // put them would reopen the window and drop them.
            let permit = match to_proxy.try_reserve() {
                Ok(permit) => permit,
                // The channel is full: leave the bytes in the socket's
                // buffer, where they hold the box's window shut.
                Err(TrySendError::Full(())) => break,
                // The acceptor's connection is gone: nothing more the box
                // sends can be delivered.
                Err(TrySendError::Closed(())) => {
                    drop_sender = true;
                    break;
                }
            };
            let mut chunk = [0u8; FLOW_CHUNK_LEN];
            match socket.recv_slice(&mut chunk) {
                Ok(0) | Err(_) => brake = true,
                Ok(n) => {
                    // The slot is held: the send cannot fail.
                    permit.send(chunk[..n].to_vec());
                }
            }
        }
        if drop_sender {
            pipes.to_proxy = None;
        }
    }
    // The box closed its half (its FIN answered, nothing left to receive):
    // the acceptor gets its EOF.
    if pipes.to_proxy.is_some() && socket.state() == tcp::State::CloseWait && !socket.can_recv() {
        pipes.to_proxy = None;
    }
    while !pipes.backlog.is_empty() && socket.can_send() {
        match socket.send_slice(&pipes.backlog) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                pipes.backlog.drain(..n);
            }
        }
    }
    if !pipes.backlog.is_empty() {
        // The box's transmit window is full: leave the channel be until the
        // window opens.
        return;
    }
    if let Some(from_proxy) = pipes.from_proxy.as_mut() {
        let mut half_close = false;
        while socket.can_send() {
            match from_proxy.try_recv() {
                Ok(chunk) => {
                    let n = socket.send_slice(&chunk).unwrap_or(0);
                    if n < chunk.len() {
                        pipes.backlog.extend_from_slice(&chunk[n..]);
                        break;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    half_close = true;
                    break;
                }
            }
        }
        if half_close {
            socket.close();
            pipes.from_proxy = None;
        }
    }
}

/// Dial the acceptor for one flow and start its two pumps. The dial carries the per-boot token and
/// then the header ahead of any flow byte. A connect or head-write failure is the caller's abort.
async fn dial_acceptor(
    wire: &BepWire,
    box_id: BoxId,
    remote: IpEndpoint,
    local: IpEndpoint,
    notify: Arc<Notify>,
) -> io::Result<FlowEnds> {
    let mut stream = UnixStream::connect(wire.proxy_sock()).await?;
    let mut head = Vec::with_capacity(TOKEN_LEN + DELIVERY_HEADER_LEN);
    head.extend_from_slice(&wire.token);
    DeliveryHeader::for_flow(box_id, remote, local).emit_into(&mut head);
    stream.write_all(&head).await?;
    let (read_half, write_half) = stream.into_split();
    let (to_proxy, to_proxy_rx) = channel::<Vec<u8>>(FLOW_CHANNEL_CAP);
    let (from_proxy_tx, from_proxy) = channel::<Vec<u8>>(FLOW_CHANNEL_CAP);
    tokio::spawn(pump_to_acceptor(
        to_proxy_rx,
        write_half,
        Arc::clone(&notify),
    ));
    tokio::spawn(pump_from_acceptor(read_half, from_proxy_tx, notify));
    Ok(FlowEnds {
        to_proxy,
        from_proxy,
    })
}

/// Move the box's bytes to the acceptor, waking the stack after every write. The channel closing is
/// the box's half-close, and the acceptor gets EOF. A write failure ends the pump, and the stack
/// learns the acceptor's half is gone when its channel send fails. The wake matters because the
/// stack stops moving a flow's bytes while the channel is full, and only a poll it is woken into
/// reopens the box's window. Without it the drained channel waits out the `POLL_DELAY` tick.
async fn pump_to_acceptor(
    mut from_stack: Receiver<Vec<u8>>,
    mut stream: tokio::net::unix::OwnedWriteHalf,
    notify: Arc<Notify>,
) {
    while let Some(chunk) = from_stack.recv().await {
        if chunk.is_empty() {
            continue;
        }
        if stream.write_all(&chunk).await.is_err() || stream.flush().await.is_err() {
            return;
        }
        notify.notify_one();
    }
    let _ = stream.shutdown().await;
}

/// Move the acceptor's bytes to the stack, waking it after every chunk. EOF or error ends the pump,
/// and dropping the sender tells the stack the acceptor's half is done. The channel is bounded, so
/// a slow stack brakes the acceptor's writes.
async fn pump_from_acceptor(
    mut stream: tokio::net::unix::OwnedReadHalf,
    to_stack: Sender<Vec<u8>>,
    notify: Arc<Notify>,
) {
    let mut buf = vec![0u8; FLOW_CHUNK_LEN];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if to_stack.send(buf[..n].to_vec()).await.is_err() {
                    return;
                }
                notify.notify_one();
            }
        }
    }
}

/// One warn per interval per class, carrying how many events it swallowed. The interval runs on the
/// stack's own clock, which the peer advances from the wall clock and the tests step by hand.
#[derive(Debug, Default)]
struct WarnThrottle {
    next: Option<Instant>,
    suppressed: u64,
}

impl WarnThrottle {
    /// Record one event at the stack's `now`: `emit` runs with the number of
    /// events swallowed since the last line, at most once per
    /// [`WARN_INTERVAL`] on the stack's clock.
    fn hit(&mut self, now: Instant, emit: impl FnOnce(u64)) {
        match self.next {
            Some(next) if now < next => self.suppressed += 1,
            _ => {
                emit(self.suppressed);
                self.suppressed = 0;
                self.next = Some(now + WARN_INTERVAL);
            }
        }
    }
}

/// A running Box Egress Proxy host peer. It owns the switch socket connection, the [`BepDevice`],
/// and the dedicated runtime everything runs on. Dropping the handle stops the poll loop, and the
/// runtime drops with it.
#[derive(Debug)]
#[must_use = "dropping BepPeer stops the host-side proxy stack"]
pub struct BepPeer {
    /// The peer's runtime thread. It runs a blocking task, which `abort`
    /// cannot stop, so the loop watches `stop` and returns when the sender
    /// drops.
    poll_task: tokio::task::JoinHandle<()>,
    /// Dropped by `Drop`: the poll loop exits when this closes. Without it the runtime that spawned
    /// the peer waits forever for the blocking task at shutdown.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for BepPeer {
    fn drop(&mut self) {
        drop(self.stop.take());
        self.poll_task.abort();
    }
}

impl BepPeer {
    /// Stops the peer and waits, bounded, for its runtime thread to finish. A clean VM stop calls
    /// this before it stops the switch, so the reader pump is gone when the switch socket closes
    /// and the "switch socket closed" WARN means a lane lost mid-life.
    pub async fn shutdown(mut self) {
        drop(self.stop.take());
        if let Ok(Err(err)) =
            tokio::time::timeout(std::time::Duration::from_secs(1), &mut self.poll_task).await
        {
            tracing::warn!(%err, "BEP poll task ended with a join error");
        }
        // Drop does the rest: a thread that did not finish in time is left to the abort.
    }
}

impl BepPeer {
    /// Start a peer for `subnet.box_egress_proxy_address()` on the switch socket at `switch_sock`,
    /// delivering the connections its pool accepts to the acceptor `wire` names, partitioned by the
    /// rows `boxes` holds.
    ///
    /// The peer dials the switch, upgrades the connection with the HyperKit `/connect` request, and
    /// runs on one dedicated current-thread runtime started inside a blocking task, so the
    /// non-`Send` stack can live across awaits. The poll loop runs whenever anything wakes it and at
    /// least every [`POLL_DELAY`].
    ///
    /// Must be called inside a tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the switch socket cannot be connected to.
    pub async fn spawn(
        switch_sock: &Path,
        subnet: SwitchSubnet,
        wire: BepWire,
        boxes: Arc<dyn BepBoxSource>,
    ) -> io::Result<Self> {
        let proxy_ip = subnet.box_egress_proxy_address();
        let proxy_mac = MacAddr::for_switch_ip(proxy_ip);

        let mut stream = UnixStream::connect(switch_sock).await?;
        stream.write_all(CONNECT_REQUEST).await?;
        stream.flush().await?;

        tracing::info!(
            switch_socket = %switch_sock.display(),
            proxy_ip = %proxy_ip,
            proxy_mac = %proxy_mac,
            acceptor = %wire.proxy_sock().display(),
            per_source_cap = wire.per_source_cap(),
            "box egress proxy peer attached"
        );

        // The socket is split so the reader and writer can run independently;
        // the stack poll task cannot own the `UnixStream` because the smoltcp
        // `Interface` is not `Send`.
        let (read_half, write_half) = stream.into_split();

        // The reader and writer tasks are `Send`. The `BepStack` built around the device lives in
        // the local poll task.
        let (device, ends) = BepDevice::pair();

        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        // The peer's thread logs to the subscriber its spawner logs to.
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        let poll_task = tokio::task::spawn_blocking(move || {
            let _dispatch = tracing::dispatcher::set_default(&dispatch);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("current-thread runtime for BepStack");
            rt.block_on(async move {
                let mut stack = BepStack::new(device, subnet, wire, boxes);
                let notify = stack.waker();
                stack.poll(Instant::from_millis(0));

                // The frame pumps run on this runtime with the stack, so the runtime's drop stops
                // them all together.
                let inbound_tx = ends.inbound;
                let reader_notify = Arc::clone(&notify);
                tokio::spawn(async move {
                    let mut read_half = read_half;
                    let mut len_buf = [0u8; 2];
                    loop {
                        // The prefix may arrive one byte at a time on a healthy stream, which
                        // `read_exact` waits out. Nothing restarts the peer after a return here.
                        match read_half.read_exact(&mut len_buf).await {
                            Ok(_) => {}
                            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                                tracing::warn!(
                                    reason = "eof",
                                    "box egress proxy peer: switch socket closed; reader pump stopped"
                                );
                                return;
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "box egress proxy peer: switch socket read failed");
                                return;
                            }
                        }
                        let len = u16::from_le_bytes(len_buf) as usize;
                        if len == 0 || len > usize::from(DEFAULT_MTU) + 14 + 4 {
                            tracing::warn!(
                                len,
                                "box egress proxy peer: frame length outside 1..=MTU+18; reader pump stopped"
                            );
                            return;
                        }
                        let mut frame = vec![0u8; len];
                        if let Err(e) = read_half.read_exact(&mut frame).await {
                            tracing::warn!(
                                error = %e,
                                len,
                                "box egress proxy peer: frame body read failed; reader pump stopped"
                            );
                            return;
                        }
                        if inbound_tx.send(frame).is_err() {
                            // The poll task is gone.
                            return;
                        }
                        reader_notify.notify_one();
                    }
                });

                let mut outbound_rx = ends.outbound;
                let writer_notify = Arc::clone(&notify);
                tokio::spawn(async move {
                    let mut stream = write_half;
                    while let Some(frame) = outbound_rx.recv().await {
                        let len = frame.len() as u16;
                        if len == 0 {
                            continue;
                        }
                        let mut buf = Vec::with_capacity(2 + frame.len());
                        buf.extend_from_slice(&len.to_le_bytes());
                        buf.extend_from_slice(&frame);
                        if stream.write_all(&buf).await.is_err() {
                            return;
                        }
                        if stream.flush().await.is_err() {
                            return;
                        }
                        writer_notify.notify_one();
                    }
                });

                let start = tokio::time::Instant::now();
                let mut interval = tokio::time::interval(POLL_DELAY);
                loop {
                    tokio::select! {
                        _ = notify.notified() => {}
                        _ = interval.tick() => {}
                        // The peer was dropped: leave the loop so this runtime
                        // shuts down with every pump and flow it hosts.
                        _ = &mut stop_rx => break,
                    }
                    // `poll` is the one consumer of the inbound channel: it
                    // takes the frames the reader pump enqueued. Draining
                    // the channel here would starve it.
                    let elapsed = start.elapsed().as_millis() as i64;
                    stack.poll(Instant::from_millis(elapsed));
                    if stack.lane_closed() {
                        // The reader pump is gone and no frame will ever
                        // arrive: the interface has nothing left to serve.
                        return;
                    }
                }
            });
        });

        Ok(Self {
            poll_task,
            stop: Some(stop_tx),
        })
    }
}

/// Test scaffolding for the leg: a box-side smoltcp client and a channel-wired lane that drives it
/// against a [`BepStack`] turn by turn. Enabled by the `test-util` cargo feature, and by `cfg(test)`
/// for this crate's own tests.
#[cfg(any(test, feature = "test-util"))]
pub mod test_util {
    use super::*;
    use smoltcp::wire::{ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol};

    /// The TCP state of a [`TestBox`]'s flow, re-exported so another crate's tests can name it.
    pub use smoltcp::socket::tcp::State;

    /// The first source port a [`TestBox`] connects from. Each further flow's port is one higher,
    /// so an acceptor can pick one flow by the endpoint it presented.
    pub const FIRST_CLIENT_PORT: u16 = 40_000;

    /// One box-side stack: a [`BepHost`] holding the box's lease on the plan, speaking raw frames
    /// through its device's channel ends.
    pub struct TestBox {
        host: BepHost,
        flows: Vec<SocketHandle>,
    }

    impl TestBox {
        /// A box at `ip` on `subnet`, with the channel ends its frames move through.
        #[must_use]
        pub fn new(subnet: SwitchSubnet, ip: Ipv4Addr) -> (Self, BepDeviceEnds) {
            let (device, ends) = BepDevice::pair();
            (
                Self {
                    host: BepHost::new(device, subnet, ip),
                    flows: Vec::new(),
                },
                ends,
            )
        }

        /// Step the box's stack at `now`.
        pub fn poll(&mut self, now: Instant) {
            self.host.poll(now);
        }

        /// Queue an ARP request for `target`, which leaves on the next [`poll`](Self::poll).
        pub fn arp_for(&mut self, target: Ipv4Addr) {
            let ip = self.host.ip();
            let mac = self.host.mac();
            let repr = ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Request,
                source_hardware_addr: mac,
                source_protocol_addr: ip,
                target_hardware_addr: EthernetAddress::default(),
                target_protocol_addr: target,
            };
            let len = EthernetFrame::<&[u8]>::buffer_len(repr.buffer_len());
            let mut buf = vec![0u8; len];
            let mut frame = EthernetFrame::new_unchecked(&mut buf);
            frame.set_dst_addr(EthernetAddress::BROADCAST);
            frame.set_src_addr(mac);
            frame.set_ethertype(EthernetProtocol::Arp);
            let mut packet = ArpPacket::new_unchecked(frame.payload_mut());
            repr.emit(&mut packet);
            self.host.device.enqueue(buf);
        }

        /// Open a connection to `dst:dst_port` and return the flow's index. The SYN leaves on the
        /// next [`poll`](Self::poll) once the box has the neighbour, so ARP first.
        pub fn connect(&mut self, dst: Ipv4Addr, dst_port: u16) -> usize {
            let flow = self.flows.len();
            let local_port =
                FIRST_CLIENT_PORT + u16::try_from(flow).expect("a test opens few flows");
            let remote = IpEndpoint {
                addr: IpAddress::Ipv4(dst),
                port: dst_port,
            };
            let local = IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(self.host.ip())),
                port: local_port,
            };
            let mut socket = tcp::Socket::new(
                SocketBuffer::new(vec![0u8; POOL_BUFFER_LEN]),
                SocketBuffer::new(vec![0u8; POOL_BUFFER_LEN]),
            );
            socket
                .connect(self.host.iface.context(), remote, local)
                .expect("a well-formed remote and local endpoint");
            self.flows.push(self.host.sockets.add(socket));
            flow
        }

        /// The flow's TCP state: `Established` once the handshake completes,
        /// `Closed` after a reset or once the connection fully ends,
        /// `CloseWait` after the peer's FIN.
        #[must_use]
        pub fn flow_state(&self, flow: usize) -> tcp::State {
            self.flows
                .get(flow)
                .map(|handle| self.host.sockets.get::<tcp::Socket>(*handle).state())
                .unwrap_or(tcp::State::Closed)
        }

        /// Send `bytes` on the flow, returning how many the socket's transmit buffer took: zero
        /// when it is full or the flow is closed.
        pub fn send(&mut self, flow: usize, bytes: &[u8]) -> usize {
            let Some(handle) = self.flows.get(flow) else {
                return 0;
            };
            let socket = self.host.sockets.get_mut::<tcp::Socket>(*handle);
            socket.send_slice(bytes).unwrap_or(0)
        }

        /// Read whatever the flow has received into `buf`, returning how
        /// many bytes moved. Zero is an empty buffer, not necessarily an
        /// end: [`flow_state`](Self::flow_state) says which.
        pub fn recv(&mut self, flow: usize, buf: &mut [u8]) -> usize {
            let Some(handle) = self.flows.get(flow) else {
                return 0;
            };
            let socket = self.host.sockets.get_mut::<tcp::Socket>(*handle);
            socket.recv_slice(buf).unwrap_or(0)
        }

        /// Finish sending on the flow: a FIN leaves on the next [`poll`](Self::poll). The box keeps
        /// listening for the answer.
        pub fn close(&mut self, flow: usize) {
            let Some(handle) = self.flows.get(flow) else {
                return;
            };
            self.host.sockets.get_mut::<tcp::Socket>(*handle).close();
        }
    }

    /// The leg's stack wired to [`TestBox`]es over channels, driven turn by turn. Each
    /// [`step`](Self::step) advances stack time 10 ms: enough for every handshake round, never
    /// enough for a retransmit timer to fire. The lane fans every frame out to every box, and each
    /// box's interface drops frames not addressed to it.
    pub struct TestLane {
        stack: BepStack,
        /// Frames into the stack, fed by every box.
        stack_in: UnboundedSender<Vec<u8>>,
        /// Frames out of the stack, fanned to every box.
        stack_out: UnboundedReceiver<Vec<u8>>,
        /// Every frame the stack has sent onto the lane, in order.
        stack_out_log: Vec<Vec<u8>>,
        boxes: Vec<TestBox>,
        /// Frames into each box.
        box_in: Vec<UnboundedSender<Vec<u8>>>,
        /// Frames out of each box.
        box_out: Vec<UnboundedReceiver<Vec<u8>>>,
        subnet: SwitchSubnet,
        clock_millis: i64,
    }

    impl TestLane {
        /// The lane for `subnet`, delivering through `wire`, partitioned by `boxes`. No box rides it
        /// until [`add_box`](Self::add_box).
        ///
        /// Must be built inside a tokio runtime context, because the delivery tasks spawn when the
        /// lane's turns run.
        #[must_use]
        pub fn new(subnet: SwitchSubnet, wire: BepWire, boxes: Arc<dyn BepBoxSource>) -> Self {
            let (device, ends) = BepDevice::pair();
            Self {
                stack: BepStack::new(device, subnet, wire, boxes),
                stack_in: ends.inbound,
                stack_out: ends.outbound,
                stack_out_log: Vec::new(),
                boxes: Vec::new(),
                box_in: Vec::new(),
                box_out: Vec::new(),
                subnet,
                clock_millis: 0,
            }
        }

        /// Add a box at `ip`, connected to the lane.
        pub fn add_box(&mut self, ip: Ipv4Addr) {
            let (b, ends) = TestBox::new(self.subnet, ip);
            self.boxes.push(b);
            self.box_in.push(ends.inbound);
            self.box_out.push(ends.outbound);
        }

        /// The boxes riding the lane.
        #[must_use]
        pub fn boxes(&self) -> &[TestBox] {
            &self.boxes
        }

        /// The boxes riding the lane, mutably.
        pub fn boxes_mut(&mut self) -> &mut [TestBox] {
            &mut self.boxes
        }

        /// The pool's socket count: the registered boxes' shares.
        #[must_use]
        pub fn pool_len(&self) -> usize {
            self.stack.pool_len()
        }

        /// The pin `addr` carries, when the pre-screen has admitted a connection from it: the MAC
        /// its SYN came from. `None` once its row withdraws.
        #[must_use]
        pub fn pinned_mac(&self, addr: Ipv4Addr) -> Option<EthernetAddress> {
            self.stack.answers.pinned_mac(addr)
        }

        /// The instant the next [`turn`](Self::turn) polls the stack at, so a test can poll a box
        /// between turns on the lane's clock.
        #[must_use]
        pub fn now(&self) -> Instant {
            Instant::from_millis(self.clock_millis)
        }

        /// Every frame the stack has sent onto the lane, in order.
        #[must_use]
        pub fn stack_outbound(&self) -> &[Vec<u8>] {
            &self.stack_out_log
        }

        /// Feed the leg a frame as if a box on the lane had sent it, for shapes no box's own stack
        /// would write. The next [`turn`](Self::turn)'s pre-screen rules on it like a box's frames.
        pub fn inject_frame(&mut self, frame: Vec<u8>) {
            let _ = self.stack_in.send(frame);
        }

        /// One turn: the boxes' queued frames to the stack, one stack poll, its answers fanned to
        /// the boxes, each box polled once.
        pub fn turn(&mut self) {
            self.turn_by(10);
        }

        /// One turn whose stack clock advances `millis`, for expiries a ten-millisecond step cannot
        /// reach, such as the neighbour cache's 60 s. The boxes ride the same jump.
        pub fn turn_by(&mut self, millis: i64) {
            for out in &mut self.box_out {
                while let Ok(frame) = out.try_recv() {
                    let _ = self.stack_in.send(frame);
                }
            }
            self.stack.poll(Instant::from_millis(self.clock_millis));
            self.clock_millis += millis;
            while let Ok(frame) = self.stack_out.try_recv() {
                self.stack_out_log.push(frame.clone());
                for b_in in &self.box_in {
                    let _ = b_in.send(frame.clone());
                }
            }
            for b in &mut self.boxes {
                b.poll(Instant::from_millis(self.clock_millis));
            }
        }

        /// One turn, plus the yield the stack's delivery tasks need to run a dial, a pump or an
        /// answer.
        pub async fn step(&mut self) {
            self.turn();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    // A test that creates a temp dir or binds a socket is `#[cfg_attr(miri, ignore)]`, because
    // Miri's isolation has no `mkdir` and refuses socket calls. In-memory tests stay ungated.
    use super::*;
    use smoltcp::socket::tcp::State;
    use smoltcp::wire::{
        ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol, Icmpv4Packet,
        IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket,
        UdpRepr,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc as StdArc, Mutex as StdMutex};

    /// Records the message of each WARN-or-higher event. `tracing-subscriber` is not a dependency
    /// behind `stack-peer`.
    #[derive(Clone, Default)]
    struct WarnLog(StdArc<StdMutex<Vec<String>>>);

    struct MessageField<'a>(&'a mut String);

    impl tracing::field::Visit for MessageField<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
            if field.name() == "message" {
                use std::fmt::Write as _;
                let _ = write!(self.0, "{value:?}");
            }
        }
    }

    impl WarnLog {
        fn lines(&self) -> Vec<String> {
            self.0.lock().expect("the test owns the log").clone()
        }
    }

    impl tracing::Subscriber for WarnLog {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::WARN
        }

        fn event(&self, event: &tracing::Event<'_>) {
            let mut line = String::new();
            event.record(&mut MessageField(&mut line));
            self.0.lock().expect("the test owns the log").push(line);
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Captures the WARN lines emitted on this thread while the guard lives. The lane runs the
    /// stack on the test's thread, so the thread-local subscriber sees the audit.
    fn capture_warn_lines() -> (WarnLog, tracing::subscriber::DefaultGuard) {
        let log = WarnLog::default();
        let guard = tracing::subscriber::set_default(log.clone());
        (log, guard)
    }

    /// The audit line written out independently of the emitter, so a change to the emitter's format
    /// fails the tests.
    fn shared_line(
        class: refusal::Class,
        address: Ipv4Addr,
        port: u16,
        source: Ipv4Addr,
        refusals: u32,
    ) -> String {
        format!(
            "rule_matched=\"{rule}\" address={address} port={port} reason=\"{reason}\" \
             source={source} refusals={refusals}",
            rule = class.rule,
            reason = class.reason,
        )
    }

    fn arp_request(
        sender_mac: EthernetAddress,
        sender_ip: Ipv4Addr,
        target_ip: Ipv4Addr,
    ) -> Vec<u8> {
        let repr = ArpRepr::EthernetIpv4 {
            operation: ArpOperation::Request,
            source_hardware_addr: sender_mac,
            source_protocol_addr: sender_ip,
            target_hardware_addr: EthernetAddress::default(),
            target_protocol_addr: target_ip,
        };
        let mut buf = vec![0u8; EthernetFrame::<&[u8]>::buffer_len(repr.buffer_len())];
        let mut frame = EthernetFrame::new_unchecked(&mut buf);
        frame.set_dst_addr(EthernetAddress::BROADCAST);
        frame.set_src_addr(sender_mac);
        frame.set_ethertype(EthernetProtocol::Arp);
        let mut packet = ArpPacket::new_unchecked(frame.payload_mut());
        repr.emit(&mut packet);
        buf
    }

    fn ip_frame(
        src_mac: EthernetAddress,
        dst_mac: EthernetAddress,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        protocol: IpProtocol,
        payload: &[u8],
    ) -> Vec<u8> {
        let ip_repr = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: protocol,
            payload_len: payload.len(),
            hop_limit: 64,
        };
        let mut buf =
            vec![0u8; EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + payload.len())];
        let mut frame = EthernetFrame::new_unchecked(&mut buf);
        frame.set_dst_addr(dst_mac);
        frame.set_src_addr(src_mac);
        frame.set_ethertype(EthernetProtocol::Ipv4);
        let mut ip_packet = Ipv4Packet::new_unchecked(frame.payload_mut());
        ip_repr.emit(&mut ip_packet, &ChecksumCapabilities::ignored());
        // Fill IP header checksum explicitly since ignored caps skipped it.
        ip_packet.fill_checksum();
        ip_packet.payload_mut().copy_from_slice(payload);
        buf
    }

    fn tcp_syn(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        tcp_syn_from(
            EthernetAddress(MacAddr::for_switch_ip(src_ip).0),
            src_ip,
            dst_ip,
            src_port,
            dst_port,
        )
    }

    fn tcp_syn_from(
        src_mac: EthernetAddress,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let dst_mac = EthernetAddress(MacAddr::for_switch_ip(dst_ip).0);
        let repr = TcpRepr {
            src_port,
            dst_port,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(1_000_000),
            ack_number: None,
            window_len: 1024,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let mut tcp_buf = vec![0u8; repr.buffer_len()];
        let mut tcp = TcpPacket::new_unchecked(&mut tcp_buf);
        repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &ChecksumCapabilities::default(),
        );
        ip_frame(src_mac, dst_mac, src_ip, dst_ip, IpProtocol::Tcp, &tcp_buf)
    }

    fn tcp_rst(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        with_ack: bool,
    ) -> Vec<u8> {
        let src_mac = EthernetAddress(MacAddr::for_switch_ip(src_ip).0);
        let dst_mac = EthernetAddress(MacAddr::for_switch_ip(dst_ip).0);
        let repr = TcpRepr {
            src_port,
            dst_port,
            control: TcpControl::Rst,
            seq_number: TcpSeqNumber(1_000_000),
            ack_number: with_ack.then_some(TcpSeqNumber(2_000_000)),
            window_len: 0,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let mut tcp_buf = vec![0u8; repr.buffer_len()];
        let mut tcp = TcpPacket::new_unchecked(&mut tcp_buf);
        repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &ChecksumCapabilities::default(),
        );
        ip_frame(src_mac, dst_mac, src_ip, dst_ip, IpProtocol::Tcp, &tcp_buf)
    }

    fn udp_datagram(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let src_mac = EthernetAddress(MacAddr::for_switch_ip(src_ip).0);
        let dst_mac = EthernetAddress(MacAddr::for_switch_ip(dst_ip).0);
        let repr = UdpRepr { src_port, dst_port };
        let mut udp_buf = vec![0u8; 8 + payload.len()];
        let mut udp = UdpPacket::new_unchecked(&mut udp_buf);
        repr.emit(
            &mut udp,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            payload.len(),
            |buf| buf.copy_from_slice(payload),
            &ChecksumCapabilities::default(),
        );
        ip_frame(src_mac, dst_mac, src_ip, dst_ip, IpProtocol::Udp, &udp_buf)
    }

    fn expect_one_arp_reply(
        ends: &mut BepDeviceEnds,
        host_mac: EthernetAddress,
        host_ip: Ipv4Addr,
        peer_mac: EthernetAddress,
        peer_ip: Ipv4Addr,
    ) {
        let reply = ends.outbound.try_recv().expect("expected an ARP reply");
        let frame = EthernetFrame::new_checked(&reply).expect("reply is ethernet");
        assert_eq!(frame.dst_addr(), peer_mac);
        assert_eq!(frame.src_addr(), host_mac);
        assert_eq!(frame.ethertype(), EthernetProtocol::Arp);
        let arp = ArpPacket::new_checked(frame.payload()).unwrap();
        assert_eq!(
            ArpRepr::parse(&arp).unwrap(),
            ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: host_mac,
                source_protocol_addr: host_ip,
                target_hardware_addr: peer_mac,
                target_protocol_addr: peer_ip,
            }
        );
    }

    /// Also teaches the stack the neighbour it answers through: smoltcp fills its neighbour cache
    /// from any ARP packet aimed at it, requests included.
    fn arp_exchange(
        host: &mut BepHost,
        ends: &mut BepDeviceEnds,
        peer_ip: Ipv4Addr,
        host_ip: Ipv4Addr,
    ) {
        let peer_mac = EthernetAddress(MacAddr::for_switch_ip(peer_ip).0);
        ends.inbound
            .send(arp_request(peer_mac, peer_ip, host_ip))
            .expect("send the ARP request into the device");
        host.poll(Instant::from_millis(0));
        expect_one_arp_reply(ends, host.mac(), host_ip, peer_mac, peer_ip);
    }

    #[test]
    fn proxy_address_answers_arp_from_the_host_stack() {
        let subnet = SwitchSubnet::default();
        let ip = subnet.box_egress_proxy_address();
        let (device, mut ends) = BepDevice::pair();
        let mut host = BepHost::new(device, subnet, ip);

        let peer_ip = Ipv4Addr::from(subnet.first_ptask());
        let peer_mac = EthernetAddress(MacAddr::for_switch_ip(peer_ip).0);
        ends.inbound
            .send(arp_request(peer_mac, peer_ip, ip))
            .expect("send the ARP request into the device");
        host.poll(Instant::from_millis(0));

        expect_one_arp_reply(&mut ends, host.mac(), ip, peer_mac, peer_ip);
        assert!(matches!(
            ends.outbound.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn host_stack_answers_arp_for_its_address() {
        let subnet = SwitchSubnet::default();
        let ip = subnet.gateway();
        let (device, mut ends) = BepDevice::pair();
        let mut host = BepHost::new(device, subnet, ip);

        let peer_ip = Ipv4Addr::from(subnet.first_ptask());
        let peer_mac = EthernetAddress(MacAddr::for_switch_ip(peer_ip).0);
        ends.inbound
            .send(arp_request(peer_mac, peer_ip, ip))
            .expect("send the ARP request into the device");
        host.poll(Instant::from_millis(0));

        expect_one_arp_reply(&mut ends, host.mac(), ip, peer_mac, peer_ip);
    }

    #[test]
    fn tcp_to_unlistened_proxy_port_is_reset() {
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let (device, mut ends) = BepDevice::pair();
        let mut host = BepHost::new(device, subnet, proxy_ip);

        let peer_ip = Ipv4Addr::from(subnet.first_ptask());
        arp_exchange(&mut host, &mut ends, peer_ip, proxy_ip);

        ends.inbound
            .send(tcp_syn(peer_ip, proxy_ip, 1234, 443))
            .expect("send TCP SYN");
        host.poll(Instant::from_millis(0));

        let reply = ends.outbound.try_recv().expect("expected a TCP reset");
        let frame = EthernetFrame::new_checked(&reply).unwrap();
        assert_eq!(frame.src_addr(), host.mac());
        let ip = Ipv4Packet::new_checked(frame.payload()).unwrap();
        assert_eq!(ip.src_addr(), proxy_ip);
        assert_eq!(ip.dst_addr(), peer_ip);
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.rst());
        assert_eq!(tcp.dst_port(), 1234);
        assert_eq!(tcp.src_port(), 443);
    }

    /// RFC 9293 section 3.5.2: a segment carrying RST is never answered with
    /// a reset, with or without ACK alongside it.
    #[test]
    fn incoming_rst_gets_no_reply() {
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let (device, mut ends) = BepDevice::pair();
        let mut host = BepHost::new(device, subnet, proxy_ip);

        let peer_ip = Ipv4Addr::from(subnet.first_ptask());
        for with_ack in [false, true] {
            ends.inbound
                .send(tcp_rst(peer_ip, proxy_ip, 1234, 443, with_ack))
                .expect("send TCP RST");
            host.poll(Instant::from_millis(0));
            assert!(
                matches!(
                    ends.outbound.try_recv(),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty)
                ),
                "a RST (ack={with_ack}) must not be answered"
            );
        }
    }

    #[test]
    fn udp_to_proxy_address_gets_port_unreachable() {
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let (device, mut ends) = BepDevice::pair();
        let mut host = BepHost::new(device, subnet, proxy_ip);

        let peer_ip = Ipv4Addr::from(subnet.first_ptask());
        arp_exchange(&mut host, &mut ends, peer_ip, proxy_ip);

        ends.inbound
            .send(udp_datagram(peer_ip, proxy_ip, 1234, 53, b"query"))
            .expect("send UDP datagram");
        host.poll(Instant::from_millis(0));

        let reply = ends.outbound.try_recv().expect("expected an ICMP reply");
        let frame = EthernetFrame::new_checked(&reply).unwrap();
        assert_eq!(frame.src_addr(), host.mac());
        let ip = Ipv4Packet::new_checked(frame.payload()).unwrap();
        assert_eq!(ip.src_addr(), proxy_ip);
        assert_eq!(ip.dst_addr(), peer_ip);
        let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        assert_eq!(
            icmp.msg_type(),
            smoltcp::wire::Icmpv4Message::DstUnreachable
        );
        assert_eq!(icmp.msg_code(), 3); // port unreachable
        assert!(icmp.verify_checksum());
        // The returned data must carry the original IP header + UDP header.
        let returned = icmp.data();
        assert!(returned.len() >= 28);
        let expected_dst = u32::from(proxy_ip).to_be_bytes();
        assert_eq!(&returned[16..20], &expected_dst);
        let expected_src_port = 1234u16.to_be_bytes();
        let expected_dst_port = 53u16.to_be_bytes();
        assert_eq!(&returned[20..22], &expected_src_port);
        assert_eq!(&returned[22..24], &expected_dst_port);
    }

    #[test]
    fn stack_peer_originates_frames_only_to_the_box_that_addressed_it() {
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let (device, mut ends) = BepDevice::pair();
        let mut host = BepHost::new(device, subnet, proxy_ip);

        let peer_a_ip = Ipv4Addr::from(subnet.first_ptask());
        let peer_a_mac = EthernetAddress(MacAddr::for_switch_ip(peer_a_ip).0);
        let peer_b_ip = Ipv4Addr::from(subnet.first_ptask() + 1);
        let peer_b_mac = EthernetAddress(MacAddr::for_switch_ip(peer_b_ip).0);

        ends.inbound
            .send(arp_request(peer_a_mac, peer_a_ip, proxy_ip))
            .unwrap();
        host.poll(Instant::from_millis(0));
        let reply = ends.outbound.try_recv().unwrap();
        let frame = EthernetFrame::new_checked(&reply).unwrap();
        assert_eq!(frame.dst_addr(), peer_a_mac);
        assert!(frame.ethertype() == EthernetProtocol::Arp);

        ends.inbound
            .send(arp_request(peer_b_mac, peer_b_ip, proxy_ip))
            .unwrap();
        host.poll(Instant::from_millis(0));
        let reply = ends.outbound.try_recv().unwrap();
        let frame = EthernetFrame::new_checked(&reply).unwrap();
        assert_eq!(frame.dst_addr(), peer_b_mac);
        assert!(frame.ethertype() == EthernetProtocol::Arp);

        ends.inbound
            .send(tcp_syn(peer_a_ip, proxy_ip, 1000, 80))
            .unwrap();
        host.poll(Instant::from_millis(0));
        let reply = ends.outbound.try_recv().unwrap();
        let frame = EthernetFrame::new_checked(&reply).unwrap();
        assert_eq!(frame.dst_addr(), peer_a_mac);
        assert!(frame.ethertype() == EthernetProtocol::Ipv4);

        ends.inbound
            .send(udp_datagram(peer_b_ip, proxy_ip, 1000, 53, b"x"))
            .unwrap();
        host.poll(Instant::from_millis(0));
        let reply = ends.outbound.try_recv().unwrap();
        let frame = EthernetFrame::new_checked(&reply).unwrap();
        assert_eq!(frame.dst_addr(), peer_b_mac);
        assert!(
            matches!(
                ends.outbound.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "no extra broadcast frames should be emitted"
        );
    }

    #[test]
    fn peer_binds_no_socket() {
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let (device, mut ends) = BepDevice::pair();
        let mut host = BepHost::new(device, subnet, proxy_ip);
        assert_eq!(host.sockets.iter().count(), 0, "no socket at build time");

        let peer_ip = Ipv4Addr::from(subnet.first_ptask());
        arp_exchange(&mut host, &mut ends, peer_ip, proxy_ip);
        ends.inbound
            .send(tcp_syn(peer_ip, proxy_ip, 1234, 443))
            .unwrap();
        ends.inbound
            .send(udp_datagram(peer_ip, proxy_ip, 1234, 53, b"query"))
            .unwrap();
        host.poll(Instant::from_millis(0));
        assert_eq!(
            host.sockets.iter().count(),
            0,
            "answering traffic binds no socket"
        );
        // The ARP reply was consumed inside `arp_exchange`.
        for expected in ["reset", "port unreachable"] {
            assert!(
                ends.outbound.try_recv().is_ok(),
                "expected the {expected} to leave"
            );
        }
        assert!(matches!(
            ends.outbound.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn stack_peer_stops_with_the_switch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("switch.sock");
        let listener = tokio::net::UnixListener::bind(&sock).expect("bind stand-in switch socket");

        // Accept the peer's connection on a separate task so `spawn` completes.
        let accept_fut = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("peer connected");
            let mut head = vec![0u8; super::CONNECT_REQUEST.len()];
            stream
                .read_exact(&mut head)
                .await
                .expect("read upgrade head");
            assert_eq!(&head, super::CONNECT_REQUEST);
            stream
        });

        let subnet = SwitchSubnet::default();
        let wire = BepWire::new(dir.path().join("proxy.sock"), [0u8; TOKEN_LEN]);
        let peer = BepPeer::spawn(&sock, subnet, wire, Arc::new(NoBoxes))
            .await
            .expect("peer spawns against a listening switch socket");

        let mut accepted = accept_fut.await.expect("acceptor task completed");

        drop(peer);

        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut buf = [0u8; 1];
        let n = accepted
            .read(&mut buf)
            .await
            .expect("read after peer drop should not error");
        assert_eq!(n, 0, "peer socket must close when the peer is dropped");
    }

    async fn stand_in_switch(sock: &Path) -> tokio::task::JoinHandle<tokio::net::UnixStream> {
        let listener = tokio::net::UnixListener::bind(sock).expect("bind stand-in switch socket");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("peer connected");
            let mut head = vec![0u8; super::CONNECT_REQUEST.len()];
            stream
                .read_exact(&mut head)
                .await
                .expect("read upgrade head");
            assert_eq!(&head, super::CONNECT_REQUEST);
            stream
        })
    }

    async fn read_framed(stream: &mut tokio::net::UnixStream) -> Vec<u8> {
        let mut len_buf = [0u8; 2];
        stream
            .read_exact(&mut len_buf)
            .await
            .expect("read the length prefix");
        let mut frame = vec![0u8; usize::from(u16::from_le_bytes(len_buf))];
        stream.read_exact(&mut frame).await.expect("read the frame");
        frame
    }

    fn socket_closed_lines(log: &WarnLog) -> usize {
        log.lines()
            .iter()
            .filter(|l| l.contains("switch socket closed"))
            .count()
    }

    /// A clean stop is quiet because the peer shuts down before the switch closes its socket. A
    /// switch that closes under a live peer warns, because that lane is lost.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_clean_shutdown_is_quiet_and_a_lost_switch_warns() {
        let (log, _guard) = capture_warn_lines();
        let dir = tempfile::tempdir().expect("tempdir");
        let peer_at = |sock: std::path::PathBuf| {
            let wire = BepWire::new(dir.path().join("proxy.sock"), [0u8; TOKEN_LEN]);
            async move {
                BepPeer::spawn(&sock, SwitchSubnet::default(), wire, Arc::new(NoBoxes))
                    .await
                    .expect("peer spawns against a listening switch socket")
            }
        };

        let sock = dir.path().join("clean.sock");
        let accept_fut = stand_in_switch(&sock).await;
        let peer = peer_at(sock).await;
        let switch = accept_fut.await.expect("acceptor task completed");
        peer.shutdown().await;
        drop(switch);
        // Several poll periods: a reader still running would have seen EOF.
        tokio::time::sleep(POLL_DELAY * 5).await;
        assert_eq!(socket_closed_lines(&log), 0, "{:?}", log.lines());

        let sock = dir.path().join("lost.sock");
        let accept_fut = stand_in_switch(&sock).await;
        let peer = peer_at(sock).await;
        let switch = accept_fut.await.expect("acceptor task completed");
        drop(switch);
        tokio::time::timeout(Duration::from_secs(5), async {
            while socket_closed_lines(&log) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no switch socket closed WARN: {:?}", log.lines()));
        assert_eq!(socket_closed_lines(&log), 1, "{:?}", log.lines());
        peer.shutdown().await;
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn idle_peer_emits_no_frames() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("switch.sock");
        let accept_fut = stand_in_switch(&sock).await;

        let peer = BepPeer::spawn(
            &sock,
            SwitchSubnet::default(),
            BepWire::new(dir.path().join("proxy.sock"), [0u8; TOKEN_LEN]),
            Arc::new(NoBoxes),
        )
        .await
        .expect("peer spawns against a listening switch socket");
        let mut switch = accept_fut.await.expect("acceptor task completed");

        // Five poll periods: long enough for any announcement or probe the
        // stack might schedule at attach to have been written.
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(POLL_DELAY * 5, switch.read(&mut buf)).await;
        assert!(
            read.is_err(),
            "the idle peer wrote {:?} onto the switch socket",
            read.map(|n| n.map(|n| buf[..n].to_vec()))
        );
        drop(peer);
    }

    /// The length prefix is written one byte at a time so a short read of it cannot end the peer.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn spawned_peer_answers_arp_over_the_socket() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("switch.sock");
        let accept_fut = stand_in_switch(&sock).await;

        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let proxy_mac = EthernetAddress(MacAddr::for_switch_ip(proxy_ip).0);
        let peer = BepPeer::spawn(
            &sock,
            subnet,
            BepWire::new(dir.path().join("proxy.sock"), [0u8; TOKEN_LEN]),
            Arc::new(NoBoxes),
        )
        .await
        .expect("peer spawns against a listening switch socket");
        let mut switch = accept_fut.await.expect("acceptor task completed");

        let box_ip = Ipv4Addr::from(subnet.first_ptask());
        let box_mac = EthernetAddress(MacAddr::for_switch_ip(box_ip).0);
        let request = arp_request(box_mac, box_ip, proxy_ip);
        let len = u16::try_from(request.len()).unwrap().to_le_bytes();
        switch.write_all(&len[..1]).await.unwrap();
        switch.flush().await.unwrap();
        tokio::time::sleep(POLL_DELAY).await;
        switch.write_all(&len[1..]).await.unwrap();
        switch.write_all(&request).await.unwrap();
        switch.flush().await.unwrap();

        let reply = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut switch))
            .await
            .expect("the peer answered within five seconds");
        let frame = EthernetFrame::new_checked(&reply).expect("reply is ethernet");
        assert_eq!(frame.dst_addr(), box_mac);
        assert_eq!(frame.src_addr(), proxy_mac);
        assert_eq!(frame.ethertype(), EthernetProtocol::Arp);
        let arp = ArpPacket::new_checked(frame.payload()).unwrap();
        assert_eq!(
            ArpRepr::parse(&arp).unwrap(),
            ArpRepr::EthernetIpv4 {
                operation: ArpOperation::Reply,
                source_hardware_addr: proxy_mac,
                source_protocol_addr: proxy_ip,
                target_hardware_addr: box_mac,
                target_protocol_addr: box_ip,
            }
        );
        drop(peer);
    }

    /// The row's address and its attachment's id. `None` when the attachment is dropped while the
    /// row stands.
    type TestRow = (Ipv4Addr, Option<BoxId>);

    /// A mutable stand-in for the registry's rows. The second field is the cohort's lane: the node
    /// address while it is open, with the id the source answers for it.
    #[derive(Clone, Default)]
    struct TestBoxes(
        StdArc<StdMutex<Vec<TestRow>>>,
        StdArc<StdMutex<Option<(Ipv4Addr, BoxId)>>>,
    );

    impl TestBoxes {
        fn register(&self, ip: Ipv4Addr) {
            self.register_with_id(ip, fixture_id(ip));
        }

        fn register_with_id(&self, ip: Ipv4Addr, id: BoxId) {
            self.0.lock().unwrap().push((ip, Some(id)));
        }

        /// Drops the attachment while the row stands. The pre-screen still admits its SYN, but no
        /// id names the box, so the pool aborts what it accepts from it.
        fn drop_attachment(&self, ip: Ipv4Addr) {
            self.0
                .lock()
                .unwrap()
                .iter_mut()
                .find(|(row, _)| *row == ip)
                .expect("the fixture's row stands while its attachment goes")
                .1 = None;
        }

        fn withdraw(&self, ip: Ipv4Addr) {
            self.0.lock().unwrap().retain(|(row, _)| *row != ip);
        }

        /// Opens the cohort's lane with the node address and the id the source answers for it, or
        /// closes it with `None`.
        fn set_cohort(&self, cohort: Option<(Ipv4Addr, BoxId)>) {
            *self.1.lock().unwrap() = cohort;
        }
    }

    impl BepBoxSource for TestBoxes {
        fn box_switch_addresses(&self) -> Vec<Ipv4Addr> {
            self.0.lock().unwrap().iter().map(|(row, _)| *row).collect()
        }

        fn box_id_for_source(&self, source: Ipv4Addr) -> Option<BoxId> {
            if let Some((cohort, answer)) = *self.1.lock().unwrap()
                && cohort == source
            {
                return Some(answer);
            }
            self.0
                .lock()
                .unwrap()
                .iter()
                .find(|(row, _)| *row == source)
                .and_then(|(_, id)| *id)
        }

        fn cohort_source(&self) -> Option<Ipv4Addr> {
            self.1.lock().unwrap().map(|(cohort, _)| cohort)
        }
    }

    /// The address's octets repeated, so an assertion can name a box's id without the fixture. It
    /// is never the all-zero id.
    fn fixture_id(ip: Ipv4Addr) -> BoxId {
        let mut id = [0u8; 16];
        let (lanes, _) = id.as_chunks_mut::<4>();
        for lane in lanes {
            lane.copy_from_slice(&ip.octets());
        }
        id
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Accepted {
        box_id: BoxId,
        source: IpEndpoint,
        destination: IpEndpoint,
    }

    /// The held connection is identified by the endpoint its header presented, because the pool's
    /// slots are not a queue and an order number would not name a flow.
    #[derive(Debug, Clone, Copy)]
    enum Stall {
        None,
        Source(IpEndpoint),
    }

    struct TestAcceptor {
        accepted: StdArc<StdMutex<Vec<Accepted>>>,
        connections: StdArc<AtomicUsize>,
    }

    impl TestAcceptor {
        async fn start(sock: &Path, token: [u8; TOKEN_LEN], stall: Stall) -> std::io::Result<Self> {
            let listener = tokio::net::UnixListener::bind(sock)?;
            let accepted = StdArc::new(StdMutex::new(Vec::new()));
            let connections = StdArc::new(AtomicUsize::new(0));
            let accepted_task = StdArc::clone(&accepted);
            let connections_task = StdArc::clone(&connections);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    connections_task.fetch_add(1, Ordering::Relaxed);
                    let accepted_task = StdArc::clone(&accepted_task);
                    tokio::spawn(async move {
                        serve_acceptor_connection(stream, token, stall, accepted_task).await;
                    });
                }
            });
            Ok(Self {
                accepted,
                connections,
            })
        }

        fn accepted(&self) -> Vec<Accepted> {
            self.accepted.lock().unwrap().clone()
        }

        /// Includes stalled connections.
        fn connections(&self) -> usize {
            self.connections.load(Ordering::Relaxed)
        }
    }

    /// Holds the connection open until the box closes, as a live acceptor does.
    async fn serve_acceptor_connection(
        mut stream: tokio::net::UnixStream,
        token: [u8; TOKEN_LEN],
        stall: Stall,
        accepted: StdArc<StdMutex<Vec<Accepted>>>,
    ) {
        let mut token_buf = [0u8; TOKEN_LEN];
        stream
            .read_exact(&mut token_buf)
            .await
            .expect("a delivery writes the per-boot token first");
        assert_eq!(
            token_buf, token,
            "the peer presented this boot's per-boot token"
        );
        let mut head = [0u8; DELIVERY_HEADER_LEN];
        stream
            .read_exact(&mut head)
            .await
            .expect("a delivery writes its fixed header after the token");
        assert_eq!(
            head[0], DELIVERY_HEADER_VERSION,
            "the delivery header is the peer's wire version"
        );
        let header = DeliveryHeader::parse(&head).expect("the header parses");
        if let Stall::Source(stalled) = stall
            && header.source == stalled
        {
            // Holds the connection without reading, answering or closing it. Dropping the stream
            // would close it, and the stall would be a close.
            std::future::pending::<()>().await;
        }
        accepted.lock().unwrap().push(Accepted {
            box_id: header.box_id,
            source: header.source,
            destination: header.destination,
        });
        let line = format!(
            "source={} destination={}\n",
            header.source, header.destination
        );
        if stream.write_all(line.as_bytes()).await.is_err() {
            return;
        }
        let mut sink = [0u8; FLOW_CHUNK_LEN];
        loop {
            match stream.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }

    /// Answers one line at accept and holds a second until the test signals it. The late write is a
    /// probe, not an assertion, because the connection it lands in may already be gone.
    async fn late_answer_acceptor(
        sock: &Path,
        token: [u8; TOKEN_LEN],
    ) -> tokio::sync::oneshot::Sender<()> {
        let listener = tokio::net::UnixListener::bind(sock).expect("bind the stand-in acceptor");
        let (late_tx, late_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("the delivery dials");
            let mut head = [0u8; TOKEN_LEN + DELIVERY_HEADER_LEN];
            stream
                .read_exact(&mut head)
                .await
                .expect("token then header");
            assert_eq!(&head[..TOKEN_LEN], &token[..], "this boot's token");
            stream
                .write_all(b"first\n")
                .await
                .expect("the answer at accept");
            let _ = late_rx.await;
            let _ = stream.write_all(b"late\n").await;
            let mut sink = [0u8; FLOW_CHUNK_LEN];
            loop {
                match stream.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        late_tx
    }

    async fn drive(lane: &mut test_util::TestLane, rounds: usize) {
        for _ in 0..rounds {
            lane.step().await;
        }
    }

    async fn read_flow(
        lane: &mut test_util::TestLane,
        box_idx: usize,
        flow: usize,
        rounds: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..rounds {
            {
                let box_stack = &mut lane.boxes_mut()[box_idx];
                let mut buf = [0u8; 4096];
                loop {
                    let n = box_stack.recv(flow, &mut buf);
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&buf[..n]);
                }
            }
            lane.step().await;
        }
        out
    }

    /// The acceptor binds its socket in the harness's tempdir, which must outlive the test. If the
    /// socket file goes before the flows dial, every delivery becomes a refusal.
    struct PoolHarness {
        lane: test_util::TestLane,
        boxes: TestBoxes,
        acceptor: Option<TestAcceptor>,
        _dir: tempfile::TempDir,
    }

    async fn harness(
        caps: usize,
        stall: Stall,
        acceptor_up: bool,
    ) -> (PoolHarness, PathBuf, [u8; TOKEN_LEN]) {
        let subnet = SwitchSubnet::default();
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy_sock = dir.path().join("proxy.sock");
        let token = [0x5au8; TOKEN_LEN];
        let acceptor = if acceptor_up {
            Some(
                TestAcceptor::start(&proxy_sock, token, stall)
                    .await
                    .expect("bind the stand-in acceptor"),
            )
        } else {
            None
        };
        let boxes = TestBoxes::default();
        let wire = BepWire::new(proxy_sock.clone(), token).with_per_source_cap(caps);
        let lane = test_util::TestLane::new(subnet, wire, Arc::new(boxes.clone()));
        (
            PoolHarness {
                lane,
                boxes,
                acceptor,
                _dir: dir,
            },
            proxy_sock,
            token,
        )
    }

    async fn bring_up_two_boxes(h: &mut PoolHarness) {
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_a = Ipv4Addr::from(subnet.first_ptask());
        let box_b = Ipv4Addr::from(subnet.first_ptask() + 1);
        h.boxes.register(box_a);
        h.boxes.register(box_b);
        drive(&mut h.lane, 2).await;
        h.lane.add_box(box_a);
        h.lane.add_box(box_b);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[0].arp_for(proxy_ip);
        h.lane.boxes_mut()[1].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn connections_past_the_per_source_cap_are_reset() {
        let cap = 2;
        let (mut h, _proxy_sock, _token) = harness(cap, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());

        assert_eq!(h.lane.pool_len(), 0, "no registered box: no share");
        h.boxes.register(box_ip);
        drive(&mut h.lane, 2).await;
        assert_eq!(
            h.lane.pool_len(),
            cap,
            "one registered box: its share is the per-source cap"
        );

        h.lane.add_box(box_ip);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[0].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;

        let box_stack = &mut h.lane.boxes_mut()[0];
        let within = box_stack.connect(proxy_ip, PROXY_PORT);
        let within2 = box_stack.connect(proxy_ip, PROXY_PORT);
        let past = box_stack.connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 40).await;

        let accepted = h.acceptor.as_ref().expect("acceptor").accepted();
        assert_eq!(accepted.len(), cap, "one connection per admitted flow");
        for header in &accepted {
            assert_eq!(header.source.addr, IpAddress::Ipv4(box_ip));
            assert_eq!(header.destination.addr, IpAddress::Ipv4(proxy_ip));
            assert_eq!(header.destination.port, PROXY_PORT);
            assert_eq!(
                header.box_id,
                fixture_id(box_ip),
                "the delivery names the box by its attachment's own id, never the \
                 all-zero id"
            );
        }
        for flow in [within, within2] {
            let answer = read_flow(&mut h.lane, 0, flow, 8).await;
            assert!(
                answer.starts_with(b"source="),
                "the acceptor's answer arrived: {:?}",
                String::from_utf8_lossy(&answer)
            );
            assert_eq!(
                h.lane.boxes()[0].flow_state(flow),
                State::Established,
                "an admitted connection stands"
            );
        }
        assert_eq!(
            h.lane.boxes()[0].flow_state(past),
            State::Closed,
            "the connection past the per-source cap was reset"
        );
        assert_eq!(h.lane.pool_len(), cap);
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn cohort_delivery_names_no_box() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let node = subnet.daemon_ip();
        // A member's id, as a source that wrongly answered one for the
        // shared address would give it.
        let member: BoxId = [
            0x01, 0x90, 0xf0, 0xe0, 0xa1, 0xb2, 0x70, 0xd4, 0x80, 0xf6, 0x07, 0x18, 0x29, 0x3a,
            0x4b, 0x5c,
        ];
        h.boxes.set_cohort(Some((node, member)));
        drive(&mut h.lane, 2).await;
        assert_eq!(h.lane.pool_len(), 1, "the open lane gives the node a share");
        h.lane.add_box(node);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[0].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;

        let flow = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 40).await;
        let accepted = h.acceptor.as_ref().expect("acceptor").accepted();
        assert_eq!(accepted.len(), 1, "the cohort's flow was delivered");
        assert_eq!(accepted[0].source.addr, IpAddress::Ipv4(node));
        assert_eq!(
            accepted[0].box_id, COHORT_BOX_ID,
            "the cohort's delivery carries the reserved cohort id"
        );
        assert_ne!(accepted[0].box_id, member, "no member's id is delivered");
        assert_ne!(accepted[0].box_id, [0u8; 16], "the cohort id is not zero");
        let answer = read_flow(&mut h.lane, 0, flow, 8).await;
        assert!(
            answer.starts_with(b"source="),
            "the acceptor's answer arrived: {:?}",
            String::from_utf8_lossy(&answer)
        );

        h.boxes.set_cohort(None);
        drive(&mut h.lane, 2).await;
        assert_eq!(h.lane.pool_len(), 0, "the closed lane holds no share");
        let refused = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 40).await;
        assert_eq!(
            h.lane.boxes()[0].flow_state(refused),
            State::Closed,
            "a connection from the closed lane is reset"
        );
        assert_eq!(
            h.acceptor.as_ref().expect("acceptor").connections(),
            1,
            "nothing is delivered from the closed lane"
        );
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn delivered_header_box_id_matches_attachment() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_a = Ipv4Addr::from(subnet.first_ptask());
        let box_b = Ipv4Addr::from(subnet.first_ptask() + 1);
        let a_id: BoxId = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x70, 0xcd, 0x80, 0x12, 0x34, 0x56, 0x78, 0x9a,
            0xbc, 0xef,
        ];
        let b_id = fixture_id(box_b);
        assert_ne!(a_id, [0u8; 16], "the id the attachment holds is a box's");
        assert_ne!(b_id, [0u8; 16], "the id the attachment holds is a box's");
        assert_ne!(a_id, b_id, "one id names one box");

        h.boxes.register_with_id(box_a, a_id);
        h.boxes.register(box_b);
        drive(&mut h.lane, 2).await;
        h.lane.add_box(box_a);
        h.lane.add_box(box_b);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[0].arp_for(proxy_ip);
        h.lane.boxes_mut()[1].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;

        let a_flow = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        let b_flow = h.lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 40).await;

        let accepted = h.acceptor.as_ref().expect("acceptor").accepted();
        assert_eq!(accepted.len(), 2, "one connection per delivered flow");
        let a_header = accepted
            .iter()
            .find(|header| header.source.addr == IpAddress::Ipv4(box_a))
            .expect("A's flow was delivered");
        let b_header = accepted
            .iter()
            .find(|header| header.source.addr == IpAddress::Ipv4(box_b))
            .expect("B's flow was delivered");
        assert_eq!(a_header.box_id, a_id, "A's delivery carries A's own id");
        assert_eq!(b_header.box_id, b_id, "B's delivery carries B's own id");
        for answer in [
            read_flow(&mut h.lane, 0, a_flow, 8).await,
            read_flow(&mut h.lane, 1, b_flow, 8).await,
        ] {
            assert!(
                answer.starts_with(b"source="),
                "the acceptor's answer arrived: {:?}",
                String::from_utf8_lossy(&answer)
            );
        }

        let box_c = Ipv4Addr::from(subnet.first_ptask() + 2);
        h.boxes.register(box_c);
        drive(&mut h.lane, 2).await;
        h.lane.add_box(box_c);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[2].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;
        h.boxes.drop_attachment(box_c);
        let c_flow = h.lane.boxes_mut()[2].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 40).await;
        assert_eq!(
            h.lane.boxes()[2].flow_state(c_flow),
            State::Closed,
            "a box-plane source with no attachment is aborted: its \
             connection was reset"
        );
        assert_eq!(
            h.acceptor.as_ref().expect("acceptor").connections(),
            2,
            "nothing was delivered for the source with no attachment"
        );
        assert_eq!(
            h.acceptor.as_ref().expect("acceptor").accepted().len(),
            2,
            "no header was presented for the source with no attachment"
        );
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn proxy_address_delivers_port_443_with_box_attribution() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_a = Ipv4Addr::from(subnet.first_ptask());
        let box_b = Ipv4Addr::from(subnet.first_ptask() + 1);
        h.boxes.register(box_a);
        h.boxes.register(box_b);
        drive(&mut h.lane, 2).await;
        assert_eq!(h.lane.pool_len(), 2, "two boxes: two shares of one");
        h.lane.add_box(box_a);
        h.lane.add_box(box_b);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[0].arp_for(proxy_ip);
        h.lane.boxes_mut()[1].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;

        let a_flow = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_TLS_PORT);
        let b_flow = h.lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 40).await;

        let accepted = h.acceptor.as_ref().expect("acceptor").accepted();
        assert_eq!(accepted.len(), 2, "one connection per delivered flow");
        let a_header = accepted
            .iter()
            .find(|header| header.source.addr == IpAddress::Ipv4(box_a))
            .expect("A's flow at 443 was delivered");
        let b_header = accepted
            .iter()
            .find(|header| header.source.addr == IpAddress::Ipv4(box_b))
            .expect("B's flow at the listener's port was delivered");
        assert_eq!(
            a_header.box_id,
            fixture_id(box_a),
            "A's delivery carries A's id"
        );
        assert_eq!(
            b_header.box_id,
            fixture_id(box_b),
            "B's delivery carries B's id"
        );
        assert_eq!(
            a_header.destination,
            IpEndpoint::new(IpAddress::Ipv4(proxy_ip), PROXY_TLS_PORT),
            "the delivery names the port A dialed"
        );
        assert_eq!(
            b_header.destination,
            IpEndpoint::new(IpAddress::Ipv4(proxy_ip), PROXY_PORT)
        );
        for answer in [
            read_flow(&mut h.lane, 0, a_flow, 8).await,
            read_flow(&mut h.lane, 1, b_flow, 8).await,
        ] {
            assert!(
                answer.starts_with(b"source="),
                "the acceptor's answer arrived: {:?}",
                String::from_utf8_lossy(&answer)
            );
        }
        assert_eq!(h.lane.pool_len(), 2, "the shares stand");

        let past = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 20).await;
        assert_eq!(
            h.lane.boxes()[0].flow_state(past),
            State::Closed,
            "a connection past the share at the other port is reset"
        );
        assert_eq!(h.acceptor.as_ref().expect("acceptor").accepted().len(), 2);
        assert_eq!(
            h.lane.boxes()[0].flow_state(a_flow),
            State::Established,
            "the admitted connection at 443 stands"
        );

        h.lane.boxes_mut()[0].close(a_flow);
        drive(&mut h.lane, 40).await;
        let again = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_TLS_PORT);
        drive(&mut h.lane, 40).await;
        assert_eq!(
            h.lane.boxes()[0].flow_state(again),
            State::Established,
            "the returned slot takes a new connection at 443"
        );
        assert_eq!(h.lane.pool_len(), 2, "the share never leaks away");
    }

    /// The burst lands in one turn because smoltcp assigns inbound SYNs to any listening socket in
    /// arrival order. A's share is enforced before the interface sees the burst, so B's same-turn
    /// SYN still finds its own listener.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn one_boxs_exhaustion_never_starves_a_sibling() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        bring_up_two_boxes(&mut h).await;
        assert_eq!(
            h.lane.pool_len(),
            2,
            "two registered boxes: two shares of one"
        );
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_a = Ipv4Addr::from(subnet.first_ptask());
        let box_b = Ipv4Addr::from(subnet.first_ptask() + 1);

        let a_first = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        let a_second = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        let a_third = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        let b_first = h.lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 40).await;

        let answer = read_flow(&mut h.lane, 0, a_first, 8).await;
        assert!(
            answer.starts_with(b"source="),
            "A's admitted connection was delivered and answered"
        );
        assert_eq!(
            h.lane.boxes()[0].flow_state(a_second),
            State::Closed,
            "A's connection past its share was reset"
        );
        assert_eq!(
            h.lane.boxes()[0].flow_state(a_third),
            State::Closed,
            "A's second connection past its share was reset too"
        );
        let answer_b = read_flow(&mut h.lane, 1, b_first, 8).await;
        assert!(
            answer_b.starts_with(b"source="),
            "B's same-turn connection was delivered and answered"
        );
        let accepted = h.acceptor.as_ref().expect("acceptor").accepted();
        assert_eq!(accepted.len(), 2, "one connection per admitted flow");
        assert_eq!(accepted[0].source.addr, IpAddress::Ipv4(box_a));
        assert_eq!(accepted[1].source.addr, IpAddress::Ipv4(box_b));
        assert_eq!(h.lane.pool_len(), 2, "the shares stand");
    }

    /// The acceptor takes one of A's connections and never reads it. A's other flow and B's flow
    /// are still answered, and past every buffer on the path the box's own window is the brake.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_slow_acceptor_stalls_one_flow_not_the_stack() {
        let cap = 2;
        let subnet = SwitchSubnet::default();
        let box_a = Ipv4Addr::from(subnet.first_ptask());
        let stalled_source = IpEndpoint {
            addr: IpAddress::Ipv4(box_a),
            port: test_util::FIRST_CLIENT_PORT,
        };
        let (mut h, _proxy_sock, _token) = harness(cap, Stall::Source(stalled_source), true).await;
        bring_up_two_boxes(&mut h).await;
        let proxy_ip = subnet.box_egress_proxy_address();

        let a_stalled = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        let a_moving = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        let b_moving = h.lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 40).await;

        assert_eq!(h.acceptor.as_ref().expect("acceptor").connections(), 3);
        for (box_idx, flow) in [(0, a_moving), (1, b_moving)] {
            let answer = read_flow(&mut h.lane, box_idx, flow, 8).await;
            assert!(
                answer.starts_with(b"source="),
                "a flow beside the stalled one still round-trips"
            );
        }
        let stalled_answer = read_flow(&mut h.lane, 0, a_stalled, 10).await;
        assert!(
            stalled_answer.is_empty(),
            "the stalled flow got no answer while its siblings did"
        );

        // With the acceptor holding its read side, only the path's buffers remain, and then the
        // socket's window closes on the box.
        let chunk = vec![0u8; 1024];
        let mut stalled_turns = 0;
        for _ in 0..800 {
            let mut pushed = 0;
            loop {
                let n = h.lane.boxes_mut()[0].send(a_stalled, &chunk);
                if n == 0 {
                    break;
                }
                pushed += n;
            }
            h.lane.step().await;
            if pushed > 0 {
                stalled_turns = 0;
            } else {
                stalled_turns += 1;
                if stalled_turns >= 5 {
                    break;
                }
            }
        }
        assert!(
            stalled_turns >= 5,
            "the stalled flow's window closed on the box: it cannot send"
        );

        let b_fresh = h.lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 30).await;
        let answer = read_flow(&mut h.lane, 1, b_fresh, 8).await;
        assert!(
            answer.starts_with(b"source="),
            "a fresh flow still round-trips while one is stalled"
        );
        assert_eq!(
            h.acceptor.as_ref().expect("acceptor").connections(),
            4,
            "every dial was its own connection"
        );
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_down_acceptor_resets_the_boxs_connection() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, false).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());

        h.boxes.register(box_ip);
        drive(&mut h.lane, 2).await;
        assert_eq!(h.lane.pool_len(), 1, "the box's share");

        h.lane.add_box(box_ip);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[0].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;

        let first = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 30).await;
        assert_eq!(
            h.lane.boxes()[0].flow_state(first),
            State::Closed,
            "the dial found no acceptor: the connection was reset"
        );
        assert_eq!(h.lane.pool_len(), 1, "the slot returned to its share");

        let second = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 30).await;
        assert_eq!(
            h.lane.boxes()[0].flow_state(second),
            State::Closed,
            "the recycled slot's next connection was reset too"
        );
        assert_eq!(h.lane.pool_len(), 1, "the share never leaks away");
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_withdrawn_boxs_share_is_withdrawn() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        bring_up_two_boxes(&mut h).await;
        assert_eq!(h.lane.pool_len(), 2);
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_a = Ipv4Addr::from(subnet.first_ptask());

        let a_flow = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 25).await;
        assert_eq!(h.lane.boxes()[0].flow_state(a_flow), State::Established);

        h.boxes.withdraw(box_a);
        drive(&mut h.lane, 10).await;
        assert_eq!(h.lane.pool_len(), 1, "only B's share remains");
        assert_eq!(
            h.lane.boxes()[0].flow_state(a_flow),
            State::Closed,
            "the withdrawn box's connection was aborted"
        );
        let b_flow = h.lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 30).await;
        let answer = read_flow(&mut h.lane, 1, b_flow, 8).await;
        assert!(
            answer.starts_with(b"source="),
            "B still connects through its share"
        );
    }

    /// Withdrawal ends the row's sockets before the pin drops. The interface's neighbour cache
    /// keeps the withdrawn row's entry for up to 60 s, and the next occupant of a released address
    /// wears the same switch-derived MAC, so a socket left open could send its owed bytes into that
    /// entry and reach the new holder.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_withdrawn_rows_flow_sends_no_frame_after_its_reset() {
        let subnet = SwitchSubnet::default();
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy_sock = dir.path().join("proxy.sock");
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());
        let box_mac = EthernetAddress(MacAddr::for_switch_ip(box_ip).0);
        let token = [0x5au8; TOKEN_LEN];

        let late_tx = late_answer_acceptor(&proxy_sock, token).await;

        let boxes = TestBoxes::default();
        boxes.register(box_ip);
        let wire = BepWire::new(proxy_sock, token).with_per_source_cap(1);
        let mut lane = test_util::TestLane::new(subnet, wire, Arc::new(boxes.clone()));
        lane.add_box(box_ip);
        drive(&mut lane, 2).await;
        lane.boxes_mut()[0].arp_for(proxy_ip);
        drive(&mut lane, 3).await;

        let flow = lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut lane, 40).await;
        let answer = read_flow(&mut lane, 0, flow, 8).await;
        assert_eq!(answer, b"first\n", "the flow was delivered and answered");

        let mark = lane.stack_outbound().len();
        boxes.withdraw(box_ip);
        drive(&mut lane, 10).await;
        assert_eq!(
            lane.boxes()[0].flow_state(flow),
            State::Closed,
            "the withdrawn row's socket was aborted"
        );

        let outbound = lane.stack_outbound();
        assert_eq!(
            outbound.len(),
            mark + 1,
            "the withdrawal answered its open flow with one reset and \
             nothing else"
        );
        let eth = EthernetFrame::new_checked(&outbound[mark]).expect("the peer sends ethernet");
        assert_eq!(
            eth.dst_addr(),
            box_mac,
            "the reset is addressed to the box whose row withdrew"
        );
        let ip = Ipv4Packet::new_checked(eth.payload()).expect("an IPv4 packet");
        let tcp = TcpPacket::new_checked(ip.payload()).expect("a TCP segment");
        assert!(tcp.rst(), "the frame is the aborted socket's reset");
        assert_eq!(tcp.dst_port(), test_util::FIRST_CLIENT_PORT);

        let mark_after_reset = outbound.len();
        late_tx.send(()).expect("the acceptor's connection is held");
        drive(&mut lane, 30).await;
        assert_eq!(
            lane.stack_outbound().len(),
            mark_after_reset,
            "no frame for the withdrawn row's flow left the peer afterwards"
        );
        let late = read_flow(&mut lane, 0, flow, 8).await;
        assert!(
            late.is_empty(),
            "the box never received the bytes the dead flow was still owed"
        );
    }

    /// A FIN that arrives with or right behind the handshake's ACK takes the pool's socket straight
    /// past `Established` into `CloseWait`. The connection is still delivered.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_half_closed_connection_is_still_delivered() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());

        h.boxes.register(box_ip);
        drive(&mut h.lane, 2).await;
        h.lane.add_box(box_ip);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[0].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;

        // After three turns the box is established but its ACK is still queued, so the stack's
        // socket is not.
        let flow = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 3).await;
        assert_eq!(h.lane.boxes()[0].flow_state(flow), State::Established);
        assert_eq!(
            h.acceptor.as_ref().expect("acceptor").connections(),
            0,
            "the handshake has not reached the stack's service pass yet"
        );

        // The FIN joins the handshake's ACK in the box's queue, so one stack poll takes the
        // connection straight to `CloseWait`.
        let now = h.lane.now();
        {
            let b = &mut h.lane.boxes_mut()[0];
            b.close(flow);
            b.poll(now);
        }
        drive(&mut h.lane, 8).await;

        let accepted = h.acceptor.as_ref().expect("acceptor").accepted();
        assert_eq!(
            accepted.len(),
            1,
            "a connection the box half-closed at connect was still delivered"
        );
        assert_eq!(accepted[0].source.addr, IpAddress::Ipv4(box_ip));
        assert_eq!(accepted[0].destination.addr, IpAddress::Ipv4(proxy_ip));
        assert_eq!(accepted[0].destination.port, PROXY_PORT);
        let answer = read_flow(&mut h.lane, 0, flow, 8).await;
        assert!(
            answer.starts_with(b"source="),
            "the answer reached a box that half-closed at connect: {:?}",
            String::from_utf8_lossy(&answer)
        );
    }

    /// The peer emits no broadcast frame and no ARP request, even when a flow outlives the
    /// neighbour cache's 60 s entry. A broadcast frame reaches every box on the plan, and an ARP
    /// request asks about an address whose occupant the peer cannot know. The pre-screen pins the
    /// box's address to the MAC its admitted SYN came from, and the stack's re-resolution ask is
    /// answered from that pin by a synthetic reply fed back through the device's receive queue.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn an_expired_neighbour_is_answered_from_the_pin_never_arp() {
        let subnet = SwitchSubnet::default();
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy_sock = dir.path().join("proxy.sock");
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());
        let box_mac = EthernetAddress(MacAddr::for_switch_ip(box_ip).0);
        let token = [0x5au8; TOKEN_LEN];

        let listener =
            tokio::net::UnixListener::bind(&proxy_sock).expect("bind the stand-in acceptor");
        let (late_tx, late_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("the delivery dials");
            let mut head = [0u8; TOKEN_LEN + DELIVERY_HEADER_LEN];
            stream
                .read_exact(&mut head)
                .await
                .expect("token then header");
            assert_eq!(&head[..TOKEN_LEN], &token[..], "this boot's token");
            stream
                .write_all(b"first\n")
                .await
                .expect("the answer at accept");
            let _ = late_rx.await;
            stream.write_all(b"late\n").await.expect("the late answer");
            let mut sink = [0u8; 1024];
            loop {
                match stream.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });

        let boxes = TestBoxes::default();
        boxes.register(box_ip);
        let wire = BepWire::new(proxy_sock, token).with_per_source_cap(1);
        let mut lane = test_util::TestLane::new(subnet, wire, Arc::new(boxes.clone()));
        lane.add_box(box_ip);
        drive(&mut lane, 2).await;
        lane.boxes_mut()[0].arp_for(proxy_ip);
        drive(&mut lane, 3).await;

        let flow = lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut lane, 40).await;
        let answer = read_flow(&mut lane, 0, flow, 8).await;
        assert_eq!(answer, b"first\n", "the flow was delivered and answered");

        // 62 s of silence in one turn expires the neighbour entry, which lasts 60 s from the box's
        // last packet.
        lane.turn_by(62_000);
        let mark = lane.stack_outbound().len();

        late_tx.send(()).expect("the acceptor's connection is held");
        drive(&mut lane, 40).await;

        let late = read_flow(&mut lane, 0, flow, 8).await;
        assert_eq!(late, b"late\n", "the re-resolved flow still delivers");

        let outbound = lane.stack_outbound();
        assert!(
            outbound.len() > mark,
            "the stack re-resolved its neighbour and re-sent"
        );
        let mut saw_arp_request = false;
        for frame in &outbound[mark..] {
            let eth = EthernetFrame::new_checked(frame).expect("the stack sends ethernet");
            assert_ne!(
                eth.dst_addr(),
                EthernetAddress::BROADCAST,
                "the peer never emits a broadcast frame"
            );
            assert_eq!(
                eth.dst_addr(),
                box_mac,
                "every frame is aimed at the box that addressed the peer"
            );
            if eth.ethertype() == EthernetProtocol::Arp {
                let arp = ArpPacket::new_checked(eth.payload()).expect("an ARP packet");
                if arp.operation() == ArpOperation::Request {
                    saw_arp_request = true;
                }
            }
        }
        assert!(
            !saw_arp_request,
            "the peer never emits an ARP request: its neighbour ask is \
             answered from the pin"
        );
    }

    /// smoltcp fills its neighbour cache from any inbound ARP aimed at the leg, taking the sender's
    /// address and MAC as given. The pre-screen drops a claim that is neither a pinned pair nor the
    /// claimed address's switch-derived MAC, so a box cannot re-point a sibling's return bytes.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_gratuitous_arp_cannot_re_point_a_boxs_return_bytes() {
        let subnet = SwitchSubnet::default();
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy_sock = dir.path().join("proxy.sock");
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_a = Ipv4Addr::from(subnet.first_ptask());
        let box_b = Ipv4Addr::from(subnet.first_ptask() + 1);
        let a_mac = EthernetAddress(MacAddr::for_switch_ip(box_a).0);
        let b_mac = EthernetAddress(MacAddr::for_switch_ip(box_b).0);
        let token = [0x5au8; TOKEN_LEN];

        let late_tx = late_answer_acceptor(&proxy_sock, token).await;

        let boxes = TestBoxes::default();
        boxes.register(box_a);
        boxes.register(box_b);
        let wire = BepWire::new(proxy_sock, token).with_per_source_cap(1);
        let mut lane = test_util::TestLane::new(subnet, wire, Arc::new(boxes.clone()));
        lane.add_box(box_a);
        lane.add_box(box_b);
        drive(&mut lane, 2).await;
        lane.boxes_mut()[0].arp_for(proxy_ip);
        lane.boxes_mut()[1].arp_for(proxy_ip);
        drive(&mut lane, 3).await;

        let b_flow = lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut lane, 40).await;
        let answer = read_flow(&mut lane, 1, b_flow, 8).await;
        assert_eq!(answer, b"first\n", "B's flow was delivered and answered");

        let mark = lane.stack_outbound().len();
        lane.inject_frame(arp_request(a_mac, box_b, proxy_ip));
        drive(&mut lane, 5).await;
        assert_eq!(
            lane.stack_outbound().len(),
            mark,
            "the claim was answered with nothing: no reply, no frame at all"
        );

        late_tx.send(()).expect("the acceptor's connection is held");
        drive(&mut lane, 30).await;
        let late = read_flow(&mut lane, 1, b_flow, 8).await;
        assert_eq!(late, b"late\n", "B's return bytes still reach B");
        let outbound = lane.stack_outbound();
        assert!(
            outbound.len() > mark,
            "the late answer left the peer, addressed somewhere"
        );
        for frame in &outbound[mark..] {
            let eth = EthernetFrame::new_checked(frame).expect("the peer sends ethernet");
            assert_ne!(
                eth.dst_addr(),
                EthernetAddress::BROADCAST,
                "the peer never emits a broadcast frame"
            );
            assert_eq!(
                eth.dst_addr(),
                b_mac,
                "every frame the leg sent after the claim is addressed to \
                 B, never to the claimant's MAC"
            );
            if eth.ethertype() == EthernetProtocol::Arp {
                let arp = ArpPacket::new_checked(eth.payload()).expect("an ARP packet");
                assert_ne!(
                    arp.operation(),
                    ArpOperation::Request,
                    "the peer never emits an ARP request"
                );
            }
        }
    }

    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn stack_peer_refusals_use_the_shared_emitter() {
        let (log, _guard) = capture_warn_lines();
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());
        let box_mac = EthernetAddress(MacAddr::for_switch_ip(box_ip).0);
        let sibling_ip = Ipv4Addr::from(subnet.first_ptask() + 1);
        let sibling_mac = EthernetAddress(MacAddr::for_switch_ip(sibling_ip).0);
        let leg_mac = MacAddr::for_switch_ip(proxy_ip).0;

        // No row is registered, so the pre-screen refuses every SYN under the no-row rule.
        let syn = tcp_syn_from(box_mac, box_ip, proxy_ip, 40_000, PROXY_PORT);
        h.lane.inject_frame(syn.clone());
        drive(&mut h.lane, 2).await;

        let outbound = h.lane.stack_outbound();
        assert_eq!(
            outbound.len(),
            1,
            "the refused SYN is answered with one reset and nothing else"
        );
        let segment = refusal::classify(&syn).expect("the SYN classifies");
        let shared =
            refusal::refused_tcp_reset_from(leg_mac, &syn, &segment).expect("a SYN is answered");
        assert_eq!(
            outbound[0], shared,
            "the peer writes the shared builder's reset, not a shape of its own"
        );

        assert_eq!(
            log.lines(),
            vec![shared_line(
                refusal::NO_REGISTERED_ROW,
                proxy_ip,
                PROXY_PORT,
                box_ip,
                1
            )],
            "the refusal says the one shared line format"
        );

        // Fifteen more refusals are answered and say nothing: the rest of the window, whose one
        // line is already said.
        for port in 40_001u16..40_016 {
            h.lane
                .inject_frame(tcp_syn_from(box_mac, box_ip, proxy_ip, port, PROXY_PORT));
            drive(&mut h.lane, 1).await;
        }
        assert_eq!(
            h.lane.stack_outbound().len(),
            16,
            "one reset per refusal, sixteen of them"
        );
        assert_eq!(
            log.lines(),
            vec![shared_line(
                refusal::NO_REGISTERED_ROW,
                proxy_ip,
                PROXY_PORT,
                box_ip,
                1
            )],
            "the flood adds nothing to the window's one line"
        );

        h.lane
            .inject_frame(tcp_syn_from(box_mac, box_ip, proxy_ip, 40_100, PROXY_PORT));
        drive(&mut h.lane, 1).await;
        assert_eq!(
            h.lane.stack_outbound().len(),
            16,
            "a source that has spent its window is answered with nothing"
        );
        assert_eq!(log.lines().len(), 1, "and nothing more is said");

        h.lane.inject_frame(tcp_syn_from(
            sibling_mac,
            sibling_ip,
            proxy_ip,
            40_000,
            PROXY_PORT,
        ));
        drive(&mut h.lane, 1).await;
        assert_eq!(
            h.lane.stack_outbound().len(),
            17,
            "the sibling is still answered"
        );
        assert_eq!(
            log.lines()[1],
            shared_line(
                refusal::NO_REGISTERED_ROW,
                proxy_ip,
                PROXY_PORT,
                sibling_ip,
                1
            ),
            "the sibling's refusal says its own line, on its own row"
        );
    }

    /// A window's count is never lost to the silence that ended it. The turn after the window
    /// passes says it, and a dropped stack says what its live windows still hold.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn stack_peer_says_a_silent_windows_count() {
        let (log, _guard) = capture_warn_lines();
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());
        let box_mac = EthernetAddress(MacAddr::for_switch_ip(box_ip).0);

        // Ten refused SYNs in one burst: one line at the first refusal, nine refusals unsaid.
        for port in 40_200u16..40_210 {
            h.lane
                .inject_frame(tcp_syn_from(box_mac, box_ip, proxy_ip, port, PROXY_PORT));
        }
        drive(&mut h.lane, 2).await;
        let opening = shared_line(refusal::NO_REGISTERED_ROW, proxy_ip, PROXY_PORT, box_ip, 1);
        assert_eq!(
            log.lines(),
            vec![opening.clone()],
            "the burst's window says its one line, at its first refusal"
        );

        // The silent window's count is said by the expiry sweep that `poll` drives.
        tokio::time::sleep(refusal::REFUSAL_WINDOW + Duration::from_millis(100)).await;
        drive(&mut h.lane, 1).await;
        let owed = shared_line(refusal::NO_REGISTERED_ROW, proxy_ip, PROXY_PORT, box_ip, 10);
        assert_eq!(
            log.lines(),
            vec![opening.clone(), owed.clone()],
            "the silent window's count is said once the window has passed"
        );

        for port in 40_210u16..40_213 {
            h.lane
                .inject_frame(tcp_syn_from(box_mac, box_ip, proxy_ip, port, PROXY_PORT));
        }
        drive(&mut h.lane, 2).await;
        let second = shared_line(refusal::NO_REGISTERED_ROW, proxy_ip, PROXY_PORT, box_ip, 1);
        assert_eq!(
            log.lines(),
            vec![opening.clone(), owed.clone(), second.clone()],
            "the next window opens with its own count, never the swept one's"
        );

        // Dropping the stack with a live window says the refusals no line has said.
        drop(h);
        let pending = shared_line(refusal::NO_REGISTERED_ROW, proxy_ip, PROXY_PORT, box_ip, 3);
        let lines = log.lines();
        assert_eq!(
            lines[..3],
            [opening, owed, second],
            "the two windows' own lines, in the order they were said"
        );
        assert!(
            lines.contains(&pending),
            "the dropped stack says the count its live window still held: {lines:?}"
        );
    }

    /// The reset is written from the leg's own MAC, not the MAC the frame was addressed to. A SYN
    /// can arrive addressed to the broadcast MAC, and a reset sourced from it is a frame no switch
    /// forwards.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn stack_peer_reset_source_is_leg_mac() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());
        let box_mac = EthernetAddress(MacAddr::for_switch_ip(box_ip).0);
        let leg_mac = MacAddr::for_switch_ip(proxy_ip).0;

        let mut syn = tcp_syn_from(box_mac, box_ip, proxy_ip, 40_000, PROXY_PORT);
        syn[0..6].copy_from_slice(&EthernetAddress::BROADCAST.0);
        h.lane.inject_frame(syn.clone());
        drive(&mut h.lane, 2).await;

        let outbound = h.lane.stack_outbound();
        assert_eq!(
            outbound.len(),
            1,
            "the refused SYN is answered with one reset and nothing else"
        );
        let eth = EthernetFrame::new_checked(&outbound[0]).expect("the peer sends ethernet");
        assert_eq!(
            eth.dst_addr(),
            box_mac,
            "the reset reaches the MAC that sent the SYN"
        );
        assert_eq!(
            eth.src_addr(),
            EthernetAddress(leg_mac),
            "the reset is written from the leg's own MAC"
        );
        assert_ne!(
            eth.src_addr(),
            EthernetAddress::BROADCAST,
            "the reset never claims the broadcast's MAC"
        );
        let segment = refusal::classify(&syn).expect("the SYN classifies");
        assert_eq!(
            outbound[0],
            refusal::refused_tcp_reset_from(leg_mac, &syn, &segment).expect("a SYN is answered"),
            "the leg writes the shared builder's reset, from its own MAC"
        );
    }

    /// The reset goes to the MAC that sent the claim, so the refusal reaches whoever claimed the
    /// address.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_syn_with_a_foreign_mac_is_reset_and_never_delivered() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());
        let foreign_mac = EthernetAddress([0x52, 0x54, 0x00, 0x99, 0x99, 0x99]);

        h.boxes.register(box_ip);
        drive(&mut h.lane, 2).await;
        let mark = h.lane.stack_outbound().len();

        h.lane.inject_frame(tcp_syn_from(
            foreign_mac,
            box_ip,
            proxy_ip,
            test_util::FIRST_CLIENT_PORT,
            PROXY_PORT,
        ));
        drive(&mut h.lane, 3).await;

        let outbound = h.lane.stack_outbound();
        assert_eq!(
            outbound.len(),
            mark + 1,
            "the refused SYN is answered with one reset and nothing else"
        );
        let eth = EthernetFrame::new_checked(&outbound[mark]).expect("the peer sends ethernet");
        assert_ne!(
            eth.dst_addr(),
            EthernetAddress::BROADCAST,
            "the peer never emits a broadcast frame"
        );
        assert_eq!(
            eth.dst_addr(),
            foreign_mac,
            "the reset reaches the MAC that sent the claim"
        );
        let ip = Ipv4Packet::new_checked(eth.payload()).expect("an IPv4 packet");
        let tcp = TcpPacket::new_checked(ip.payload()).expect("a TCP segment");
        let repr = TcpRepr::parse(
            &tcp,
            &IpAddress::Ipv4(ip.src_addr()),
            &IpAddress::Ipv4(ip.dst_addr()),
            &ChecksumCapabilities::default(),
        )
        .expect("the reset parses");
        assert_eq!(repr.control, TcpControl::Rst, "the answer is a reset");
        assert_eq!(repr.dst_port, test_util::FIRST_CLIENT_PORT);

        assert_eq!(
            h.acceptor.as_ref().expect("acceptor").connections(),
            0,
            "the refused SYN was never delivered"
        );
        assert_eq!(h.lane.pool_len(), 1, "the share stands, still listening");
    }

    /// The pin is asserted through the lane's accessor because a pin that outlived its row would
    /// answer the address's next occupant with the old MAC, and no frame on the lane would show it.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_reused_address_arrives_only_through_a_new_row() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_ip = Ipv4Addr::from(subnet.first_ptask());
        let box_mac = EthernetAddress(MacAddr::for_switch_ip(box_ip).0);

        h.boxes.register(box_ip);
        drive(&mut h.lane, 2).await;
        h.lane.add_box(box_ip);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[0].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;
        let a_flow = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 25).await;
        assert_eq!(h.lane.boxes()[0].flow_state(a_flow), State::Established);
        let delivered = h.acceptor.as_ref().expect("acceptor").accepted().len();
        assert_eq!(delivered, 1, "box A's flow was delivered");
        assert_eq!(
            h.lane.pinned_mac(box_ip),
            Some(box_mac),
            "the address carries a pin while its row stands"
        );

        h.boxes.withdraw(box_ip);
        drive(&mut h.lane, 10).await;
        assert_eq!(
            h.lane.boxes()[0].flow_state(a_flow),
            State::Closed,
            "the withdrawn row's flow was aborted"
        );
        assert_eq!(h.lane.pinned_mac(box_ip), None, "the pin went with the row");

        h.lane.inject_frame(tcp_syn(
            box_ip,
            proxy_ip,
            test_util::FIRST_CLIENT_PORT + 1,
            PROXY_PORT,
        ));
        drive(&mut h.lane, 3).await;
        assert_eq!(
            h.acceptor.as_ref().expect("acceptor").accepted().len(),
            delivered,
            "a frame from the withdrawn address was never delivered"
        );

        h.boxes.register(box_ip);
        drive(&mut h.lane, 2).await;
        let mark = h.lane.stack_outbound().len();
        let new_flow = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 30).await;
        let answer = read_flow(&mut h.lane, 0, new_flow, 8).await;
        assert!(
            answer.starts_with(b"source="),
            "the address's new occupant was delivered: {:?}",
            String::from_utf8_lossy(&answer)
        );
        assert_eq!(
            h.lane.pinned_mac(box_ip),
            Some(box_mac),
            "the new row's pin is the address's derived pair"
        );
        let accepted = h.acceptor.as_ref().expect("acceptor").accepted();
        assert_eq!(
            accepted.len(),
            delivered + 1,
            "one connection per admitted flow"
        );
        assert_eq!(
            accepted[1].source.addr,
            IpAddress::Ipv4(box_ip),
            "the delivery is from the address, as its new holder"
        );
        let mut saw_arp = false;
        for frame in &h.lane.stack_outbound()[mark..] {
            let eth = EthernetFrame::new_checked(frame).expect("the peer sends ethernet");
            assert_ne!(
                eth.dst_addr(),
                EthernetAddress::BROADCAST,
                "the peer never emits a broadcast frame"
            );
            assert_eq!(
                eth.dst_addr(),
                box_mac,
                "every frame is addressed to the address's switch-derived MAC"
            );
            if eth.ethertype() == EthernetProtocol::Arp {
                saw_arp = true;
                let arp = ArpPacket::new_checked(eth.payload()).expect("an ARP packet");
                assert_ne!(
                    arp.operation(),
                    ArpOperation::Request,
                    "the peer never emits an ARP request"
                );
            }
        }
        assert!(!saw_arp, "no ARP at all crosses the lane for this flow");
    }

    /// smoltcp gives an inbound SYN to the first socket in set order whose `accepts()` matches, and
    /// a listening socket accepts any SYN to the port. A retransmit that reached the interface
    /// would be taken by a free listener ahead of the socket holding the tuple, leaving the
    /// sibling's same-turn SYN with no socket.
    ///
    /// At cap 1, B connects first and A second. B's slot is then refreshed as a listener at the
    /// front of the set, so a free listener precedes A's held socket and a retransmit let through
    /// could not fall into A's own socket.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_retransmit_on_a_held_tuple_takes_no_siblings_listener() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        bring_up_two_boxes(&mut h).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_a = Ipv4Addr::from(subnet.first_ptask());
        let box_b = Ipv4Addr::from(subnet.first_ptask() + 1);

        let b_first = h.lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 5).await;
        let a_first = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 25).await;
        assert_eq!(
            h.lane.boxes()[0].flow_state(a_first),
            State::Established,
            "A holds its one connection"
        );
        assert_eq!(
            h.lane.boxes()[1].flow_state(b_first),
            State::Established,
            "B held its one connection first"
        );
        let delivered = h.acceptor.as_ref().expect("acceptor").accepted().len();
        assert_eq!(delivered, 2, "both connections were delivered");

        h.lane.boxes_mut()[1].close(b_first);
        drive(&mut h.lane, 30).await;
        assert!(
            matches!(
                h.lane.boxes()[1].flow_state(b_first),
                State::Closed | State::TimeWait
            ),
            "B's first flow ended and its slot came back"
        );
        assert_eq!(
            h.lane.pool_len(),
            2,
            "both shares stand: one listener, one held connection"
        );

        let b_second = h.lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 1).await;

        h.lane.inject_frame(tcp_syn(
            box_a,
            proxy_ip,
            test_util::FIRST_CLIENT_PORT,
            PROXY_PORT,
        ));
        drive(&mut h.lane, 40).await;

        let answer = read_flow(&mut h.lane, 1, b_second, 8).await;
        assert!(
            answer.starts_with(b"source="),
            "the sibling's same-turn SYN was delivered, not starved by A's \
             retransmit: {:?}",
            String::from_utf8_lossy(&answer)
        );
        assert_eq!(
            h.lane.boxes()[0].flow_state(a_first),
            State::Established,
            "A's held connection stands"
        );
        let accepted = h.acceptor.as_ref().expect("acceptor").accepted();
        assert_eq!(
            accepted.len(),
            delivered + 1,
            "one connection per admitted flow: B's second, and nothing for \
             the retransmit"
        );
        assert_eq!(
            accepted[2].source.addr,
            IpAddress::Ipv4(box_b),
            "the new delivery is the sibling's, from its own address"
        );
        let on_as_tuple = accepted
            .iter()
            .filter(|header| {
                header.source.addr == IpAddress::Ipv4(box_a)
                    && header.source.port == test_util::FIRST_CLIENT_PORT
            })
            .count();
        assert_eq!(
            on_as_tuple, 1,
            "A's own delivery is the only connection its tuple ever opened"
        );
    }

    /// The partition is reconciled before the screen, so a row registered in the same turn as its
    /// first SYN gets its own listener. Screened first, A's admitted SYN would find no socket and
    /// be reset as an unlistened port.
    #[cfg_attr(miri, ignore)]
    #[tokio::test]
    async fn a_row_registered_with_its_first_syn_takes_no_sibling_listener() {
        let (mut h, _proxy_sock, _token) = harness(1, Stall::None, true).await;
        let subnet = SwitchSubnet::default();
        let proxy_ip = subnet.box_egress_proxy_address();
        let box_a = Ipv4Addr::from(subnet.first_ptask());
        let box_b = Ipv4Addr::from(subnet.first_ptask() + 1);

        h.boxes.register(box_b);
        drive(&mut h.lane, 2).await;
        h.lane.add_box(box_a);
        h.lane.add_box(box_b);
        drive(&mut h.lane, 1).await;
        h.lane.boxes_mut()[1].arp_for(proxy_ip);
        drive(&mut h.lane, 3).await;
        let b_flow = h.lane.boxes_mut()[1].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 30).await;
        assert_eq!(
            h.lane.boxes()[1].flow_state(b_flow),
            State::Established,
            "B holds its cap's worth: one connection"
        );
        let delivered = h.acceptor.as_ref().expect("acceptor").accepted().len();
        assert_eq!(delivered, 1, "B's connection was delivered");

        let a_flow = h.lane.boxes_mut()[0].connect(proxy_ip, PROXY_PORT);
        drive(&mut h.lane, 2).await;

        h.boxes.register(box_a);
        drive(&mut h.lane, 30).await;

        let answer = read_flow(&mut h.lane, 0, a_flow, 8).await;
        assert!(
            answer.starts_with(b"source="),
            "the same-turn row's first SYN was delivered through its own \
             share: {:?}",
            String::from_utf8_lossy(&answer)
        );
        assert_eq!(
            h.lane.boxes()[1].flow_state(b_flow),
            State::Established,
            "B's connection stands"
        );
        let accepted = h.acceptor.as_ref().expect("acceptor").accepted();
        assert_eq!(accepted.len(), 2, "one connection per admitted flow");
        assert_eq!(accepted[1].source.addr, IpAddress::Ipv4(box_a));
        assert_eq!(
            accepted[0].source.addr,
            IpAddress::Ipv4(box_b),
            "B's delivery stands first"
        );
        assert_eq!(h.lane.pool_len(), 2, "both shares stand");
    }

    /// Layout: version, box id, source, destination, in network byte order.
    #[test]
    fn delivery_header_round_trips() {
        let source = IpEndpoint {
            addr: IpAddress::Ipv4(Ipv4Addr::new(100, 64, 0, 9)),
            port: 41_234,
        };
        let destination = IpEndpoint {
            addr: IpAddress::Ipv4(Ipv4Addr::new(100, 64, 255, 252)),
            port: PROXY_PORT,
        };
        let box_id: BoxId = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0x70, 0xcd, 0x80, 0x12, 0x34, 0x56, 0x78, 0x9a,
            0xbc, 0xef,
        ];
        let header = DeliveryHeader::for_flow(box_id, source, destination);
        let mut buf = Vec::new();
        header.emit_into(&mut buf);
        assert_eq!(buf.len(), DELIVERY_HEADER_LEN);
        assert_eq!(buf[0], DELIVERY_HEADER_VERSION);
        assert_eq!(&buf[1..17], &box_id);
        assert_eq!(&buf[17..21], &[100, 64, 0, 9]);
        assert_eq!(&buf[21..23], &41_234u16.to_be_bytes());
        assert_eq!(&buf[23..27], &[100, 64, 255, 252]);
        assert_eq!(&buf[27..29], &PROXY_PORT.to_be_bytes());
        assert_eq!(DeliveryHeader::parse(&buf), Some(header));
        assert_eq!(DeliveryHeader::parse(&buf[..buf.len() - 1]), None);
        assert_eq!(header.box_id, box_id);
    }
}
