//! The egress verdict for one frame, and the pure decisions and shared bounds beside it.
//!
//! Contains the frame summary and rule compiler, the source-address check, the DNS rebinding
//! intersection, the admission and reply-flow bounds both gates read, and the listen-publication
//! rules. A frame's admit-or-drop decision is the shared network kernel's. Nothing here touches
//! sockets, tasks or clocks, which lets the Kani harnesses exhaust the decisions.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::{DynamicIngress, EgressPolicy, IngressPolicy, IpProto};

/// Ethernet II header length: destination MAC (6) + source MAC (6) + `EtherType` (2).
const ETH_HDR: usize = 14;
/// `EtherType` for ARP.
const ETHERTYPE_ARP: u16 = 0x0806;
/// `EtherType` for IPv4.
const ETHERTYPE_IPV4: u16 = 0x0800;
/// `EtherType` for IPv6.
const ETHERTYPE_IPV6: u16 = 0x86DD;
/// The IPv4 protocol number for UDP.
pub const IPPROTO_UDP: u8 = 17;
/// The port DNS is served on: the resolver carve-out's port.
const DNS_PORT: u16 = 53;

/// The port the Box Egress Proxy's listener answers on. It must equal
/// `switch::bep_host::PROXY_PORT`, which this crate cannot depend on. A leg that disagrees with the
/// listener drops the credentialed box's connect.
pub const PROXY_LISTENER_PORT: u16 = 8118;

/// The IP protocol of the Box Egress Proxy's listener: TCP.
pub const PROXY_LISTENER_PROTOCOL: u8 = 6;

/// The port a `dns`-steered box opens TLS on at the proxy's address. The lane admits TCP to it,
/// only for a box that declared a credentialed upstream. UDP to it is dropped because the proxy has
/// no QUIC listener.
pub const PROXY_DIRECT_TLS_PORT: u16 = 443;

/// The DSCP value a VM guest's classifier writes on every IPv4 packet of a connection a box's
/// cgroup opened, so the host-side gate can tell a box's frame from the guest daemon's own. The
/// guest's table clears the field on every other packet. It is a mark, not proof, because root in the guest can write any frame. The host gate bounds a marked
/// frame from the node address by the rules it decides the cohort's frames by. The value is in RFC
/// 2474's pool 2 (`xxxx11`), kept for local use.
pub const BOX_COHORT_DSCP: u8 = 0b11_0111;

/// The Box Egress Proxy's listener on the switch a box attaches to. Only this (address, port,
/// protocol) triple is ever admitted. Every other frame to the address is dropped ahead of the
/// rules, for a box with no lane too, because a native host runs no gate beside the relay to refuse
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyListener {
    /// The proxy's address on the switch.
    pub addr: [u8; 4],
    /// The port the listener answers on ([`PROXY_LISTENER_PORT`]).
    pub port: u16,
    /// The protocol the listener speaks ([`PROXY_LISTENER_PROTOCOL`]):
    /// TCP, the protocol of the proxy's acceptor.
    pub proto: u8,
}

impl ProxyListener {
    /// The listener at `addr`, with the fixed port and protocol.
    #[must_use]
    pub fn at(addr: [u8; 4]) -> Self {
        Self {
            addr,
            port: PROXY_LISTENER_PORT,
            proto: PROXY_LISTENER_PROTOCOL,
        }
    }
}

/// The switch's own addresses for one box's verdict: the gateway, the host alias, the node address
/// and the Box Egress Proxy's peer. They are the machine's control surface, so they are subtracted
/// from whatever the box's `allow_subnets` admits, except at these port-scoped openings:
///
/// * The gateway at [`DNS_PORT`], over TCP or UDP. The frame falls through to the box's own rules.
///   Every other port at the gateway is dropped.
/// * The proxy's peer address, when the rules carry a [`ProxyListener`]. The listener arms ahead of
///   this set decide that address. Without a listener the address is dropped.
/// * The host alias at the ports of the configured host exposures. The frame falls through to the
///   box's own rules. With no exposure configured the alias has no opening.
/// * Interim: the hostname proxy's TCP port on the node address, while that proxy is served there.
///   The frame falls through to the box's own rules. The proxy checks every request against the
///   caller's rules, and the exposure this opening accepts is the proxy's HTTP/1.1 request parser,
///   reachable by any box whose rules admit the node address.
///
/// Every other port at the node address is dropped.
///
/// Attached by [`EgressRules::with_switch_own_addresses`] and absent from [`EgressRules::new`], so
/// the VM host's gate rows are compiled without it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchOwnAddresses {
    gateway: [u8; 4],
    host_alias: [u8; 4],
    node: [u8; 4],
    bep_peer: [u8; 4],
    host_exposure_ports: Vec<u16>,
    hostname_proxy_port: Option<u16>,
    /// Whether a gate past this leg decides the host alias against the current `[host-exposures]`
    /// table. The alias then opens at every TCP and UDP port, and the box's protocol and deny rules
    /// still decide first.
    host_alias_passed_on: bool,
}

impl SwitchOwnAddresses {
    /// The four addresses, with no host exposure configured: every frame to the host alias is
    /// dropped.
    #[must_use]
    pub fn new(gateway: [u8; 4], host_alias: [u8; 4], node: [u8; 4], bep_peer: [u8; 4]) -> Self {
        Self {
            gateway,
            host_alias,
            node,
            bep_peer,
            host_exposure_ports: Vec::new(),
            hostname_proxy_port: None,
            host_alias_passed_on: false,
        }
    }

    /// Passes the host alias on to the gate past this leg, which decides each flow against the
    /// current `[host-exposures]` table. This leg cannot read that table, so it opens the alias at
    /// every TCP and UDP port and admits it past an `allow_subnets` that does not cover it. The
    /// box's protocol and deny rules still decide first. The caller sets it only for a box that
    /// names the host, on a relay whose frames cross that gate.
    #[must_use]
    pub fn with_host_alias_passed_on(mut self) -> Self {
        self.host_alias_passed_on = true;
        self
    }

    /// Whether a frame to `dst` is the host alias passed on to the gate past this leg.
    #[must_use]
    pub fn passes_host_alias_on(&self, dst: [u8; 4]) -> bool {
        self.host_alias_passed_on && dst == self.host_alias
    }

    /// Sets the ports the host exposes over the host alias. Frames to them fall through to the
    /// box's own rules. Every other port at the alias is dropped.
    #[must_use]
    pub fn with_host_exposure_ports(mut self, ports: impl Into<Vec<u16>>) -> Self {
        self.host_exposure_ports = ports.into();
        self
    }

    /// Interim: opens TCP to `port` on the node address while the hostname proxy is served there.
    /// The frame falls through to the box's own rules. Every other frame to the node address is
    /// dropped. See [`SwitchOwnAddresses`] for the exposure this accepts.
    #[must_use]
    pub fn with_hostname_proxy_port(mut self, port: u16) -> Self {
        self.hostname_proxy_port = Some(port);
        self
    }

    /// Why the switch's own addresses drop this frame, or `None` when it sits at an opening and
    /// falls through to the box's own rules.
    #[must_use]
    pub fn drop_reason(
        &self,
        dst_port: u16,
        dst: [u8; 4],
        proto: u8,
        listener: Option<ProxyListener>,
    ) -> Option<DropReason> {
        let reason = DropReason::InfrastructureDestination { dst, proto };
        if dst == self.gateway {
            // The resolver's port over UDP, or over TCP when the answer truncates. A protocol with
            // no port to name one by points at the switch itself, and a frame with no readable port
            // has `dst_port` 0, so both are dropped.
            let resolver_query =
                (proto == IPPROTO_TCP || proto == IPPROTO_UDP) && dst_port == DNS_PORT;
            (!resolver_query).then_some(reason)
        } else if dst == self.node {
            let hostname_proxy = proto == IPPROTO_TCP && self.hostname_proxy_port == Some(dst_port);
            (!hostname_proxy).then_some(reason)
        } else if dst == self.bep_peer
            && listener.is_none_or(|listener| listener.addr != self.bep_peer)
        {
            // The listener arms ahead of this set decide the peer address for every rule set that
            // carries a listener. With none compiled no lane exists to open it.
            Some(reason)
        } else if dst == self.host_alias
            && !self.host_exposure_ports.contains(&dst_port)
            && !(self.host_alias_passed_on && (proto == IPPROTO_TCP || proto == IPPROTO_UDP))
        {
            // A box that names the host has its TCP and UDP frames to the alias passed on to the VM
            // host daemon's gate. Any other protocol has no port for an exposure to name.
            Some(reason)
        } else {
            None
        }
    }
}

/// How long an address a DNS reply admitted stays admitted, from the reply the box's own lookup
/// received. The host-side table and the in-VM precision copy both read this window, so a pin
/// cannot outlive its window on one leg while it lives on in the other. The window is fixed, not
/// derived from the reply's TTL, and [`DNS_FLOW_IDLE_CAP`] covers established flows.
pub const DNS_ADMISSION_WINDOW: Duration = Duration::from_mins(5);

/// The most addresses one name may hold admitted at once, failing closed. A reply past the cap has
/// its tail refused, so a hostile answer cannot grow the box's grant. Admissions whose window has
/// passed are released before the cap is spent, so a name whose address set rotates keeps its
/// grant. Both admission tables read this cap.
pub const DNS_MAX_ADDRESSES_PER_NAME: usize = 32;

/// How long a pin the box used keeps its admitted destination past the window. The first frame a
/// pin admits establishes the flow, and the flow keeps its destination until a FIN or RST, or until
/// nothing has ridden it for this long. It is also the only release a UDP flow gets, because UDP
/// carries no close signal. Both admission tables read this cap.
pub const DNS_FLOW_IDLE_CAP: Duration = Duration::from_hours(24);

/// How many flows one box holds open through its pins, failing closed. A new flow that finds the
/// table full is admitted by the window its first frame is inside and not retained. Idle entries
/// are swept before the cap is spent. Only the host-side table has this bound, because its entries
/// are the host daemon's memory, while the in-VM copy's growth is contained by the VM.
pub const DNS_MAX_FLOWS_PER_BOX: usize = 4096;

/// How many of one box's DNS queries the host-side admission table holds outstanding, failing
/// closed. A query past the cap is not recorded, so no reply can match it and no answer to it pins.
pub const DNS_OUTSTANDING_QUERY_CAP: usize = 16;

/// How long the host-side admission table holds one of a box's outstanding queries. The entry only
/// pairs a reply with its question, and a resolver's whole retransmission budget fits inside this.
/// A reply after expiry is unsolicited and passes through unpinned.
pub const DNS_QUERY_EXPIRY: Duration = Duration::from_secs(30);

/// The IPv4 protocol number for TCP.
pub const IPPROTO_TCP: u8 = 6;

/// TCP control flags read from the L4 header. A connect is a bare SYN and every mid-stream segment
/// carries ACK. An RST from either end ends a flow at once. A FIN half-closes its sender's side: a
/// lost segment is sent again behind it and the last ACK comes after it, so the flow's record
/// outlives it ([`REPLY_TCP_CLOSING_WINDOW`], [`REPLY_TCP_CLOSED_WINDOW`]).
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

/// How long a UDP inbound flow's record admits the box's answer before the box has answered on it.
/// UDP carries no close, so the first datagram the gate delivers to an admitted port opens a
/// window. If the box sends nothing back before it passes, a later answer is a new connection the
/// box's own rules must decide. Both gates read this window, so a record cannot die on one gate
/// while its reply still passes on the other. The reply timers stay short because the record is
/// the one thing that admits a frame the box's rules do not.
pub const REPLY_UDP_UNREPLIED_WINDOW: Duration = Duration::from_secs(30);

/// How long a UDP inbound flow's record keeps admitting the box's answer after the box has answered
/// on it. The first answer moves the record onto this window and every later answer refreshes it,
/// so the box's own traffic keeps its replies admitted. A shorter window would sever a live
/// exchange and make a deny-all box's published UDP port a one-shot.
pub const REPLY_UDP_REPLIED_WINDOW: Duration = Duration::from_mins(5);

/// How long a TCP inbound flow's record keeps admitting after any segment in either direction,
/// until the box sends a FIN.
pub const REPLY_TCP_IDLE_CAP: Duration = Duration::from_mins(5);

/// How long a TCP inbound flow's record keeps admitting after the box's FIN, and after each later
/// segment until the client has sent its FIN too. The box sends lost segments again behind its
/// FIN, so a record that ended there would leave the client waiting for bytes the gate refuses.
/// Both gates read this window. The host's gate also holds a flow only the client closed to it.
pub const REPLY_TCP_CLOSING_WINDOW: Duration = Duration::from_mins(2);

/// How long a TCP inbound flow's record keeps admitting after both sides have sent a FIN, for the
/// box's last ACK and for what it sends again. Both FINs sent does not mean both arrived: behind a
/// client that closed first, a lost segment of the answer is sent again after the box's FIN, at
/// about 0.2, 0.6, 1.4, 3, 6, 13, 25 and 51 seconds. No later segment extends it, so it is as long
/// as Linux keeps its own closed connection (`TIME_WAIT`, 60 s). Both gates read this window.
pub const REPLY_TCP_CLOSED_WINDOW: Duration = Duration::from_mins(1);

/// How many inbound flows one box holds records for, failing closed. A new inbound flow that finds
/// the table full is refused at ingress: the opening frame is not delivered, so the client's
/// connect fails. Recorded flows keep refreshing. Expired records are swept before the cap is
/// spent, at most once per [`REPLY_FLOW_SWEEP_INTERVAL`]. Both gates read this cap. In this table
/// a record the box has closed then gives its place to a new flow; the host's gate refuses instead.
pub const REPLY_MAX_FLOWS_PER_BOX: usize = 1024;

/// How often a box's reply-flow table is swept when it is at its cap, so a flood of inbound flows
/// past the cap cannot make the sweep the relay's hot path.
pub const REPLY_FLOW_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Which L2 family a frame belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameFamily {
    /// ARP: address resolution, a declared path for every box.
    Arp,
    /// IPv4: the one family the rules decide.
    Ipv4,
    /// IPv6: no v1 admission path exists, so it is dropped as a family.
    Ipv6,
    /// An `EtherType` v1 declares no admission path for, carried raw — VLAN
    /// tags (0x8100) included, since a VLAN-tagged IPv4 frame is not an
    /// IPv4 frame to this header reader.
    UndeclaredFamily(u16),
    /// Too short to carry the header the family decision, the rule match or the lease check reads:
    /// under 14 bytes there is no `EtherType`, an IPv4 frame under 34 bytes has no readable IPv4
    /// header, and an ARP frame too short to hold four bytes of sender protocol address at its
    /// declared `hlen` has no readable source. Never admitted.
    Truncated,
}

/// The facts of one frame the egress verdict decides on, extracted by [`summarize`]. It owns its
/// data, so the decision is a pure function of this value and the box's [`EgressRules`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameSummary {
    family: FrameFamily,
    /// The source address the frame carries: an IPv4 frame's header source, or an ARP frame's
    /// sender protocol address whatever protocol type the frame claims. `None` for IPv6, an
    /// undeclared family, or a frame too short to read.
    src: Option<[u8; 4]>,
    /// The IPv4 destination address, when the frame carries one.
    dst: Option<[u8; 4]>,
    /// The IPv4 protocol number, when the frame carries one.
    proto: Option<u8>,
    /// The L4 destination port, or `0` when there is none to read — a
    /// non-first fragment or a truncated L4 header. `0` can never equal
    /// [`DNS_PORT`], so the missing port fails the resolver carve-out
    /// closed rather than opening it.
    dst_port: u16,
    /// The IPv4 header's DSCP field, `0` when the frame carries none.
    dscp: u8,
}

impl FrameSummary {
    /// The frame's family.
    #[must_use]
    pub fn family(&self) -> FrameFamily {
        self.family
    }

    /// The source address the frame carries, `None` when it carries no readable one.
    #[must_use]
    pub fn source(&self) -> Option<[u8; 4]> {
        self.src
    }

    /// The IPv4 destination address, when the frame carries one.
    #[must_use]
    pub fn destination(&self) -> Option<[u8; 4]> {
        self.dst
    }

    /// The IPv4 protocol number, when the frame carries one.
    #[must_use]
    pub fn protocol(&self) -> Option<u8> {
        self.proto
    }

    /// The L4 destination port, `0` when the frame carries none readable.
    #[must_use]
    pub fn destination_port(&self) -> u16 {
        self.dst_port
    }

    /// Whether a VM guest's classifier marked the frame as a box's own:
    /// an IPv4 frame whose DSCP field is [`BOX_COHORT_DSCP`].
    #[must_use]
    pub fn box_cohort_marked(&self) -> bool {
        self.family == FrameFamily::Ipv4 && self.dscp == BOX_COHORT_DSCP
    }
}

/// Extracts the verdict's inputs from one Ethernet II frame. Pure and
/// allocation-free: every read is bounds-checked before it happens, so a
/// truncated or hostile frame yields [`FrameFamily::Truncated`] (or a
/// family with no address) rather than an out-of-bounds read.
#[must_use]
pub fn summarize(frame: &[u8]) -> FrameSummary {
    let none = |family| FrameSummary {
        family,
        src: None,
        dst: None,
        proto: None,
        dst_port: 0,
        dscp: 0,
    };
    if frame.len() < ETH_HDR {
        return none(FrameFamily::Truncated);
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let family = match ethertype {
        ETHERTYPE_ARP => {
            // The sender protocol address is the frame's source. It sits `hlen` bytes of sender
            // hardware into the ARP payload, behind 8 bytes of fixed header, so the offset is
            // bounds-checked before use. The protocol type the frame claims is not consulted, so an
            // ARP claiming a protocol other than IPv4 cannot announce an address unchecked. A frame
            // too short to carry four bytes of sender address at its own `hlen` has no readable
            // source and is truncated, not admitted.
            if frame.len() < ETH_HDR + 8 {
                return none(FrameFamily::Truncated);
            }
            let hlen = frame[ETH_HDR + 4] as usize;
            let spa = ETH_HDR + 8 + hlen;
            if frame.len() < spa + 4 {
                return none(FrameFamily::Truncated);
            }
            return FrameSummary {
                family: FrameFamily::Arp,
                src: Some([frame[spa], frame[spa + 1], frame[spa + 2], frame[spa + 3]]),
                dst: None,
                proto: None,
                dst_port: 0,
                dscp: 0,
            };
        }
        ETHERTYPE_IPV6 => return none(FrameFamily::Ipv6),
        ETHERTYPE_IPV4 => FrameFamily::Ipv4,
        _ => return none(FrameFamily::UndeclaredFamily(ethertype)),
    };
    let ip = &frame[ETH_HDR..];
    if ip.len() < 20 {
        return none(FrameFamily::Truncated);
    }
    // IHL is in 32-bit words. The L4 destination port sits at its end, on a first fragment only.
    // Otherwise `dst_port` stays 0, which keeps the resolver carve-out closed.
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let frag_offset = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
    let dst_port = if ihl >= 20 && frag_offset == 0 && ip.len() >= ihl + 4 {
        u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]])
    } else {
        0
    };
    FrameSummary {
        family,
        src: Some([ip[12], ip[13], ip[14], ip[15]]),
        dst: Some([ip[16], ip[17], ip[18], ip[19]]),
        proto: Some(ip[9]),
        dst_port,
        dscp: ip[1] >> 2,
    }
}

/// An IPv4 subnet as declared in an egress rule, in the `a.b.c.d/n` spelling [`EgressPolicy`]
/// validates at launch.
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    /// The network address, in wire byte order.
    addr: [u8; 4],
    /// The prefix length, `0..=32`.
    prefix: u8,
}

impl Ipv4Cidr {
    /// Parses `a.b.c.d/n` (prefix at most `/32`). Returns `None` for anything else, including an
    /// IPv6 CIDR, which could never match because IPv6 frames are dropped as a family.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let (addr, prefix) = s.split_once('/')?;
        let prefix = prefix.parse::<u8>().ok()?;
        if prefix > 32 {
            return None;
        }
        let addr = addr.parse::<std::net::Ipv4Addr>().ok()?;
        Some(Self {
            addr: addr.octets(),
            prefix,
        })
    }

    /// Whether `ip` falls inside this subnet. Panic-free for every `prefix` the type can hold, a
    /// symbolic one in a proof included, because the shift is guarded at both ends.
    #[must_use]
    pub fn contains(&self, ip: [u8; 4]) -> bool {
        let mask = match self.prefix {
            0 => 0,
            32.. => u32::MAX,
            p => u32::MAX << (32 - p),
        };
        (u32::from_be_bytes(ip) & mask) == (u32::from_be_bytes(self.addr) & mask)
    }

    /// The single-address `/32` of one address.
    #[must_use]
    pub fn exact(addr: [u8; 4]) -> Self {
        Self { addr, prefix: 32 }
    }
}

/// A box's compiled egress rules: the three declaration dimensions of an [`EgressPolicy`], plus the
/// resolver the carve-out admits and the box's lease, the one source its frames may carry.
///
/// Each dimension is `None` to allow all and `Some(list)` to allow exactly the listed entries, so
/// deny-all is `Some(vec![])` on every dimension. The resolver carve-out keeps a deny-all box
/// resolving.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressRules {
    /// Allowed IPv4 protocol numbers; `None` allows all.
    allow_protocols: Option<Vec<u8>>,
    /// Allowed destination subnets; `None` allows all.
    allow_subnets: Option<Vec<Ipv4Cidr>>,
    /// Denied destination subnets, subtracted from the allowed set; `None`
    /// denies nothing.
    deny_subnets: Option<Vec<Ipv4Cidr>>,
    /// The address of the resolver Minimal owns for this box (the switch
    /// gateway), which the carve-out admits at [`DNS_PORT`] under any
    /// declaration.
    resolver: [u8; 4],
    /// The Box Egress Proxy's listener on the switch, or `None` for a compile that knows no proxy,
    /// where no address is dropped and no listener admitted. The address is carried for a lane-less
    /// box too, because the drop at it is the relay's own: a native host runs no gate beside the
    /// relay. The listener is admitted beside the rules only for a box that declared the lane
    /// (`credentialed_upstream`). Every other frame to the address is dropped ahead of the rules.
    proxy: Option<ProxyListener>,
    /// Whether this box declared a credentialed upstream ([`crate::CredentialedUpstream`]), the one
    /// thing that opens the listener in `proxy`. No egress rule stands in for it, so a lane-less
    /// box's frame to the listener is dropped like any other frame to the proxy's address.
    credentialed_upstream: bool,
    /// The box's lease on the switch, the one source address its frames may carry.
    lease: [u8; 4],
    /// The switch's own addresses, subtracted from whatever the CIDR dimensions admit
    /// ([`SwitchOwnAddresses`]). `None` subtracts nothing: the VM host's gate rows are compiled
    /// this way and decide by their own copies.
    switch_own: Option<SwitchOwnAddresses>,
}

impl EgressRules {
    /// Assembles a rule set from its dimensions, the shape [`EgressRules::from_policy`]
    /// compiles. It knows no Box Egress Proxy, so no address is dropped
    /// and no listener admitted. The compile attaches one through [`Self::with_box_egress_proxy`]
    /// or [`Self::with_credentialed_upstream`].
    #[must_use]
    pub fn new(
        allow_protocols: Option<Vec<u8>>,
        allow_subnets: Option<Vec<Ipv4Cidr>>,
        deny_subnets: Option<Vec<Ipv4Cidr>>,
        resolver: [u8; 4],
        lease: [u8; 4],
    ) -> Self {
        Self {
            allow_protocols,
            allow_subnets,
            deny_subnets,
            resolver,
            proxy: None,
            credentialed_upstream: false,
            lease,
            switch_own: None,
        }
    }

    /// Compiles a session's egress policy into rules. An absent policy allows all on every
    /// dimension, and a declared dimension keeps only the entries that parse. `resolver` is the
    /// switch gateway's address and `lease` the box's own address on the switch.
    #[must_use]
    pub fn from_policy(policy: Option<&EgressPolicy>, resolver: [u8; 4], lease: [u8; 4]) -> Self {
        let Some(policy) = policy else {
            return Self::new(None, None, None, resolver, lease);
        };
        let allow_protocols: Option<Vec<u8>> = policy
            .allow_protocols
            .as_ref()
            .map(|list| list.iter().map(|proto| wire_number(*proto)).collect());
        let subnets = |entries: &Option<Vec<String>>| -> Option<Vec<Ipv4Cidr>> {
            entries.as_ref().map(|list| {
                list.iter()
                    .filter_map(|cidr| Ipv4Cidr::parse(cidr))
                    .collect()
            })
        };
        Self::new(
            allow_protocols,
            subnets(&policy.allow_subnets),
            subnets(&policy.deny_subnets),
            resolver,
            lease,
        )
    }

    /// The address of the resolver this box's carve-out is keyed to.
    #[must_use]
    pub fn resolver(&self) -> [u8; 4] {
        self.resolver
    }

    /// Marks the switch as carrying a node-local Box Egress Proxy at `proxy`. Every frame to that
    /// address that the box's lane did not admit is dropped ahead of the box's rules, for a
    /// lane-less box as for a laned one, because a native host runs no gate beside the relay. The
    /// compile hands over the address alone. The port and protocol travel with it in
    /// [`ProxyListener`], so the verdict matches the whole triple and never the bare address.
    #[must_use]
    pub fn with_box_egress_proxy(mut self, proxy: [u8; 4]) -> Self {
        self.proxy = Some(ProxyListener::at(proxy));
        self
    }

    /// Like [`Self::with_box_egress_proxy`], and marks the box as having declared a credentialed
    /// upstream, so its frames to the proxy's listener are admitted beside the rules. The compile
    /// of a whole session policy calls it, because only that holds both the declaration and the
    /// switch subnet the address is drawn from.
    #[must_use]
    pub fn with_credentialed_upstream(mut self, proxy: [u8; 4]) -> Self {
        self.proxy = Some(ProxyListener::at(proxy));
        self.credentialed_upstream = true;
        self
    }

    /// Attaches the switch's own addresses, subtracted from whatever the box's `allow_subnets`
    /// admits except at the openings listed on [`SwitchOwnAddresses`]. The set is the relay's own,
    /// so no declaration, allow list or DNS pin can turn one of these addresses back into a
    /// destination. A rule set compiled without this call subtracts nothing.
    #[must_use]
    pub fn with_switch_own_addresses(mut self, own: SwitchOwnAddresses) -> Self {
        self.switch_own = Some(own);
        self
    }

    /// The compiled `allow_subnets`, `None` when the dimension allows all. The rebinding
    /// intersection reads it as the RFC 1918 exemption's signal: private space is admitted for a
    /// name only where the box's own address declaration covers it.
    #[must_use]
    pub fn allow_subnets(&self) -> Option<&[Ipv4Cidr]> {
        self.allow_subnets.as_deref()
    }

    /// The compiled `deny_subnets`, `None` when nothing is denied. The rebinding intersection
    /// subtracts it from every resolved answer.
    #[must_use]
    pub fn deny_subnets(&self) -> Option<&[Ipv4Cidr]> {
        self.deny_subnets.as_deref()
    }

    /// The box's lease — the one source address its frames may carry.
    #[must_use]
    pub fn lease(&self) -> [u8; 4] {
        self.lease
    }

    /// The compiled `allow_protocols` as IPv4 protocol numbers, `None` when the dimension allows
    /// all.
    #[must_use]
    pub fn allow_protocols(&self) -> Option<&[u8]> {
        self.allow_protocols.as_deref()
    }

    /// The Box Egress Proxy's listener on the switch, `None` for a compile that knows no proxy.
    #[must_use]
    pub fn proxy(&self) -> Option<ProxyListener> {
        self.proxy
    }

    /// Whether the box declared a credentialed upstream, the one thing that opens the listener in
    /// [`Self::proxy`].
    #[must_use]
    pub fn credentialed_upstream(&self) -> bool {
        self.credentialed_upstream
    }

    /// The switch's own addresses, `None` for a rule set compiled without them.
    #[must_use]
    pub fn switch_own(&self) -> Option<&SwitchOwnAddresses> {
        self.switch_own.as_ref()
    }
}

/// An [`IpProto`]'s IPv4 wire number.
fn wire_number(proto: IpProto) -> u8 {
    proto.wire_number()
}

/// The egress verdict for one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameVerdict {
    /// The frame is declared: write it on.
    Admit,
    /// The frame is not declared: drop it without answering. A drop is not a reset.
    Drop(DropReason),
}

/// Why a frame was dropped, carrying what the rate-limited warning names so the relay can log the
/// drop without re-deriving it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// The frame's source is not the lease the relay was attached with — a
    /// spoofed or foreign source, rejected before any family or rule is
    /// consulted.
    ForeignSource {
        /// The source address the frame carried.
        src: [u8; 4],
        /// The lease the frame's source had to be.
        lease: [u8; 4],
    },
    /// IPv6: dropped as a family, no v1 admission path.
    Ipv6,
    /// An `EtherType` no admission path is declared for, carried raw.
    UndeclaredFamily(u16),
    /// Too short to read the header a rule match needs. Never declared.
    Truncated,
    /// The L4 protocol is not among `allow_protocols`.
    UndeclaredProtocol {
        /// The frame's IPv4 protocol number.
        proto: u8,
    },
    /// The destination is in `deny_subnets`.
    DeniedSubnet {
        /// The frame's IPv4 destination address.
        dst: [u8; 4],
        /// The frame's IPv4 protocol number.
        proto: u8,
    },
    /// The destination is the Box Egress Proxy's address and the box's lane did not admit the
    /// frame: another port, another protocol, or the listener's own triple from a box that declared
    /// no upstream.
    UncredentialedProxyDestination {
        /// The frame's IPv4 destination address: the proxy's.
        dst: [u8; 4],
        /// The frame's IPv4 protocol number.
        proto: u8,
    },
    /// The destination is not in `allow_subnets`.
    UndeclaredSubnet {
        /// The frame's IPv4 destination address.
        dst: [u8; 4],
        /// The frame's IPv4 protocol number.
        proto: u8,
    },
    /// The destination is one of the switch's own addresses the rules carry, and not at an opening:
    /// the gateway outside the resolver's port, the node address outside the hostname proxy's port,
    /// the proxy's peer when no listener opened it, or the host alias outside the configured
    /// exposures.
    InfrastructureDestination {
        /// The frame's IPv4 destination address: the switch's own.
        dst: [u8; 4],
        /// The frame's IPv4 protocol number.
        proto: u8,
    },
}

impl DropReason {
    /// The rule that dropped the frame: the rate-limit key and the
    /// warning's `rule_matched` field.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        match self {
            Self::ForeignSource { .. } => "egress-foreign-source",
            Self::Ipv6 => "egress-ipv6",
            Self::UndeclaredFamily(_) => "egress-undeclared-ethertype",
            Self::Truncated => "egress-truncated-ipv4",
            Self::UndeclaredProtocol { .. } => "egress-undeclared-protocol",
            Self::DeniedSubnet { .. } => "egress-denied-subnet",
            Self::UncredentialedProxyDestination { .. } => {
                "egress-uncredentialed-proxy-destination"
            }
            Self::UndeclaredSubnet { .. } => "egress-undeclared-subnet",
            Self::InfrastructureDestination { .. } => "egress-infrastructure-destination",
        }
    }

    /// The frame's IPv4 destination address, when the drop carries one.
    #[must_use]
    pub fn destination(&self) -> Option<[u8; 4]> {
        match self {
            Self::ForeignSource { .. }
            | Self::Ipv6
            | Self::UndeclaredFamily(_)
            | Self::Truncated
            | Self::UndeclaredProtocol { .. } => None,
            Self::DeniedSubnet { dst, .. }
            | Self::UncredentialedProxyDestination { dst, .. }
            | Self::UndeclaredSubnet { dst, .. }
            | Self::InfrastructureDestination { dst, .. } => Some(*dst),
        }
    }

    /// The frame's IPv4 protocol number, when the drop carries one.
    #[must_use]
    pub fn protocol(&self) -> Option<u8> {
        match self {
            Self::UndeclaredProtocol { proto }
            | Self::DeniedSubnet { proto, .. }
            | Self::UncredentialedProxyDestination { proto, .. }
            | Self::UndeclaredSubnet { proto, .. }
            | Self::InfrastructureDestination { proto, .. } => Some(*proto),
            Self::ForeignSource { .. }
            | Self::Ipv6
            | Self::UndeclaredFamily(_)
            | Self::Truncated => None,
        }
    }
}

/// Whether a frame's source is foreign, an address other than `lease`. `Some(reason)` when the
/// frame must be rejected. `None` when it carries the lease or no readable source (IPv6, an
/// undeclared family, a truncated frame), none of which the shared decision admits either way. An ARP
/// frame's source is its sender protocol address whatever protocol type it claims, so ARP cannot
/// announce a foreign address.
#[must_use]
pub fn foreign_source(summary: &FrameSummary, lease: [u8; 4]) -> Option<DropReason> {
    let src = summary.src?;
    (src != lease).then_some(DropReason::ForeignSource { src, lease })
}

/// The infrastructure deny set of the DNS rebinding intersection: the ranges an answer may never be
/// admitted into, whatever the box's own rules say.
///
/// Three classes:
///
/// * **Fixed**: link-local (with the metadata services in it), loopback, this-host `0.0.0.0/8`,
///   multicast, the reserved block `240.0.0.0/4`, broadcast, and the gateway's two addresses as
///   `/32`s. Refused for every name, a box-zone name included, so even a subverted zone answer
///   cannot reach the metadata service or loopback. `host.min.internal` resolves for the box but is
///   never pinned as reach.
/// * **The plane**: `100.64.0.0/10`, the space the switch fabric draws its subnets from. Refused
///   for answers to names outside the box zone, so no ordinary name can name a box, the gateway or
///   the daemon. It is the only range a box-zone answer is admitted in, because a zone name names a
///   sibling's lease.
/// * **RFC 1918**: private space, refused unless the box's `egress.allow_subnets` covers the
///   answer, so a name rule cannot become a way around an undeclared range.
///
/// Owned outright, which keeps [`rebinding_admits`] a pure function over owned addresses and CIDRs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfrastructureDenySet {
    /// Ranges refused under every declaration, for every name.
    fixed: Vec<Ipv4Cidr>,
    /// The switch-fabric plane, the one range a box-zone answer is admitted
    /// in: it refuses every answer outside the zone, and every
    /// zone answer outside it.
    plane: Ipv4Cidr,
    /// RFC 1918 space, refused unless `allow_subnets` covers the answer.
    rfc1918: Vec<Ipv4Cidr>,
}

impl InfrastructureDenySet {
    /// The set for one box's attach, with the gateway's `resolver` and `host_alias` as `/32`s. Both
    /// lie inside the plane today and are named individually so the set still refuses them if the
    /// plane is renumbered.
    ///
    /// # Panics
    ///
    /// Never: every range is a constant that parses.
    #[must_use]
    pub fn new(resolver: [u8; 4], host_alias: [u8; 4]) -> Self {
        let cidr = |s: &'static str| Ipv4Cidr::parse(s).expect("a constant CIDR parses");
        Self {
            fixed: vec![
                cidr("169.254.0.0/16"),
                cidr("127.0.0.0/8"),
                // `0.0.0.0` names the host itself.
                cidr("0.0.0.0/8"),
                cidr("224.0.0.0/4"),
                // Broadcast is named on its own so the set still refuses it if the reserved block
                // is re-scoped.
                cidr("240.0.0.0/4"),
                cidr("255.255.255.255/32"),
                Ipv4Cidr::exact(resolver),
                Ipv4Cidr::exact(host_alias),
            ],
            plane: cidr("100.64.0.0/10"),
            rfc1918: vec![
                cidr("10.0.0.0/8"),
                cidr("172.16.0.0/12"),
                cidr("192.168.0.0/16"),
            ],
        }
    }

    /// Adds a second host address the switch maps to the host loopback, as a `/32` in the fixed
    /// class. A carved switch maps the documented host literal beside its own alias, so no name may
    /// resolve to it.
    #[must_use]
    pub fn with_host_literal(mut self, literal: [u8; 4]) -> Self {
        self.fixed.push(Ipv4Cidr::exact(literal));
        self
    }
}

/// The IPv6 half of the infrastructure deny set. It decides nothing, because no IPv6 admission path
/// exists and no IPv6 address is ever admitted. The IPv4-mapped space is the one class through
/// which a dual-stack answer could reach IPv4 infrastructure. The entries are `a::/n` strings
/// because there is no IPv6 CIDR type, and the test at the bottom of this file checks that each one
/// parses.
pub const IPV6_INFRASTRUCTURE_DENY_RANGES: &[&str] = &["::/128", "::1/128", "::ffff:0:0/96"];

/// Why the rebinding intersection refused one resolved address, carrying the rule its rate-limited
/// warning is keyed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebindingRefusal {
    /// The answer lies in the box's `deny_subnets`: a declared deny is
    /// subtractive from every admission path, a name rule included.
    DeniedSubnet,
    /// The answer lies in the infrastructure deny set: a fixed range, or
    /// RFC 1918 the box's `allow_subnets` does not cover.
    Infrastructure,
}

impl RebindingRefusal {
    /// The rule that refused the answer: the rate-limit key and the warning's
    /// `rule_matched` field.
    #[must_use]
    pub fn rule(&self) -> &'static str {
        match self {
            Self::DeniedSubnet => "dns-rebinding-denied-subnet",
            Self::Infrastructure => "dns-rebinding-infrastructure",
        }
    }
}

/// The DNS rebinding intersection's decision for one resolved address: `Ok(())` exactly when
/// nothing refuses it.
///
/// `box_zone` marks the answer as one to a name in the box zone (`*.min.internal`), which is
/// expected to name a sibling's switch lease. The fabric plane is carved out for it and no other
/// range is: a zone answer is admitted inside the plane and nowhere else, whatever `allow_subnets`
/// covers, and an answer to any other name is refused inside it. The fixed ranges refuse every
/// answer, zone or not.
///
/// The checks run in this order: the box's `deny_subnets` (a declared deny outranks every
/// allowance), the fixed ranges, the plane, then RFC 1918 under the `allow_subnets` exemption. An
/// undeclared `allow_subnets` (`None`) counts as covering the answer, so the name path opens with
/// the box's open address dimension.
///
/// Admitted means *may be* admitted. Whether a survivor becomes reach is the caller's decision. The
/// daemon's gate pins a declared name's answers and never a zone answer, whose reach is decided by
/// the connecting box's declared subnets at connection time.
///
/// Pure over owned addresses and CIDRs, with no resolver, so the Kani harness can exhaust it.
///
/// # Errors
///
/// [`RebindingRefusal`] when a deny or the infrastructure set names the answer.
pub fn rebinding_admits(
    answer: [u8; 4],
    box_zone: bool,
    allow: Option<&[Ipv4Cidr]>,
    deny: Option<&[Ipv4Cidr]>,
    infrastructure: &InfrastructureDenySet,
) -> Result<(), RebindingRefusal> {
    if let Some(denied) = deny
        && denied.iter().any(|cidr| cidr.contains(answer))
    {
        return Err(RebindingRefusal::DeniedSubnet);
    }
    if infrastructure
        .fixed
        .iter()
        .any(|cidr| cidr.contains(answer))
    {
        return Err(RebindingRefusal::Infrastructure);
    }
    // Outside the box zone the plane refuses every answer. Inside it the plane is the whole of a
    // zone answer's reach, so an answer anywhere else is infrastructure, `allow_subnets` covering
    // it or not.
    if box_zone != infrastructure.plane.contains(answer) {
        return Err(RebindingRefusal::Infrastructure);
    }
    if infrastructure
        .rfc1918
        .iter()
        .any(|cidr| cidr.contains(answer))
        && !allow.is_none_or(|list| list.iter().any(|cidr| cidr.contains(answer)))
    {
        return Err(RebindingRefusal::Infrastructure);
    }
    Ok(())
}

/// [`rebinding_intersection`]'s split of one name's resolved addresses:
/// which may be admitted, and which are refused with the reason to log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RebindingSplit {
    /// The addresses that may be admitted for the admission window, in the
    /// order the answer carried them.
    pub admitted: Vec<[u8; 4]>,
    /// The refused addresses, each with the rule that refused it, in the
    /// order the answer carried them.
    pub refused: Vec<([u8; 4], RebindingRefusal)>,
}

/// Splits one name's resolved addresses by [`rebinding_admits`] into the addresses that may be
/// admitted and the refusals to log, each in the order the answer carried them. `box_zone` passes
/// through. The daemon calls it once per DNS reply.
#[must_use]
pub fn rebinding_intersection(
    answers: &[[u8; 4]],
    box_zone: bool,
    allow: Option<&[Ipv4Cidr]>,
    deny: Option<&[Ipv4Cidr]>,
    infrastructure: &InfrastructureDenySet,
) -> RebindingSplit {
    let mut split = RebindingSplit {
        admitted: Vec::with_capacity(answers.len()),
        refused: Vec::with_capacity(answers.len()),
    };
    for answer in answers {
        match rebinding_admits(*answer, box_zone, allow, deny, infrastructure) {
            Ok(()) => split.admitted.push(*answer),
            Err(reason) => split.refused.push((*answer, reason)),
        }
    }
    split
}

// ---------------------------------------------------------------------------
// The listen-publication decision.
// ---------------------------------------------------------------------------

/// The compiled ingress half of a box's network policy: the declared internal ports with their
/// transports, the permit range and the dynamic stance. The ingress counterpart of [`EgressRules`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngressRules {
    /// The internal ports the box's declaration names, each with its
    /// transport — the ports its mappings publish.
    declared: Vec<(IpProto, u16)>,
    /// The inclusive port range a listen-published port must fall in;
    /// `None` permits no port at all.
    permitted: Option<(u16, u16)>,
    /// The box's dynamic-ingress stance; `None` is the default deny.
    dynamic: Option<DynamicIngress>,
}

impl IngressRules {
    /// Assembles the compiled rules from their dimensions: the shape the
    /// Kani proof and [`IngressRules::from_policy`] share.
    #[must_use]
    pub fn new(
        declared: Vec<(IpProto, u16)>,
        permitted: Option<(u16, u16)>,
        dynamic: Option<DynamicIngress>,
    ) -> Self {
        Self {
            declared,
            permitted,
            dynamic,
        }
    }

    /// Compiles a session's ingress policy. An absent policy is deny-all: no port is declared and
    /// no range or stance exists, so nothing a process in the box listens on is published by
    /// listening.
    #[must_use]
    pub fn from_policy(ingress: Option<&IngressPolicy>) -> Self {
        let Some(ingress) = ingress else {
            return Self::default();
        };
        Self::new(
            ingress
                .port_mappings
                .iter()
                .map(|mapping| (mapping.proto, mapping.internal_port))
                .collect(),
            ingress.dynamic_allowed_range,
            ingress.dynamic_ingress,
        )
    }

    /// The internal ports the declaration names on `proto`.
    pub fn declared(&self, proto: IpProto) -> impl Iterator<Item = u16> + '_ {
        self.declared
            .iter()
            .filter(move |(declared, _)| *declared == proto)
            .map(|(_, port)| *port)
    }

    /// Whether the declaration names `port` on `proto`. A declared port's forward is held until the
    /// box stops, so a listener on it is nothing for the watcher to publish or withdraw. The
    /// transport is half the fact, because a forward answers only the protocol it was exposed with:
    /// a port declared on UDP alone is not declared for a TCP listener.
    #[must_use]
    pub fn declares(&self, proto: IpProto, port: u16) -> bool {
        self.declared
            .iter()
            .any(|(declared, declared_port)| *declared == proto && *declared_port == port)
    }

    /// What the box's dynamic stance and permit range say about one port. The daemon's `min net
    /// expose` decision and [`Self::listen_verdict`] both call it, so the two surfaces agree. The
    /// stance decides first, so a box that denies never reveals whether the port was in range.
    /// Absent or `deny` is `Deny`, `ask` is `Ask` (nobody is there to answer it), and only `allow`
    /// reaches the range: no range is `NoRange`, a port outside it is `OutOfRange`, and a port
    /// inside it, at either bound, is `Allow`.
    #[must_use]
    pub fn dynamic_verdict(&self, port: u16) -> DynamicPortVerdict {
        match self.dynamic {
            None | Some(DynamicIngress::Deny) => DynamicPortVerdict::Deny,
            Some(DynamicIngress::Ask) => DynamicPortVerdict::Ask,
            Some(DynamicIngress::Allow) => match self.permitted {
                None => DynamicPortVerdict::NoRange,
                Some((low, high)) if low <= port && port <= high => DynamicPortVerdict::Allow,
                Some(range) => DynamicPortVerdict::OutOfRange { range },
            },
        }
    }

    /// The verdict for one port a process in the box is listening on, with the transport it listens
    /// with: whether the listener watcher publishes it on the box's address. A port a declaration
    /// names on the listener's transport is `Declared`. A declaration on the other transport does
    /// not count, because its forward never reaches this listener. Otherwise
    /// [`Self::dynamic_verdict`] decides, so the stance and range agree with the runtime `expose`
    /// decision, and only `Allow` publishes. Under `deny` or `ask` nothing is published by
    /// listening, because no kernel socket table can give `ask`'s answer.
    #[must_use]
    pub fn listen_verdict(&self, proto: IpProto, port: u16) -> ListenVerdict {
        if self.declares(proto, port) {
            return ListenVerdict::Declared;
        }
        match self.dynamic_verdict(port) {
            DynamicPortVerdict::Allow => ListenVerdict::Publish,
            DynamicPortVerdict::Deny
            | DynamicPortVerdict::Ask
            | DynamicPortVerdict::NoRange
            | DynamicPortVerdict::OutOfRange { .. } => ListenVerdict::Deny,
        }
    }
}

/// What the box's dynamic stance and permit range say about one port, one fact per variant so each
/// surface can render its own typed refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DynamicPortVerdict {
    /// The stance is `allow` and the port is inside the permit range: the
    /// port may be published at runtime.
    Allow,
    /// The stance is absent or `deny`: the box declines every runtime
    /// publish, and no range is read.
    Deny,
    /// The stance is `ask`: the publish waits on an answer nobody on this
    /// surface can give, so it fails closed.
    Ask,
    /// The stance is `allow` but no range was opted in, so nothing is
    /// permitted.
    NoRange,
    /// The stance is `allow` but the port falls outside the range that was
    /// opted in, which is carried with the refusal so it can be named.
    OutOfRange {
        /// The range the box opted in, inclusive at both ends.
        range: (u16, u16),
    },
}

/// What the shared listen verdict says one listening port is: published by the watcher, already
/// published by a declaration, or held back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenVerdict {
    /// The rules permit the port and no declaration names it: the watcher
    /// publishes it on the box's address and admits it at the gate, for as
    /// long as a process in the box keeps listening.
    Publish,
    /// A declaration names the port on the listener's transport: its
    /// forward was bound at publish for that transport and is held until
    /// the box stops, so the watcher neither publishes nor
    /// withdraws it — the port is published already, on that transport.
    Declared,
    /// The rules do not permit the port: it stays unpublished, and a
    /// connection to it is refused at the box's address rather
    /// than published by a listener the rules do not permit.
    Deny,
}

/// One L4 flow identity: the protocol and both ends' address-and-port pairs, in the direction the
/// *client* spoke it. It is the key a box's inbound-flow record is held under, and a reply must
/// reverse it exactly ([`ReplyFlows::reply_admits`]).
///
/// [`FrameSummary`] carries no source port and no TCP flags, which keeps it lean on the relay's hot
/// path, so each gate builds this key from the L4 header it parses anyway. The tuple is the whole
/// identity: no address, port range or protocol is carved out, so a record answers exactly the
/// conversation it was opened for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowTuple {
    proto: u8,
    src: [u8; 4],
    src_port: u16,
    dst: [u8; 4],
    dst_port: u16,
}

impl FlowTuple {
    /// A flow identity in the direction the client spoke it: `src` the
    /// client, `dst` the box.
    #[must_use]
    pub fn new(proto: u8, src: [u8; 4], src_port: u16, dst: [u8; 4], dst_port: u16) -> Self {
        Self {
            proto,
            src,
            src_port,
            dst,
            dst_port,
        }
    }

    /// The same identity reversed — the box speaking back to the client —
    /// the key a box frame's tuple is looked up under, so that a frame the
    /// box sends either reverses a recorded flow exactly or matches nothing.
    #[must_use]
    pub fn reversed(&self) -> Self {
        Self {
            proto: self.proto,
            src: self.dst,
            src_port: self.dst_port,
            dst: self.src,
            dst_port: self.src_port,
        }
    }

    /// The L4 protocol number.
    #[must_use]
    pub fn protocol(&self) -> u8 {
        self.proto
    }

    /// The client's address.
    #[must_use]
    pub fn source(&self) -> [u8; 4] {
        self.src
    }

    /// The client's port.
    #[must_use]
    pub fn source_port(&self) -> u16 {
        self.src_port
    }

    /// The box's address.
    #[must_use]
    pub fn destination(&self) -> [u8; 4] {
        self.dst
    }

    /// The box's port — the one the ingress declaration published.
    #[must_use]
    pub fn destination_port(&self) -> u16 {
        self.dst_port
    }
}

/// The windows a TCP record's life is read from, by which sides have sent a FIN.
#[derive(Debug, Clone, Copy)]
struct TcpWindows {
    /// Neither side, or the client alone, whose answer is still owed: [`REPLY_TCP_IDLE_CAP`].
    idle: Duration,
    /// The box alone: [`REPLY_TCP_CLOSING_WINDOW`].
    closing: Duration,
    /// Both sides: [`REPLY_TCP_CLOSED_WINDOW`].
    closed: Duration,
}

/// One recorded inbound flow: when its record dies, and whether the box has answered on it.
/// `replied` selects a UDP record's window ([`REPLY_UDP_UNREPLIED_WINDOW`] or
/// [`REPLY_UDP_REPLIED_WINDOW`]). A TCP record ignores it: its window follows which sides have sent
/// a FIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyRecord {
    /// The instant past which the record is no longer live.
    deadline: Instant,
    /// Whether the box has answered on the flow.
    replied: bool,
    /// Whether the box has sent a TCP FIN on the flow.
    box_closed: bool,
    /// Whether the client has sent a TCP FIN on the flow.
    client_closed: bool,
}

impl ReplyRecord {
    /// A record just opened, live until `deadline`.
    fn opened(deadline: Instant) -> Self {
        Self {
            deadline,
            replied: false,
            box_closed: false,
            client_closed: false,
        }
    }

    /// Whether both sides have sent a FIN.
    fn closed(&self) -> bool {
        self.box_closed && self.client_closed
    }

    /// One TCP segment on the record at `now`: marks the sides that have closed with it and moves
    /// the deadline onto their window. Nothing extends a record both sides had already closed.
    fn tcp_segment(&mut self, box_fin: bool, client_fin: bool, windows: TcpWindows, now: Instant) {
        if self.closed() {
            return;
        }
        self.box_closed |= box_fin;
        self.client_closed |= client_fin;
        self.deadline = now
            + if self.closed() {
                windows.closed
            } else if self.box_closed {
                windows.closing
            } else {
                windows.idle
            };
    }

    /// When the record dies: past this instant the flow's replies are no
    /// longer admitted.
    #[must_use]
    pub fn expires_at(&self) -> Instant {
        self.deadline
    }

    /// Whether the box has answered on the flow.
    #[must_use]
    pub fn was_replied(&self) -> bool {
        self.replied
    }
}

/// What one delivered inbound frame did to the box's reply-flow record. Only the ingress leg
/// records. [`ReplyFlows::reply_admits`] never returns one of these and never opens a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundFlow {
    /// The frame opened a flow: its record now admits the box's reply on the
    /// reversed tuple. `filled` says this record took the table to its cap —
    /// the transition the once-per-box filled line reads, so the gate that
    /// owns the table says it once and not once per re-fill after a sweep.
    Recorded {
        /// Whether the table is now at its cap, with no record the box has closed to give up.
        filled: bool,
    },
    /// The frame belongs to a live record, which now runs longer — an
    /// established flow's segment or datagram, mid-conversation.
    Refreshed,
    /// The frame ended a live record: an inbound RST on a flow that was
    /// live. The frame itself is still delivered — the abort is part of the
    /// conversation — but nothing the box sends on the flow after it is a
    /// reply this record admits. An inbound FIN is not an end: it is the
    /// client's half-close, and the record it refreshes keeps admitting the
    /// box's answer.
    Ended,
    /// The frame opens no record: a mid-stream TCP segment (only a bare SYN
    /// opens a TCP record, never a mid-stream ACK) or a protocol with no
    /// flow to read. Delivered, and nothing recorded.
    Untracked,
    /// The box's table is at its cap, the sweep freed nothing and the box has closed none of
    /// its flows: the flow is refused at ingress — the frame is **not** delivered, the client's
    /// connect fails — and the refusal is counted
    /// ([`ReplyFlows::refused_at_cap`]). The flows already recorded keep
    /// refreshing and keep their replies admitted.
    RefusedAtCap,
}

/// One box's table of inbound flows the gate delivered to its published ports, the record a reply
/// is admitted against. It lets a box that published a port answer the connections it receives even
/// when its egress rules refuse the destination. Both gates hold one table per box and must hold
/// the same bounds, so the timers and the cap are the constants above.
///
/// A record is opened only by an opening packet the recording gate itself delivered toward a
/// published port: an inbound bare SYN for TCP, the first datagram for UDP. It admits exactly the
/// frame that reverses that packet's five-tuple and nothing else. The egress lookup cannot open,
/// refresh or extend a record.
///
/// Pure over the table's state and a caller-supplied `Instant`, so a proof can drive a record's
/// whole life with a hand-held clock.
#[derive(Debug, Clone)]
pub struct ReplyFlows {
    /// The live records, keyed by the client's five-tuple. Ordered, so which record a full table
    /// gives up does not change from run to run.
    flows: BTreeMap<FlowTuple, ReplyRecord>,
    /// The working values the record's timers read, held as fields so the
    /// relay-level proofs can shrink them for a hand-held clock.
    udp_unreplied_window: Duration,
    udp_replied_window: Duration,
    tcp: TcpWindows,
    /// The per-box cap on live records.
    cap: usize,
    /// Whether a record the box has closed may be in the table. A search that finds none clears it
    /// and the box's next FIN sets it, so new flows alone never search a table without one twice.
    may_hold_box_closed: bool,
    /// Whether a record both sides have closed may be in the table. The second FIN sets it, and the
    /// pass that removes them all clears it.
    may_hold_closed: bool,
    /// How rarely the sweep runs once the table is at its cap.
    sweep_interval: Duration,
    /// When the last sweep ran, so a flood past the cap buys at most one
    /// sweep per interval.
    last_sweep: Option<Instant>,
    /// How many inbound flows this box has had refused at the cap — the
    /// counter the gate's status surface reads, so a box whose connections
    /// were refused reads so in a bundle.
    refused_at_cap: u64,
}

impl ReplyFlows {
    /// An empty table holding the working values above.
    #[must_use]
    pub fn new() -> Self {
        Self {
            flows: BTreeMap::new(),
            udp_unreplied_window: REPLY_UDP_UNREPLIED_WINDOW,
            udp_replied_window: REPLY_UDP_REPLIED_WINDOW,
            tcp: TcpWindows {
                idle: REPLY_TCP_IDLE_CAP,
                closing: REPLY_TCP_CLOSING_WINDOW,
                closed: REPLY_TCP_CLOSED_WINDOW,
            },
            cap: REPLY_MAX_FLOWS_PER_BOX,
            may_hold_box_closed: false,
            may_hold_closed: false,
            sweep_interval: REPLY_FLOW_SWEEP_INTERVAL,
            last_sweep: None,
            refused_at_cap: 0,
        }
    }

    /// Shrinks the record's timers so a proof can run a record's whole life. The caller keeps
    /// `replied` at least as long as `unreplied`. The closing windows never outlast `tcp_idle`.
    pub fn shrink_windows(&mut self, unreplied: Duration, replied: Duration, tcp_idle: Duration) {
        self.udp_unreplied_window = unreplied;
        self.udp_replied_window = replied;
        self.tcp = TcpWindows {
            idle: tcp_idle,
            closing: self.tcp.closing.min(tcp_idle),
            closed: self.tcp.closed.min(tcp_idle),
        };
    }

    /// Shrinks the per-box cap so a proof can reach it without a thousand records.
    pub fn shrink_cap(&mut self, cap: usize) {
        self.cap = cap;
    }

    /// Whether `tuple`, a frame the *box* sent, reverses a live record exactly. Both gates call it
    /// ahead of their egress verdict.
    ///
    /// Admitted means the frame passes without the egress rules, `deny_subnets` and the
    /// infrastructure set included: a destination the rules refuse is what a reply to a client is.
    ///
    /// Every other frame falls through to the rules, including one whose record expired or was
    /// ended by the client's RST. A TCP RST from the box on a live flow is admitted and ends the
    /// record. No FIN ends it: a client that half-closes (`shutdown(SHUT_WR)`, as `socat` and
    /// `nc -N` do) is still reading, and a box that closed still sends its lost segments again and
    /// its last ACK. The box's FIN moves the record onto the closing window, and the second side's
    /// FIN onto the closed one. A UDP answer moves the record onto the replied window and refreshes
    /// it, and a TCP answer refreshes the window its record is on, except the closed one.
    ///
    /// It never opens a record, so no frame a box sends can hand the box an admission.
    #[must_use = "a reply decision's true half is the frame's only admission; dropping the result admits nothing"]
    pub fn reply_admits(&mut self, tuple: FlowTuple, flags: u8, now: Instant) -> bool {
        let reply = tuple.reversed();
        let Some(record) = self.flows.get_mut(&reply) else {
            return false;
        };
        if record.deadline <= now {
            self.flows.remove(&reply);
            return false;
        }
        if tuple.proto == IPPROTO_TCP {
            if flags & TCP_RST != 0 {
                self.flows.remove(&reply);
                return true;
            }
            let fin = flags & TCP_FIN != 0;
            record.tcp_segment(fin, false, self.tcp, now);
            self.may_hold_box_closed |= fin;
            self.may_hold_closed |= record.closed();
        } else {
            record.replied = true;
            record.deadline = now + self.udp_replied_window;
        }
        true
    }

    /// Whether a record the box has closed is in the table.
    fn holds_box_closed(&mut self) -> bool {
        if self.may_hold_box_closed {
            self.may_hold_box_closed = self.flows.values().any(|record| record.box_closed);
        }
        self.may_hold_box_closed
    }

    /// Gives up records the box has closed, so a flow that is over does not hold the place of a new
    /// one. Every record both sides closed goes first, in one pass, so the flows that follow find
    /// room without one. With none of those, the first record in key order that only the box closed
    /// goes: looking for the one nearest its end would read the whole table for each new flow.
    /// Returns whether any went.
    fn give_up_box_closed(&mut self) -> bool {
        if !self.may_hold_box_closed {
            return false;
        }
        if std::mem::take(&mut self.may_hold_closed) {
            let before = self.flows.len();
            self.flows.retain(|_, record| !record.closed());
            if self.flows.len() < before {
                return true;
            }
        }
        let victim = self
            .flows
            .iter()
            .find(|(_, record)| record.box_closed)
            .map(|(tuple, _)| *tuple);
        let Some(tuple) = victim else {
            self.may_hold_box_closed = false;
            return false;
        };
        self.flows.remove(&tuple).is_some()
    }

    /// What one *delivered* inbound frame did to the box's record. Only the ingress leg calls it,
    /// after deciding the frame goes toward a published port.
    ///
    /// An opening packet opens a record: a bare SYN for TCP, so a mid-stream segment opens nothing
    /// and no flow the box did not first accept is recorded, and any datagram for UDP. A live
    /// record's inbound traffic refreshes it, and an inbound RST ends it. An inbound FIN
    /// half-closes the client's side only, and the box's answer is still owed. A bare SYN on a
    /// record a side has closed is the client using the same ports again and opens a new record in
    /// its place. At the cap a record the box has closed gives its place to a *new* flow; when
    /// there is none the flow is refused and counted, while existing flows keep refreshing.
    #[must_use = "the flow outcome's RefusedAtCap half is the only refusal signal the caller gets"]
    pub fn observe_inbound(&mut self, tuple: FlowTuple, flags: u8, now: Instant) -> InboundFlow {
        let bare_syn = tuple.proto == IPPROTO_TCP && flags & TCP_SYN != 0 && flags & TCP_ACK == 0;
        // A live record first. A client's RST ends it, though the frame is still delivered.
        if let Some(record) = self.flows.get_mut(&tuple) {
            if record.deadline <= now {
                self.flows.remove(&tuple);
            } else if tuple.proto == IPPROTO_TCP && flags & TCP_RST != 0 {
                self.flows.remove(&tuple);
                return InboundFlow::Ended;
            } else if bare_syn && (record.box_closed || record.client_closed) {
                self.flows.remove(&tuple);
            } else if tuple.proto == IPPROTO_TCP {
                // A client's FIN lands here: a half-close, not an end. Ending the record would drop
                // the box's answer to a client that shut down its sending side after its request.
                record.tcp_segment(false, flags & TCP_FIN != 0, self.tcp, now);
                self.may_hold_closed |= record.closed();
                return InboundFlow::Refreshed;
            } else {
                // A UDP record the box already answered stays on the replied window. The client's
                // next datagram never demotes it.
                let window = if record.replied {
                    self.udp_replied_window
                } else {
                    self.udp_unreplied_window
                };
                record.deadline = now + window;
                return InboundFlow::Refreshed;
            }
        }
        if tuple.proto != IPPROTO_UDP && !bare_syn {
            return InboundFlow::Untracked;
        }
        // At the cap, sweep the expired records before refusing, so the cap bounds live records.
        if self.flows.len() >= self.cap && !self.sweep(now) && !self.give_up_box_closed() {
            self.refused_at_cap = self.refused_at_cap.saturating_add(1);
            return InboundFlow::RefusedAtCap;
        }
        self.flows.insert(
            tuple,
            ReplyRecord::opened(
                now + if tuple.proto == IPPROTO_TCP {
                    self.tcp.idle
                } else {
                    self.udp_unreplied_window
                },
            ),
        );
        InboundFlow::Recorded {
            filled: self.flows.len() >= self.cap && !self.holds_box_closed(),
        }
    }

    /// Sweeps the expired records, at most once per [`REPLY_FLOW_SWEEP_INTERVAL`]. Returns whether
    /// space was freed, which is the only thing that admits a new flow past the cap.
    fn sweep(&mut self, now: Instant) -> bool {
        if self
            .last_sweep
            .is_some_and(|at| now.duration_since(at) < self.sweep_interval)
        {
            return false;
        }
        self.last_sweep = Some(now);
        let before = self.flows.len();
        self.flows.retain(|_, record| record.deadline > now);
        before > self.flows.len()
    }

    /// Ends every recorded flow, for ingress revocation and session stop. A record is an admission
    /// the box's ingress earned, so it must not outlive it. The at-cap counter stays, so a box
    /// whose flows were refused reads so after it stops.
    pub fn clear(&mut self) {
        self.flows.clear();
    }

    /// Ends the records of the flows that arrived at `port` over `proto`, when its publication is
    /// withdrawn.
    pub fn end_port(&mut self, proto: u8, port: u16) {
        self.flows
            .retain(|tuple, _| !(tuple.proto == proto && tuple.dst_port == port));
    }

    /// How many live records the box holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Whether the box holds no live record.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// The per-box cap, read from the table so a shrunk cap reports the cap the table holds.
    #[must_use]
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// The record a client's five-tuple is held under, when one is live.
    #[must_use]
    pub fn record_of(&self, tuple: FlowTuple) -> Option<ReplyRecord> {
        self.flows.get(&tuple).copied()
    }

    /// How many of this box's inbound flows have been refused at the cap.
    #[must_use]
    pub fn refused_at_cap(&self) -> u64 {
        self.refused_at_cap
    }

    /// Whether a record live at `now` names `peer` as its client, so an address in a conversation
    /// the box is still in is not handed to anyone else. Read-only: an expired record is not swept,
    /// only answered `false`.
    #[must_use]
    pub fn names_peer(&self, peer: [u8; 4], now: Instant) -> bool {
        self.flows
            .iter()
            .any(|(tuple, record)| tuple.src == peer && record.deadline > now)
    }
}

impl Default for ReplyFlows {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Host exposures: the client's `[host-exposures]` table.
// ---------------------------------------------------------------------------

use client_config::host_exposures::{HOST_EXPOSURES_TABLE, PROJECT_HOST_EXPOSURES_IGNORED};

/// Returns whether `keys` hold a `[host-exposures]` table, and logs
/// [`PROJECT_HOST_EXPOSURES_IGNORED`] once when they do.
pub fn warn_project_host_exposures<'a>(keys: impl IntoIterator<Item = &'a str>) -> bool {
    let found = keys.into_iter().any(|key| key == HOST_EXPOSURES_TABLE);
    if found {
        tracing::warn!("{PROJECT_HOST_EXPOSURES_IGNORED}");
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_host_exposures_ignored_with_warning() {
        assert!(warn_project_host_exposures([
            "session",
            HOST_EXPOSURES_TABLE
        ]));
        assert!(!warn_project_host_exposures(["session", "host-exposure"]));
        assert_eq!(
            PROJECT_HOST_EXPOSURES_IGNORED,
            "minimal.toml has a [host-exposures] table. A project cannot open host ports to \
             its boxes, so the table is ignored. Put the table in your own config.toml \
             instead. Run `min dirs` to find that file."
        );
    }

    const RESOLVER: [u8; 4] = [100, 64, 0, 1];

    const LEASE: [u8; 4] = [100, 64, 0, 9];

    /// Broadcast - 1 of the default /16, the address the switch's `nat` table maps to the host's
    /// loopback.
    const HOST_ALIAS: [u8; 4] = [100, 64, 255, 254];

    const IPPROTO_TCP: u8 = 6;

    fn eth_frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(ETH_HDR + payload.len());
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x01]); // dst MAC
        frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x02]); // src MAC
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn arp_payload(spa: [u8; 4]) -> Vec<u8> {
        let mut arp = Vec::with_capacity(28);
        arp.extend_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
        arp.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // ptype: IPv4
        arp.push(6); // hlen
        arp.push(4); // plen
        arp.extend_from_slice(&1u16.to_be_bytes()); // oper: request
        arp.extend_from_slice(&[0x52, 0x54, 0x00, 0x40, 0x00, 0x09]); // sender MAC
        arp.extend_from_slice(&spa); // sender protocol address
        arp.extend_from_slice(&[0; 6]); // target MAC (unread)
        arp.extend_from_slice(&RESOLVER); // target protocol address
        arp
    }

    fn ip_payload(proto: u8, src: [u8; 4], dst: [u8; 4], frag_offset: u16, l4: &[u8]) -> Vec<u8> {
        let mut ip = vec![0u8; 20 + l4.len()];
        ip[0] = 0x45; // version 4, IHL 5 (20 bytes)
        ip[6..8].copy_from_slice(&frag_offset.to_be_bytes());
        ip[9] = proto;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        ip[20..].copy_from_slice(l4);
        ip
    }

    fn l4(port: u16) -> [u8; 4] {
        let mut out = [0u8; 4];
        out[0..2].copy_from_slice(&40000u16.to_be_bytes());
        out[2..4].copy_from_slice(&port.to_be_bytes());
        out
    }

    fn ipv4_frame(proto: u8, dst: [u8; 4], port: u16) -> Vec<u8> {
        ipv4_frame_from(LEASE, proto, dst, port)
    }

    fn ipv4_frame_from(src: [u8; 4], proto: u8, dst: [u8; 4], port: u16) -> Vec<u8> {
        eth_frame(ETHERTYPE_IPV4, &ip_payload(proto, src, dst, 0, &l4(port)))
    }

    #[test]
    fn foreign_source_is_rejected_whatever_it_carries() {
        let spoofed = ipv4_frame_from([203, 0, 113, 7], IPPROTO_TCP, [10, 1, 2, 3], 443);
        assert_eq!(
            foreign_source(&summarize(&spoofed), LEASE),
            Some(DropReason::ForeignSource {
                src: [203, 0, 113, 7],
                lease: LEASE,
            })
        );
        assert_eq!(
            foreign_source(
                &summarize(&ipv4_frame(IPPROTO_TCP, [10, 1, 2, 3], 443)),
                LEASE
            ),
            None
        );

        let dns = ipv4_frame_from([203, 0, 113, 7], IPPROTO_UDP, RESOLVER, DNS_PORT);
        assert_eq!(
            foreign_source(&summarize(&dns), LEASE),
            Some(DropReason::ForeignSource {
                src: [203, 0, 113, 7],
                lease: LEASE,
            })
        );

        let arp = eth_frame(ETHERTYPE_ARP, &arp_payload(LEASE));
        assert_eq!(
            foreign_source(&summarize(&arp), LEASE),
            None,
            "the lease's own ARP carries the lease"
        );
        assert_eq!(summarize(&arp).source(), Some(LEASE));
        let arp_spoof = eth_frame(ETHERTYPE_ARP, &arp_payload([203, 0, 113, 7]));
        assert_eq!(
            foreign_source(&summarize(&arp_spoof), LEASE),
            Some(DropReason::ForeignSource {
                src: [203, 0, 113, 7],
                lease: LEASE,
            })
        );

        // The sender address starts 14 bytes into the ARP payload, so 14 bytes stop short of it.
        let short_arp = eth_frame(ETHERTYPE_ARP, &arp_payload(LEASE)[..14]);
        assert_eq!(summarize(&short_arp).family, FrameFamily::Truncated);
        assert_eq!(summarize(&short_arp).source(), None);
    }

    #[test]
    fn arp_source_is_read_whatever_protocol_the_frame_claims() {
        /// Emits `hlen` hardware bytes so `spa` sits where the header says.
        fn arp_claiming(ptype: u16, hlen: u8, plen: u8, spa: &[u8]) -> Vec<u8> {
            let mut arp = Vec::new();
            arp.extend_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
            arp.extend_from_slice(&ptype.to_be_bytes()); // ptype: as claimed
            arp.push(hlen);
            arp.push(plen);
            arp.extend_from_slice(&1u16.to_be_bytes()); // oper: request
            let mac = [0x52u8, 0x54, 0x00, 0x40, 0x00, 0x09];
            arp.extend(mac.iter().cycle().take(usize::from(hlen))); // sender hardware address
            arp.extend_from_slice(spa); // sender protocol address
            arp
        }

        let foreign = [203, 0, 113, 7];

        let odd = eth_frame(ETHERTYPE_ARP, &arp_claiming(0x1234, 6, 4, &foreign));
        assert_eq!(summarize(&odd).family, FrameFamily::Arp);
        assert_eq!(summarize(&odd).source(), Some(foreign));
        assert_eq!(
            foreign_source(&summarize(&odd), LEASE),
            Some(DropReason::ForeignSource {
                src: foreign,
                lease: LEASE,
            })
        );

        let shifted = eth_frame(ETHERTYPE_ARP, &arp_claiming(0x1234, 8, 4, &foreign));
        assert_eq!(summarize(&shifted).source(), Some(foreign));

        let wide = eth_frame(
            ETHERTYPE_ARP,
            &arp_claiming(
                0x1234,
                6,
                6,
                &[foreign[0], foreign[1], foreign[2], foreign[3], 9, 9],
            ),
        );
        assert_eq!(summarize(&wide).source(), Some(foreign));

        let own = eth_frame(ETHERTYPE_ARP, &arp_claiming(0x1234, 6, 4, &LEASE));
        assert_eq!(
            foreign_source(&summarize(&own), LEASE),
            None,
            "the lease's own ARP carries the lease under a foreign protocol type too"
        );

        let long_hlen = eth_frame(ETHERTYPE_ARP, &arp_claiming(0x0800, 200, 4, &[]));
        assert_eq!(summarize(&long_hlen).family, FrameFamily::Truncated);
        assert_eq!(summarize(&long_hlen).source(), None);
    }

    #[test]
    fn absent_policy_allows_all() {
        let rules = EgressRules::from_policy(None, RESOLVER, LEASE);
        assert_eq!(rules, EgressRules::new(None, None, None, RESOLVER, LEASE));
        assert_eq!(rules.allow_protocols(), None);
        assert_eq!(rules.allow_subnets(), None);
        assert_eq!(rules.deny_subnets(), None);
    }

    #[test]
    fn from_policy_compiles_the_declared_dimensions() {
        let policy = EgressPolicy {
            allow_protocols: Some(vec![IpProto::Tcp]),
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            allow_dns_hosts: Some(vec!["github.com".to_string()]),
            deny_subnets: None,
        };
        let rules = EgressRules::from_policy(Some(&policy), RESOLVER, LEASE);
        assert_eq!(
            rules,
            EgressRules::new(
                Some(vec![IPPROTO_TCP]),
                Some(vec![Ipv4Cidr {
                    addr: [10, 0, 0, 0],
                    prefix: 8,
                }]),
                None,
                RESOLVER,
                LEASE,
            )
        );
        assert_eq!(rules.resolver(), RESOLVER);
        assert_eq!(rules.lease(), LEASE);
    }

    #[test]
    fn cidr_parse_accepts_the_validated_spelling() {
        assert_eq!(
            Ipv4Cidr::parse("10.0.0.0/8"),
            Some(Ipv4Cidr {
                addr: [10, 0, 0, 0],
                prefix: 8,
            })
        );
        assert!(
            Ipv4Cidr::parse("10.0.0.0/33").is_none(),
            "prefix beyond /32"
        );
        assert!(
            Ipv4Cidr::parse("10.0.0.0").is_none(),
            "a bare address is not a CIDR"
        );
        assert!(
            Ipv4Cidr::parse("fe80::/64").is_none(),
            "IPv6 never reaches a rule match"
        );
        assert!(Ipv4Cidr::parse("10.0.0.0/x").is_none());
    }

    #[test]
    fn cidr_contains_covers_the_prefix() {
        let eight = Ipv4Cidr {
            addr: [10, 0, 0, 0],
            prefix: 8,
        };
        assert!(eight.contains([10, 255, 1, 2]));
        assert!(!eight.contains([11, 0, 0, 0]));
        let everything = Ipv4Cidr {
            addr: [0, 0, 0, 0],
            prefix: 0,
        };
        assert!(everything.contains([203, 0, 113, 7]));
        let one = Ipv4Cidr {
            addr: [10, 1, 2, 3],
            prefix: 32,
        };
        assert!(one.contains([10, 1, 2, 3]));
        assert!(!one.contains([10, 1, 2, 4]));
        let sloppy = Ipv4Cidr {
            addr: [10, 6, 6, 7],
            prefix: 24,
        };
        assert!(sloppy.contains([10, 6, 6, 200]));
    }

    #[test]
    fn summarize_reads_the_port_only_from_a_first_fragment() {
        let first = ipv4_frame(IPPROTO_UDP, RESOLVER, DNS_PORT);
        assert_eq!(summarize(&first).destination_port(), DNS_PORT);
        assert_eq!(summarize(&first).protocol(), Some(IPPROTO_UDP));
        assert_eq!(summarize(&first).destination(), Some(RESOLVER));
        assert_eq!(summarize(&first).source(), Some(LEASE));

        let mut later = ipv4_frame(IPPROTO_UDP, RESOLVER, DNS_PORT);
        later[14 + 6..14 + 8].copy_from_slice(&1u16.to_be_bytes());
        let summary = summarize(&later);
        assert_eq!(
            summary.destination_port(),
            0,
            "a fragment with no readable port is not DNS"
        );

        let short_l4 = eth_frame(
            ETHERTYPE_IPV4,
            &ip_payload(IPPROTO_UDP, LEASE, RESOLVER, 0, &[0u8; 2]),
        );
        assert_eq!(summarize(&short_l4).destination_port(), 0);

        let short_ip = eth_frame(ETHERTYPE_IPV4, &[0u8; 10]);
        assert_eq!(summarize(&short_ip).family, FrameFamily::Truncated);
    }

    fn cidrs(entries: &[&str]) -> Vec<Ipv4Cidr> {
        entries
            .iter()
            .map(|cidr| Ipv4Cidr::parse(cidr).expect("a declared CIDR parses"))
            .collect()
    }

    #[test]
    fn rebinding_intersection_admits_only_clean_answers() {
        let infrastructure = InfrastructureDenySet::new(RESOLVER, HOST_ALIAS);
        let admit = |answer: [u8; 4], allow: Option<&[Ipv4Cidr]>, deny: Option<&[Ipv4Cidr]>| {
            rebinding_admits(answer, false, allow, deny, &infrastructure)
        };

        admit([140, 82, 121, 3], None, None).unwrap();

        let deny = cidrs(&["203.0.113.0/24"]);
        assert_eq!(
            admit([203, 0, 113, 7], None, Some(deny.as_slice())),
            Err(RebindingRefusal::DeniedSubnet)
        );

        for refused in [
            [169, 254, 169, 254], // metadata, in link-local
            [127, 0, 0, 1],       // loopback
            [0, 0, 0, 0],         // this host: 0.0.0.0 names the host itself
            [0, 1, 2, 3],         // the rest of this-host space
            [224, 0, 0, 1],       // multicast
            [239, 255, 255, 254], // multicast's last address
            [240, 0, 0, 1],       // reserved
            [255, 255, 255, 255], // broadcast, reserved space's last address
            [100, 64, 0, 9],      // the plane (a box's lease)
            RESOLVER,             // the answerer's own address
            HOST_ALIAS,           // the helper's own address
        ] {
            assert_eq!(
                admit(refused, None, None),
                Err(RebindingRefusal::Infrastructure),
                "{refused:?} is infrastructure, refused under every declaration"
            );
            let allow_all = cidrs(&["0.0.0.0/0"]);
            assert_eq!(
                admit(refused, Some(allow_all.as_slice()), None),
                Err(RebindingRefusal::Infrastructure),
                "{refused:?} stays refused even where allow_subnets covers it"
            );
        }

        let private = [10, 1, 2, 3];
        admit(private, None, None).unwrap();
        let allow_all = cidrs(&["0.0.0.0/0"]);
        admit(private, Some(allow_all.as_slice()), None).unwrap();
        let allow_lan = cidrs(&["10.0.0.0/8"]);
        admit(private, Some(allow_lan.as_slice()), None).unwrap();
        let allow_none = cidrs(&[]);
        assert_eq!(
            admit(private, Some(allow_none.as_slice()), None),
            Err(RebindingRefusal::Infrastructure),
            "a deny-all address declaration refuses private answers"
        );
        let allow_other_private = cidrs(&["192.168.0.0/16"]);
        assert_eq!(
            admit(private, Some(allow_other_private.as_slice()), None),
            Err(RebindingRefusal::Infrastructure),
            "a different private range is not a covering"
        );
    }

    #[test]
    fn ipv6_infrastructure_ranges_are_spelled_as_ranges() {
        assert!(
            !IPV6_INFRASTRUCTURE_DENY_RANGES.is_empty(),
            "the record must name the ranges it exists to hold"
        );
        for range in IPV6_INFRASTRUCTURE_DENY_RANGES {
            let (address, prefix) = range.split_once('/').unwrap_or_else(|| {
                panic!("the IPv6 record's entry {range:?} must be spelled as `address/prefix`")
            });
            let prefix = prefix.parse::<u8>().unwrap_or_else(|_| {
                panic!("the IPv6 record's entry {range:?} must carry a numeric prefix")
            });
            assert!(
                prefix <= 128,
                "the IPv6 record's entry {range:?} must carry an IPv6 prefix"
            );
            assert!(
                address.parse::<std::net::Ipv6Addr>().is_ok(),
                "the IPv6 record's entry {range:?} must carry an IPv6 address"
            );
        }
    }

    #[test]
    fn box_zone_answers_carved_out_of_infrastructure_deny() {
        let infrastructure = InfrastructureDenySet::new(RESOLVER, HOST_ALIAS);
        let admit = |answer: [u8; 4], allow: Option<&[Ipv4Cidr]>, deny: Option<&[Ipv4Cidr]>| {
            rebinding_admits(answer, true, allow, deny, &infrastructure)
        };

        let allow_all = cidrs(&["0.0.0.0/0"]);
        for lease in [[100, 64, 0, 5], [100, 100, 0, 1], [100, 127, 255, 255]] {
            admit(lease, None, None).unwrap();
            admit(lease, Some(allow_all.as_slice()), None).unwrap();
        }

        for refused in [
            [169, 254, 169, 254], // metadata, in link-local
            [127, 0, 0, 1],       // loopback
            RESOLVER,             // the answerer's own address
            HOST_ALIAS,           // the helper's own address
        ] {
            assert_eq!(
                admit(refused, None, None),
                Err(RebindingRefusal::Infrastructure),
                "{refused:?} is infrastructure, refused for a zone answer too"
            );
            assert_eq!(
                admit(refused, Some(allow_all.as_slice()), None),
                Err(RebindingRefusal::Infrastructure),
                "{refused:?} stays refused even where allow_subnets covers it"
            );
        }

        let allow_lan = cidrs(&["10.0.0.0/8"]);
        let allow_none = cidrs(&[]);
        for (answer, allow, because) in [
            (
                [10, 1, 2, 3],
                None,
                "an open address dimension exempts nothing",
            ),
            (
                [10, 1, 2, 3],
                Some(allow_lan.as_slice()),
                "a covering allow entry exempts nothing",
            ),
            (
                [10, 1, 2, 3],
                Some(allow_none.as_slice()),
                "a deny-all declaration refuses it outright",
            ),
            (
                [203, 0, 113, 9],
                None,
                "a public answer is refused the same",
            ),
        ] {
            assert_eq!(
                admit(answer, allow, None),
                Err(RebindingRefusal::Infrastructure),
                "{because}: no zone answer is admitted outside the plane"
            );
        }

        let deny = cidrs(&["100.64.0.0/16"]);
        assert_eq!(
            admit([100, 64, 0, 5], None, Some(deny.as_slice())),
            Err(RebindingRefusal::DeniedSubnet),
            "a declared deny refuses a zone answer like any other"
        );
    }

    #[test]
    fn rebinding_intersection_splits_the_answer_set() {
        let infrastructure = InfrastructureDenySet::new(RESOLVER, HOST_ALIAS);
        let answers = [
            [140, 82, 121, 3], // admitted: public
            [203, 0, 113, 7],  // refused: the box's deny
            [10, 1, 2, 3],     // refused: RFC 1918, uncovered
            [169, 254, 1, 1],  // refused: fixed infrastructure
            [140, 82, 121, 4], // admitted: public
        ];
        let allow = cidrs(&[]);
        let deny = cidrs(&["203.0.113.0/24"]);
        let split = rebinding_intersection(
            &answers,
            false,
            Some(allow.as_slice()),
            Some(deny.as_slice()),
            &infrastructure,
        );
        assert_eq!(
            split.admitted,
            [[140, 82, 121, 3], [140, 82, 121, 4]],
            "the admitted addresses, in the order the answer carried them"
        );
        assert_eq!(
            split.refused,
            [
                ([203, 0, 113, 7], RebindingRefusal::DeniedSubnet),
                ([10, 1, 2, 3], RebindingRefusal::Infrastructure),
                ([169, 254, 1, 1], RebindingRefusal::Infrastructure),
            ]
        );
    }

    #[test]
    fn subnet_accessors_expose_the_compiled_dimensions() {
        let policy = EgressPolicy {
            allow_protocols: None,
            allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
            allow_dns_hosts: None,
            deny_subnets: Some(vec!["192.168.0.0/16".to_string()]),
        };
        let rules = EgressRules::from_policy(Some(&policy), RESOLVER, LEASE);
        let allow = rules.allow_subnets().expect("allow_subnets compiled");
        assert_eq!(allow.len(), 1);
        assert!(allow[0].contains([10, 200, 0, 1]));
        assert!(!allow[0].contains([192, 168, 0, 1]));
        let deny = rules.deny_subnets().expect("deny_subnets compiled");
        assert_eq!(deny.len(), 1);
        assert!(deny[0].contains([192, 168, 0, 1]));

        let open = EgressRules::from_policy(None, RESOLVER, LEASE);
        assert!(open.allow_subnets().is_none() && open.deny_subnets().is_none());
    }

    #[test]
    fn listen_verdict_publishes_only_within_the_permitted_range() {
        let policy = IngressPolicy {
            port_mappings: vec![crate::PortMapping {
                external_port: 18080,
                internal_port: 8080,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: Some((3000, 3010)),
            dynamic_ingress: Some(DynamicIngress::Allow),
        };
        let rules = IngressRules::from_policy(Some(&policy));
        assert_eq!(
            rules.listen_verdict(IpProto::Tcp, 3000),
            ListenVerdict::Publish
        );
        assert_eq!(
            rules.listen_verdict(IpProto::Tcp, 3005),
            ListenVerdict::Publish
        );
        assert_eq!(
            rules.listen_verdict(IpProto::Tcp, 3010),
            ListenVerdict::Publish
        );
        assert_eq!(
            rules.listen_verdict(IpProto::Tcp, 2999),
            ListenVerdict::Deny
        );
        assert_eq!(
            rules.listen_verdict(IpProto::Tcp, 3011),
            ListenVerdict::Deny
        );
        let no_stance = IngressRules::from_policy(Some(&IngressPolicy {
            dynamic_allowed_range: Some((3000, 3010)),
            dynamic_ingress: None,
            ..policy.clone()
        }));
        assert_eq!(
            no_stance.listen_verdict(IpProto::Tcp, 3005),
            ListenVerdict::Deny
        );
        for stance in [Some(DynamicIngress::Ask), Some(DynamicIngress::Deny)] {
            let held_back = IngressRules::from_policy(Some(&IngressPolicy {
                dynamic_ingress: stance,
                ..policy.clone()
            }));
            assert_eq!(
                held_back.listen_verdict(IpProto::Tcp, 3005),
                ListenVerdict::Deny
            );
        }
        let no_range = IngressRules::from_policy(Some(&IngressPolicy {
            dynamic_allowed_range: None,
            ..policy
        }));
        assert_eq!(
            no_range.listen_verdict(IpProto::Tcp, 3005),
            ListenVerdict::Deny
        );
        let absent = IngressRules::from_policy(None);
        assert_eq!(
            absent.listen_verdict(IpProto::Tcp, 3005),
            ListenVerdict::Deny
        );
    }

    #[test]
    fn listen_verdict_never_touches_a_port_the_declaration_names() {
        let policy = IngressPolicy {
            port_mappings: vec![crate::PortMapping {
                external_port: 18080,
                internal_port: 8080,
                proto: IpProto::Tcp,
            }],
            dynamic_allowed_range: Some((3000, 3010)),
            dynamic_ingress: Some(DynamicIngress::Allow),
        };
        let rules = IngressRules::from_policy(Some(&policy));
        assert_eq!(
            rules.listen_verdict(IpProto::Tcp, 8080),
            ListenVerdict::Declared
        );
        let udp_declared = IngressRules::from_policy(Some(&IngressPolicy {
            port_mappings: vec![crate::PortMapping {
                external_port: 13005,
                internal_port: 3005,
                proto: IpProto::Udp,
            }],
            ..policy.clone()
        }));
        assert_eq!(
            udp_declared.listen_verdict(IpProto::Udp, 3005),
            ListenVerdict::Declared
        );
        assert_eq!(
            udp_declared.listen_verdict(IpProto::Tcp, 3005),
            ListenVerdict::Publish
        );
        let udp_declared_no_range = IngressRules::from_policy(Some(&IngressPolicy {
            port_mappings: vec![crate::PortMapping {
                external_port: 13005,
                internal_port: 3005,
                proto: IpProto::Udp,
            }],
            dynamic_allowed_range: None,
            ..policy.clone()
        }));
        assert_eq!(
            udp_declared_no_range.listen_verdict(IpProto::Tcp, 3005),
            ListenVerdict::Deny
        );
        let absent = IngressRules::from_policy(None);
        assert_eq!(
            absent.declared(IpProto::Tcp).collect::<Vec<u16>>(),
            Vec::<u16>::new()
        );
        assert_eq!(
            rules.declared(IpProto::Tcp).collect::<Vec<u16>>(),
            vec![8080]
        );
        assert_eq!(
            rules.declared(IpProto::Udp).collect::<Vec<u16>>(),
            Vec::<u16>::new()
        );
        assert!(rules.declares(IpProto::Tcp, 8080));
        assert!(!rules.declares(IpProto::Tcp, 3005));
        assert!(udp_declared.declares(IpProto::Udp, 3005));
        assert!(!udp_declared.declares(IpProto::Tcp, 3005));
    }

    #[test]
    fn reply_on_admitted_inbound_flow_passes_egress() {
        let t0 = Instant::now();
        let client = [203, 0, 113, 7];
        let opening = FlowTuple::new(IPPROTO_TCP, client, 51000, LEASE, 8080);
        let mut flows = ReplyFlows::new();
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert!(
            flows.reply_admits(opening.reversed(), TCP_ACK, t0),
            "the reply on a live record passes, ahead of the rules"
        );
        for near in [
            FlowTuple::new(IPPROTO_TCP, LEASE, 8080, client, 51001),
            FlowTuple::new(IPPROTO_TCP, LEASE, 8080, [203, 0, 113, 8], 51000),
            FlowTuple::new(IPPROTO_UDP, LEASE, 8080, client, 51000),
            FlowTuple::new(IPPROTO_TCP, LEASE, 40000, client, 51000),
        ] {
            assert!(
                !flows.reply_admits(near, TCP_ACK, t0),
                "a frame that reverses no live record passes: {near:?}"
            );
        }
        assert!(flows.reply_admits(opening.reversed(), TCP_RST, t0));
        assert_eq!(flows.record_of(opening), None);
        assert!(
            !flows.reply_admits(opening.reversed(), TCP_ACK, t0),
            "a record the box's RST ended admits nothing after it"
        );
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert_eq!(
            flows.observe_inbound(opening, TCP_RST | TCP_ACK, t0),
            InboundFlow::Ended
        );
        assert!(!flows.reply_admits(opening.reversed(), TCP_ACK, t0));
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert_eq!(
            flows.observe_inbound(opening, TCP_FIN | TCP_ACK, t0),
            InboundFlow::Refreshed
        );
        assert!(flows.reply_admits(opening.reversed(), TCP_ACK, t0));
        assert!(flows.reply_admits(opening.reversed(), TCP_FIN | TCP_ACK, t0));
        assert!(flows.reply_admits(opening.reversed(), TCP_ACK, t0));
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        flows.clear();
        assert!(!flows.reply_admits(opening.reversed(), TCP_ACK, t0));
        let datagram = FlowTuple::new(IPPROTO_UDP, client, 53000, LEASE, 8080);
        assert_eq!(
            flows.observe_inbound(datagram, 0, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert!(flows.reply_admits(datagram.reversed(), 0, t0));
        assert!(
            flows
                .record_of(datagram)
                .is_some_and(|record| record.was_replied())
        );
        assert!(flows.reply_admits(datagram.reversed(), 0, t0 + REPLY_UDP_UNREPLIED_WINDOW));
        assert!(!flows.reply_admits(
            datagram.reversed(),
            0,
            t0 + REPLY_UDP_UNREPLIED_WINDOW + REPLY_UDP_REPLIED_WINDOW
        ));
        let quiet = FlowTuple::new(IPPROTO_UDP, client, 53001, LEASE, 8080);
        assert_eq!(
            flows.observe_inbound(quiet, 0, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert!(
            !flows.reply_admits(quiet.reversed(), 0, t0 + REPLY_UDP_UNREPLIED_WINDOW),
            "a UDP record the box never answered dies at the unreplied window"
        );
        assert_eq!(
            flows.observe_inbound(quiet, 0, t0 + REPLY_UDP_UNREPLIED_WINDOW),
            InboundFlow::Recorded { filled: false }
        );
    }

    #[test]
    fn client_half_close_keeps_the_box_answer_admitted() {
        let t0 = Instant::now();
        let client = [100, 64, 255, 253];
        let opening = FlowTuple::new(IPPROTO_TCP, client, 58412, LEASE, 8000);
        let answer = opening.reversed();
        let mut flows = ReplyFlows::new();
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert!(flows.reply_admits(answer, TCP_SYN | TCP_ACK, t0));
        for flags in [TCP_ACK, TCP_ACK, TCP_FIN | TCP_ACK] {
            assert_eq!(
                flows.observe_inbound(opening, flags, t0),
                InboundFlow::Refreshed,
                "the client's segment refreshes the record: flags {flags:#04x}"
            );
        }
        assert!(
            flows.record_of(opening).is_some(),
            "the client's FIN is a half-close and leaves the record live"
        );
        let mut now = t0;
        for _ in 0..4 {
            now += REPLY_TCP_IDLE_CAP / 2;
            assert!(
                flows.reply_admits(answer, TCP_ACK, now),
                "the box's answer to a half-closed client passes"
            );
        }
        assert!(flows.reply_admits(answer, TCP_FIN | TCP_ACK, now));
        assert!(flows.reply_admits(answer, TCP_ACK, now));
        assert!(!flows.reply_admits(answer, TCP_ACK, now + REPLY_TCP_CLOSED_WINDOW));
        assert_eq!(flows.record_of(opening), None);
    }

    /// The box closes first and its last data segment was lost: it sends that segment and its FIN
    /// again, and then the ACK of the client's FIN. The record admits them all, for a bounded time.
    #[test]
    fn box_close_keeps_what_it_sends_again_admitted() {
        let t0 = Instant::now();
        let opening = FlowTuple::new(IPPROTO_TCP, [100, 64, 255, 253], 58412, LEASE, 8000);
        let answer = opening.reversed();
        let mut flows = ReplyFlows::new();
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert!(flows.reply_admits(answer, TCP_FIN | TCP_ACK, t0));
        let again = t0 + REPLY_TCP_CLOSING_WINDOW * 9 / 10;
        assert!(
            flows.reply_admits(answer, TCP_ACK, again),
            "data sent again"
        );
        assert!(flows.reply_admits(answer, TCP_FIN | TCP_ACK, again));
        assert_eq!(
            flows.observe_inbound(opening, TCP_FIN | TCP_ACK, again),
            InboundFlow::Refreshed
        );
        let last = again + REPLY_TCP_CLOSED_WINDOW * 9 / 10;
        assert!(flows.reply_admits(answer, TCP_ACK, last), "the last ACK");
        assert!(
            !flows.reply_admits(answer, TCP_ACK, again + REPLY_TCP_CLOSED_WINDOW),
            "no segment extends a flow both sides closed"
        );
        assert_eq!(flows.record_of(opening), None);
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert!(flows.reply_admits(answer, TCP_FIN | TCP_ACK, t0));
        assert!(
            !flows.reply_admits(answer, TCP_ACK, t0 + REPLY_TCP_CLOSING_WINDOW),
            "a box that closed is not admitted for as long as an open flow"
        );
    }

    /// The client half-closes first, as `nc -N` does, and a segment of the answer is lost. The box
    /// sends it again behind its FIN, with the wait doubled each time, and the record admits it.
    #[test]
    fn a_client_that_closed_first_still_gets_what_the_box_sends_again() {
        let t0 = Instant::now();
        let opening = FlowTuple::new(IPPROTO_TCP, [100, 64, 255, 253], 58412, LEASE, 8000);
        let answer = opening.reversed();
        let mut flows = ReplyFlows::new();
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert_eq!(
            flows.observe_inbound(opening, TCP_FIN | TCP_ACK, t0),
            InboundFlow::Refreshed
        );
        assert!(flows.reply_admits(answer, TCP_FIN | TCP_ACK, t0));
        let mut wait = Duration::from_millis(200);
        let mut at = t0;
        for retry in 1..=8 {
            at += wait;
            wait *= 2;
            assert!(
                flows.reply_admits(answer, TCP_ACK, at),
                "retry {retry}, {:?} after both FINs",
                at.duration_since(t0)
            );
        }
        assert!(!flows.reply_admits(answer, TCP_ACK, t0 + REPLY_TCP_CLOSED_WINDOW));
    }

    /// At the cap, one pass removes every flow both sides closed, and the next new flows find room
    /// without giving up a flow only the box closed.
    #[test]
    fn one_new_flow_at_the_cap_clears_every_flow_both_sides_closed() {
        let t0 = Instant::now();
        let flow = |port| FlowTuple::new(IPPROTO_TCP, [203, 0, 113, 7], port, LEASE, 8080);
        let mut flows = ReplyFlows::new();
        flows.shrink_cap(4);
        for port in 1..=4 {
            let _ = flows.observe_inbound(flow(port), TCP_SYN, t0);
            assert!(flows.reply_admits(flow(port).reversed(), TCP_FIN | TCP_ACK, t0));
        }
        for port in 1..=3 {
            assert_eq!(
                flows.observe_inbound(flow(port), TCP_FIN | TCP_ACK, t0),
                InboundFlow::Refreshed
            );
        }
        for port in 5..=7 {
            assert_eq!(
                flows.observe_inbound(flow(port), TCP_SYN, t0),
                InboundFlow::Recorded { filled: false }
            );
            assert_eq!(flows.len(), usize::from(port) - 3);
        }
        assert!(
            flows.record_of(flow(4)).is_some(),
            "only the box closed it, and there was room"
        );
    }

    /// The client uses the same ports again: the new flow gets the whole life of an open one.
    #[test]
    fn a_syn_on_a_closed_record_opens_a_new_one() {
        let t0 = Instant::now();
        let opening = FlowTuple::new(IPPROTO_TCP, [203, 0, 113, 7], 51000, LEASE, 8080);
        let mut flows = ReplyFlows::new();
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert!(flows.reply_admits(opening.reversed(), TCP_FIN | TCP_ACK, t0));
        assert_eq!(
            flows.observe_inbound(opening, TCP_FIN | TCP_ACK, t0),
            InboundFlow::Refreshed
        );
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        let late = t0 + REPLY_TCP_IDLE_CAP * 9 / 10;
        assert!(flows.reply_admits(opening.reversed(), TCP_ACK, late));
    }

    /// Flows the box closed do not use up the cap: a new flow takes the place of one, a flow both
    /// sides closed first. A flow only the client closed is still owed its answer and stays.
    #[test]
    fn a_new_flow_takes_the_place_of_one_the_box_closed() {
        let t0 = Instant::now();
        let flow = |port| FlowTuple::new(IPPROTO_TCP, [203, 0, 113, 7], port, LEASE, 8080);
        let [open, half, closing, closed] = [1, 2, 3, 4].map(flow);
        let mut flows = ReplyFlows::new();
        flows.shrink_cap(4);
        for tuple in [open, half, closing] {
            assert_eq!(
                flows.observe_inbound(tuple, TCP_SYN, t0),
                InboundFlow::Recorded { filled: false }
            );
        }
        assert_eq!(
            flows.observe_inbound(closed, TCP_SYN, t0),
            InboundFlow::Recorded { filled: true }
        );
        for tuple in [closing, closed] {
            assert!(flows.reply_admits(tuple.reversed(), TCP_FIN | TCP_ACK, t0));
        }
        for tuple in [half, closed] {
            assert_eq!(
                flows.observe_inbound(tuple, TCP_FIN | TCP_ACK, t0),
                InboundFlow::Refreshed
            );
        }
        assert_eq!(
            flows.observe_inbound(flow(5), TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert_eq!(flows.record_of(closed), None, "closed by both goes first");
        assert!(flows.record_of(closing).is_some());
        assert_eq!(
            flows.observe_inbound(flow(6), TCP_SYN, t0),
            InboundFlow::Recorded { filled: true },
            "full, with nothing left to give up"
        );
        assert_eq!(flows.record_of(closing), None, "then one the box closed");
        for late in [flow(7), flow(8)] {
            assert_eq!(
                flows.observe_inbound(late, TCP_SYN, t0),
                InboundFlow::RefusedAtCap
            );
        }
        assert_eq!(flows.refused_at_cap(), 2);
        for kept in [open, half, flow(5), flow(6)] {
            assert!(flows.record_of(kept).is_some(), "no other flow is given up");
        }
    }

    #[test]
    fn box_frame_never_opens_a_reply_record() {
        let t0 = Instant::now();
        let client = [203, 0, 113, 7];
        let mut flows = ReplyFlows::new();
        for sent in [
            FlowTuple::new(IPPROTO_TCP, LEASE, 8080, client, 51000),
            FlowTuple::new(IPPROTO_TCP, LEASE, 40000, client, 443),
            FlowTuple::new(IPPROTO_UDP, LEASE, 8080, client, 51000),
            FlowTuple::new(IPPROTO_TCP, LEASE, 8080, LEASE, 8080),
        ] {
            assert!(
                !flows.reply_admits(sent, TCP_SYN, t0),
                "no box frame is admitted with no record to reverse: {sent:?}"
            );
        }
        assert_eq!(flows.len(), 0, "no box frame opened a record");
        let opening = FlowTuple::new(IPPROTO_TCP, client, 51000, LEASE, 8080);
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert_eq!(
            flows.len(),
            1,
            "the delivered opening packet is what opened the record"
        );
        assert!(flows.reply_admits(opening.reversed(), TCP_ACK, t0));
        assert_eq!(
            flows.len(),
            1,
            "the box's reply refreshed its record, no more"
        );
        for sent in [
            FlowTuple::new(IPPROTO_TCP, LEASE, 40000, client, 51000),
            FlowTuple::new(IPPROTO_TCP, LEASE, 40000, client, 8080),
        ] {
            assert!(
                !flows.reply_admits(sent, TCP_SYN, t0),
                "a connect the box initiates is not a reply: {sent:?}"
            );
            assert_eq!(flows.len(), 1, "no box frame opened a record");
        }
        let stray_ack = FlowTuple::new(IPPROTO_TCP, client, 59000, LEASE, 8080);
        assert_eq!(
            flows.observe_inbound(stray_ack, TCP_ACK, t0),
            InboundFlow::Untracked
        );
        assert_eq!(
            flows.observe_inbound(stray_ack, TCP_SYN | TCP_ACK, t0),
            InboundFlow::Untracked
        );
        assert_eq!(flows.len(), 1, "no mid-stream segment opened a record");
    }

    #[test]
    fn answered_udp_record_keeps_replied_window_on_inbound_refresh() {
        let t0 = Instant::now();
        let client = [203, 0, 113, 7];
        let mut flows = ReplyFlows::new();
        let opening = FlowTuple::new(IPPROTO_UDP, client, 51000, LEASE, 8080);
        assert_eq!(
            flows.observe_inbound(opening, 0, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert!(flows.reply_admits(opening.reversed(), 0, t0));
        let next = t0 + Duration::from_secs(1);
        assert_eq!(
            flows.observe_inbound(opening, 0, next),
            InboundFlow::Refreshed
        );
        let past_unreplied = next + REPLY_UDP_UNREPLIED_WINDOW + Duration::from_secs(1);
        assert!(
            past_unreplied < next + REPLY_UDP_REPLIED_WINDOW,
            "the probe sits between the two windows"
        );
        assert!(
            flows.reply_admits(opening.reversed(), 0, past_unreplied),
            "an answered record refreshed by the client keeps the replied window"
        );
    }
}

/// The listen-publication harness: exhaustive over every port a process in a box can listen on,
/// under a declaration of zero or two named ports, a permit range that may be absent, and every
/// dynamic stance there is.
///
/// The module also carries the rebinding intersection's harness
/// ([`kani_rebinding_intersection_admits_no_denied_address`]), which runs over [`two_cidrs`] at
/// the bound its own doc explains.
///
/// Every list the harnesses build has a concrete length. A list of symbolic length makes CBMC
/// unwind each scan without seeing it end, and the solve then outlives the CI lane.
///
/// Run: `cargo kani -p boxes` (or `./scripts/kani.sh`). Kani pinned at
/// 0.68.0 in CI.
#[cfg(kani)]
mod kani_proofs {
    use super::{
        DynamicIngress, InfrastructureDenySet, IngressRules, IpProto, Ipv4Cidr, ListenVerdict,
        rebinding_admits, rebinding_intersection,
    };

    /// One CIDR dimension under every declaration the compile can produce: `None` (the dimension
    /// is undeclared, so it allows all), `Some(vec![])` (declared empty, so it allows nothing), or
    /// `Some` of two fully symbolic rules, prefix lengths included, so the proof also covers the
    /// out-of-range prefixes [`Ipv4Cidr::contains`] must survive. Two rules is what catches a scan
    /// that reads only one element or stops one short of the end. A third adds no failure shape.
    fn two_cidrs() -> Option<Vec<Ipv4Cidr>> {
        match (kani::any::<bool>(), kani::any::<bool>()) {
            (false, _) => None,
            (true, false) => Some(Vec::new()),
            (true, true) => Some(Vec::from([
                kani::any::<Ipv4Cidr>(),
                kani::any::<Ipv4Cidr>(),
            ])),
        }
    }

    /// The declared-port dimension, in [`two_cidrs`]'s shape: nothing declared, or two declared internal ports — one per
    /// transport the record can name, their ports fully symbolic, so the
    /// proof covers the one port declared on both transports, the two
    /// ports declared on one, and every other port beside them. No
    /// `Option` wrapper: an absent ingress declaration is the empty list,
    /// the deny-all-external default [`IngressRules::from_policy`] compiles.
    /// The transports stay concrete — TCP and UDP are the only two
    /// `validate_policy` lets a declaration carry — while the port a box
    /// is listening on, below, stays fully symbolic.
    fn two_declared_ports() -> Vec<(IpProto, u16)> {
        match kani::any::<bool>() {
            false => Vec::new(),
            true => Vec::from([
                (IpProto::Tcp, kani::any::<u16>()),
                (IpProto::Udp, kani::any::<u16>()),
            ]),
        }
    }

    /// The permit range under every declaration there is: absent (nothing
    /// is permitted), or inclusive with fully symbolic ends — including
    /// the inverted pair, which the decision must read as permitting
    /// nothing rather than everything.
    fn a_range() -> Option<(u16, u16)> {
        kani::any::<bool>().then_some((kani::any::<u16>(), kani::any::<u16>()))
    }

    /// The dynamic stance under every setting there is: absent (the
    /// default deny), allow, deny, or ask — all four, so the proof covers
    /// the stance that publishes and each one that must not.
    fn a_stance() -> Option<DynamicIngress> {
        match (kani::any::<bool>(), kani::any::<bool>()) {
            (false, false) => None,
            (false, true) => Some(DynamicIngress::Allow),
            (true, false) => Some(DynamicIngress::Deny),
            (true, true) => Some(DynamicIngress::Ask),
        }
    }

    /// A port a process in the box is listening on, on the transport it listens with, is
    /// published exactly when no declaration names it on that transport, the box's stance is
    /// `allow`, and the port falls inside the permit range. It is stated as an iff over the three
    /// verdicts, so neither the published nor the withheld arm can become unreachable, and a port
    /// declared on the listener's transport is never the listener watcher's to publish or to
    /// withdraw. A port declared on the other transport alone is in the proof, where the verdict
    /// must fall to the rules rather than answer `Declared`.
    ///
    /// The listened transport rides the two variants a declaration can name. Every loop compares
    /// scalars over at most two declared ports, so the bound of 6 leaves trips to spare.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_listen_verdict_publishes_only_permitted_ports() {
        let listen: u16 = kani::any();
        let listen_proto = if kani::any::<bool>() {
            IpProto::Tcp
        } else {
            IpProto::Udp
        };
        let ingress = IngressRules::new(two_declared_ports(), a_range(), a_stance());
        let declares = ingress
            .declared
            .iter()
            .any(|(proto, port)| *proto == listen_proto && *port == listen);
        let permitted = ingress
            .permitted
            .is_some_and(|(low, high)| low <= listen && listen <= high);
        let published =
            matches!(ingress.dynamic, Some(DynamicIngress::Allow)) && !declares && permitted;
        let expected = if declares {
            ListenVerdict::Declared
        } else if published {
            ListenVerdict::Publish
        } else {
            ListenVerdict::Deny
        };
        assert_eq!(ingress.listen_verdict(listen_proto, listen), expected);
    }

    /// NET-067's property, the rebinding half: **for every resolved answer
    /// set and every allow, deny, and infrastructure-deny CIDR set, the
    /// admitted set contains no denied address** — proved in two parts that
    /// share one set of rule lists:
    ///
    /// * the per-address decision, restated as an iff over one fully
    ///   symbolic answer so neither arm can silently become unreachable (the
    ///   rcache harness pattern) — this is the exhaustive half, over every
    ///   IPv4 answer there is;
    /// * the set-shaped wrapper, over an answer set of two symbolic
    ///   addresses, asserting the split loses nothing (the counts match the
    ///   oracle) and that every address the wrapper admitted passes the
    ///   oracle — so no cross-answer coupling (admit one because another is
    ///   clean) and no loss can hide.
    ///
    /// Every CIDR set rides [`two_cidrs`]: `None`, empty, or two symbolic
    /// rules — **two** per set, one tighter than the tier text's "at most
    /// 4", because two rules is
    /// what catches a scan that reads only one element or stops one short
    /// of the end, and a third adds no failure shape while it multiplies
    /// CBMC's search. Both list-shaped halves of the infrastructure set
    /// ride it too, so a set-shaped hole that only opens at three or more
    /// rules is outside this proof's bound — stated here rather than left
    /// to be read off the tier text. The plane rides one symbolic CIDR,
    /// which is exactly what the set holds it as.
    ///
    /// The unwind bound is 4. No loop this proof unwinds runs past its third
    /// check: the set scans walk lists of at most two CIDRs, the answer-set
    /// loop walks two answers, and every comparison here is [`Ipv4Cidr::contains`]'s u32 mask arithmetic, so there is no
    /// address-equality loop to buy extra trips for. (The wrapper's `Vec`s
    /// are pre-sized to the answer count, so no growth copy enters the proof
    /// either.)
    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_rebinding_intersection_admits_no_denied_address() {
        let allow = two_cidrs();
        let deny = two_cidrs();
        let infrastructure = InfrastructureDenySet {
            fixed: two_cidrs().unwrap_or_default(),
            plane: kani::any(),
            rfc1918: two_cidrs().unwrap_or_default(),
        };
        // Whether the answers below come for a box-zone name —
        // the one fact that decides which side of the fabric plane an
        // answer is admitted on.
        let box_zone: bool = kani::any();
        // The oracle's one question, restated over CIDR math alone: may this
        // answer be admitted — not denied by the box, not in a fixed
        // infrastructure range, on the plane's zone-answering side (inside
        // for a zone name, outside for any other), and not in RFC 1918 that
        // `allow_subnets` does not cover?
        let admissible = |answer: [u8; 4]| {
            let denied = deny
                .as_deref()
                .is_some_and(|list| list.iter().any(|cidr| cidr.contains(answer)));
            let fixed = infrastructure
                .fixed
                .iter()
                .any(|cidr| cidr.contains(answer));
            let plane = box_zone != infrastructure.plane.contains(answer);
            let rfc1918 = infrastructure
                .rfc1918
                .iter()
                .any(|cidr| cidr.contains(answer));
            let covers = allow
                .as_deref()
                .is_none_or(|list| list.iter().any(|cidr| cidr.contains(answer)));
            !denied && !fixed && !plane && (!rfc1918 || covers)
        };

        // Part one: the per-address decision, iff the oracle, over every
        // IPv4 answer.
        let answer: [u8; 4] = kani::any();
        let admitted = rebinding_admits(
            answer,
            box_zone,
            allow.as_deref(),
            deny.as_deref(),
            &infrastructure,
        )
        .is_ok();
        assert_eq!(admitted, admissible(answer));

        // Part two: the wrapper over a two-answer set — the split is exact,
        // and everything it admitted passes the oracle.
        let answers = [kani::any::<[u8; 4]>(), kani::any::<[u8; 4]>()];
        let split = rebinding_intersection(
            &answers,
            box_zone,
            allow.as_deref(),
            deny.as_deref(),
            &infrastructure,
        );
        let expected: usize = answers.iter().filter(|a| admissible(**a)).count();
        assert_eq!(split.admitted.len(), expected);
        assert_eq!(split.refused.len(), answers.len() - expected);
        for address in &split.admitted {
            kani::cover!(true);
            assert!(
                admissible(*address),
                "the admitted set holds an address the oracle denies"
            );
        }
        for (address, _) in &split.refused {
            kani::cover!(true);
            assert!(!admissible(*address), "an admissible answer was refused");
        }
    }
}
