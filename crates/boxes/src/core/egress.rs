//! The egress verdict for one frame, and the pure decisions and shared bounds beside it.
//!
//! Contains the frame summary and rule compiler, [`verdict`], the DNS rebinding intersection, the
//! admission and reply-flow bounds both gates read, and the listen-publication rules. Nothing here
//! touches sockets, tasks or clocks, which lets the Kani harness exhaust the decisions.

use std::collections::HashMap;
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
/// the VM host's gate rows and the Kani oracle decide without it.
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

    fn passes_host_alias_on(&self, dst: [u8; 4]) -> bool {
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
    fn drop_reason(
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
/// carries ACK. A flow ends at the box's FIN or an RST from either end. A client's FIN is a
/// half-close, so the box's answer still in flight behind it is a reply.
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

/// How long a TCP inbound flow's record keeps admitting after any segment in either direction. The
/// record's own end is read from the wire (the box's FIN, or an RST from either end), so this only
/// reclaims a flow nothing has ridden.
pub const REPLY_TCP_IDLE_CAP: Duration = Duration::from_mins(5);

/// How many inbound flows one box holds records for, failing closed. A new inbound flow that finds
/// the table full is refused at ingress: the opening frame is not delivered, so the client's
/// connect fails. Recorded flows keep refreshing. Expired records are swept before the cap is
/// spent, at most once per [`REPLY_FLOW_SWEEP_INTERVAL`]. Both gates read this cap.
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
    /// (`credentialed_upstream`), through [`proxy_lane_admits`]. Every other frame to the address
    /// is dropped ahead of the rules.
    proxy: Option<ProxyListener>,
    /// Whether this box declared a credentialed upstream ([`crate::CredentialedUpstream`]), the one
    /// thing that opens the listener in `proxy`. No egress rule stands in for it, so a lane-less
    /// box's frame to the listener is dropped like any other frame to the proxy's address.
    credentialed_upstream: bool,
    /// The box's lease on the switch, the one source address its frames may carry.
    lease: [u8; 4],
    /// The switch's own addresses, subtracted from whatever the CIDR dimensions admit
    /// ([`SwitchOwnAddresses`]). `None` subtracts nothing: the VM host's gate rows are compiled
    /// this way and decide by their own copies, and the Kani oracle holds that shape.
    switch_own: Option<SwitchOwnAddresses>,
}

impl EgressRules {
    /// Assembles a rule set from its dimensions, the shape the Kani proof and
    /// [`EgressRules::from_policy`] share. It knows no Box Egress Proxy, so no address is dropped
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
}

/// An [`IpProto`]'s IPv4 wire number. Exhaustive, so a new variant must name its own number here or
/// fail to compile instead of landing in an allow list under a wrong one.
fn wire_number(proto: IpProto) -> u8 {
    match proto {
        IpProto::Tcp => 6,
        IpProto::Udp => IPPROTO_UDP,
        IpProto::Icmp => 1,
    }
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
/// undeclared family, a truncated frame), none of which [`verdict`] admits either way. An ARP
/// frame's source is its sender protocol address whatever protocol type it claims, so ARP cannot
/// announce a foreign address.
#[must_use]
pub fn foreign_source(summary: &FrameSummary, lease: [u8; 4]) -> Option<DropReason> {
    let src = summary.src?;
    (src != lease).then_some(DropReason::ForeignSource { src, lease })
}

/// The lane predicate [`verdict`] reads for a frame to the Box Egress Proxy. The listener is
/// admitted only for a box that declared a credentialed upstream (`declared`), and only as the
/// whole (address, port, protocol) triple, never the address alone. [`PROXY_DIRECT_TLS_PORT`] over
/// the listener's protocol is the one other port admitted, where the proxy takes a `dns`-steered
/// box's direct TLS.
#[must_use]
pub fn proxy_lane_admits(declared: bool, listener: ProxyListener, summary: &FrameSummary) -> bool {
    declared
        && summary.dst == Some(listener.addr)
        && summary.proto == Some(listener.proto)
        && (summary.dst_port == listener.port || summary.dst_port == PROXY_DIRECT_TLS_PORT)
}

/// The admit-or-drop decision for one frame summary against one box's rules, the function the Kani
/// harness exhausts.
///
/// The order of the checks is part of the contract:
///
/// 1. The lease check comes first, so a frame from a foreign source is rejected whatever family or
///    destination it carries.
/// 2. ARP is admitted. IPv6, undeclared families and truncated frames are dropped. VLAN tags count
///    as undeclared, because admitting an encapsulation would give it a path around the rules.
/// 3. For IPv4, the resolver carve-out comes before the rules, so a box that denies the resolver's
///    own subnet still resolves. The proxy listener for a box with a lane comes with it. Every
///    other frame to the proxy's address is then dropped, so no open dimension opens it.
/// 4. The switch's own addresses are subtracted, outside the openings that fall through.
/// 5. `allow_protocols`, then `deny_subnets`, then `allow_subnets`.
#[must_use]
pub fn verdict(summary: &FrameSummary, rules: &EgressRules) -> FrameVerdict {
    if let Some(reason) = foreign_source(summary, rules.lease) {
        return FrameVerdict::Drop(reason);
    }
    match summary.family {
        FrameFamily::Arp => FrameVerdict::Admit,
        FrameFamily::Ipv6 => FrameVerdict::Drop(DropReason::Ipv6),
        FrameFamily::UndeclaredFamily(ethertype) => {
            FrameVerdict::Drop(DropReason::UndeclaredFamily(ethertype))
        }
        FrameFamily::Truncated => FrameVerdict::Drop(DropReason::Truncated),
        FrameFamily::Ipv4 => verdict_ipv4(summary, rules),
    }
}

/// The IPv4 half of the verdict. A frame with no readable address or protocol drops as truncated.
fn verdict_ipv4(summary: &FrameSummary, rules: &EgressRules) -> FrameVerdict {
    let Some(dst) = summary.dst else {
        return FrameVerdict::Drop(DropReason::Truncated);
    };
    let Some(proto) = summary.proto else {
        return FrameVerdict::Drop(DropReason::Truncated);
    };
    // The resolver Minimal owns for the box is admitted at its address and port whatever the rules
    // say, because no box can be denied its own resolution.
    if proto == IPPROTO_UDP && dst == rules.resolver && summary.dst_port == DNS_PORT {
        return FrameVerdict::Admit;
    }
    // The proxy's listener for a box that declared a credentialed upstream is admitted beside the
    // rules. A frame to the address at any other port or protocol, or from a box that declared no
    // lane, is not the listener and falls to the drop below.
    if let Some(listener) = rules.proxy
        && proxy_lane_admits(rules.credentialed_upstream, listener, summary)
    {
        return FrameVerdict::Admit;
    }
    // Every other frame to the proxy's address is dropped ahead of the rules, under the rule string
    // the host-side gate uses, so an allow-all box's open dimensions buy nothing at the address. A
    // native host runs no minvmd gate beside the relay, so this leg refuses a lane-less box's frame
    // to the listener. On a VM host this leg drops first, so the gate never sees the frame and the
    // refusal is counted once.
    if let Some(listener) = rules.proxy
        && dst == listener.addr
    {
        return FrameVerdict::Drop(DropReason::UncredentialedProxyDestination { dst, proto });
    }
    // The switch's own addresses are decided ahead of the dimensions below, so no open
    // `allow_subnets` and no DNS pin turns the machine's control surface back into a destination.
    // Their openings fall through to those dimensions. A drop here is never a reset.
    if let Some(own) = &rules.switch_own
        && let Some(reason) = own.drop_reason(summary.dst_port, dst, proto, rules.proxy)
    {
        return FrameVerdict::Drop(reason);
    }
    if let Some(allow) = &rules.allow_protocols
        && !allow.contains(&proto)
    {
        return FrameVerdict::Drop(DropReason::UndeclaredProtocol { proto });
    }
    if let Some(deny) = &rules.deny_subnets
        && deny.iter().any(|cidr| cidr.contains(dst))
    {
        return FrameVerdict::Drop(DropReason::DeniedSubnet { dst, proto });
    }
    // A box that names `host.min.internal` reaches the alias through the gate past this leg, so an
    // `allow_subnets` that does not cover the alias does not drop it here.
    if let Some(allow) = &rules.allow_subnets
        && !allow.iter().any(|cidr| cidr.contains(dst))
        && !rules
            .switch_own
            .as_ref()
            .is_some_and(|own| own.passes_host_alias_on(dst))
    {
        return FrameVerdict::Drop(DropReason::UndeclaredSubnet { dst, proto });
    }
    FrameVerdict::Admit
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

/// One recorded inbound flow: when its record dies, and whether the box has answered on it.
/// `replied` selects a UDP record's window ([`REPLY_UDP_UNREPLIED_WINDOW`] or
/// [`REPLY_UDP_REPLIED_WINDOW`]). A TCP record's end is read from the wire, so it ignores
/// `replied`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyRecord {
    /// The instant past which the record is no longer live.
    deadline: Instant,
    /// Whether the box has answered on the flow.
    replied: bool,
}

impl ReplyRecord {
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
        /// Whether the table is now at its cap.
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
    /// box's answer until the box's own FIN.
    Ended,
    /// The frame opens no record: a mid-stream TCP segment (only a bare SYN
    /// opens a TCP record, never a mid-stream ACK) or a protocol with no
    /// flow to read. Delivered, and nothing recorded.
    Untracked,
    /// The box's table is at its cap and the sweep freed nothing: the flow
    /// is refused at ingress — the frame is **not** delivered, the client's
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
    /// The live records, keyed by the client's five-tuple.
    flows: HashMap<FlowTuple, ReplyRecord>,
    /// The working values the record's timers read, held as fields so the
    /// relay-level proofs can shrink them for a hand-held clock.
    udp_unreplied_window: Duration,
    udp_replied_window: Duration,
    tcp_idle_cap: Duration,
    /// The per-box cap on live records.
    cap: usize,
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
            flows: HashMap::new(),
            udp_unreplied_window: REPLY_UDP_UNREPLIED_WINDOW,
            udp_replied_window: REPLY_UDP_REPLIED_WINDOW,
            tcp_idle_cap: REPLY_TCP_IDLE_CAP,
            cap: REPLY_MAX_FLOWS_PER_BOX,
            sweep_interval: REPLY_FLOW_SWEEP_INTERVAL,
            last_sweep: None,
            refused_at_cap: 0,
        }
    }

    /// Shrinks the record's timers so a proof can run a record's whole life. The caller keeps
    /// `replied` at least as long as `unreplied`.
    pub fn shrink_windows(&mut self, unreplied: Duration, replied: Duration, tcp_idle: Duration) {
        self.udp_unreplied_window = unreplied;
        self.udp_replied_window = replied;
        self.tcp_idle_cap = tcp_idle;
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
    /// ended by the client's RST. A TCP FIN or RST from the box on a live flow is admitted and ends
    /// the record. The client's FIN ends nothing, because a client that half-closes
    /// (`shutdown(SHUT_WR)`, as `socat` and `nc -N` do) is still reading. A UDP answer moves the
    /// record onto the replied window and refreshes it, and a TCP answer refreshes the idle cap.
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
            if flags & (TCP_FIN | TCP_RST) != 0 {
                self.flows.remove(&reply);
                return true;
            }
            record.deadline = now + self.tcp_idle_cap;
        } else {
            record.replied = true;
            record.deadline = now + self.udp_replied_window;
        }
        true
    }

    /// What one *delivered* inbound frame did to the box's record. Only the ingress leg calls it,
    /// after deciding the frame goes toward a published port.
    ///
    /// An opening packet opens a record: a bare SYN for TCP, so a mid-stream segment opens nothing
    /// and no flow the box did not first accept is recorded, and any datagram for UDP. A live
    /// record's inbound traffic refreshes it, and an inbound RST ends it. An inbound FIN refreshes
    /// it like any segment, because it half-closes the client's side only and the box's answer is
    /// still owed. At the cap a *new* flow is refused and counted, while existing flows keep
    /// refreshing.
    #[must_use = "the flow outcome's RefusedAtCap half is the only refusal signal the caller gets"]
    pub fn observe_inbound(&mut self, tuple: FlowTuple, flags: u8, now: Instant) -> InboundFlow {
        // A live record first. A client's RST ends it, though the frame is still delivered.
        if let Some(record) = self.flows.get_mut(&tuple) {
            if record.deadline <= now {
                self.flows.remove(&tuple);
            } else if tuple.proto == IPPROTO_TCP && flags & TCP_RST != 0 {
                self.flows.remove(&tuple);
                return InboundFlow::Ended;
            } else {
                // A client's FIN lands here: a half-close, not an end. Ending the record would drop
                // the box's answer to a client that shut down its sending side after its request.
                //
                // A UDP record the box already answered stays on the replied window. The client's
                // next datagram never demotes it.
                let window = if tuple.proto == IPPROTO_TCP {
                    self.tcp_idle_cap
                } else if record.replied {
                    self.udp_replied_window
                } else {
                    self.udp_unreplied_window
                };
                record.deadline = now + window;
                return InboundFlow::Refreshed;
            }
        }
        let opening = tuple.proto == IPPROTO_UDP
            || (tuple.proto == IPPROTO_TCP && flags & TCP_SYN != 0 && flags & TCP_ACK == 0);
        if !opening {
            return InboundFlow::Untracked;
        }
        // At the cap, sweep the expired records before refusing, so the cap bounds live records.
        if self.flows.len() >= self.cap && !self.sweep(now) {
            self.refused_at_cap = self.refused_at_cap.saturating_add(1);
            return InboundFlow::RefusedAtCap;
        }
        self.flows.insert(
            tuple,
            ReplyRecord {
                deadline: now
                    + if tuple.proto == IPPROTO_TCP {
                        self.tcp_idle_cap
                    } else {
                        self.udp_unreplied_window
                    },
                replied: false,
            },
        );
        InboundFlow::Recorded {
            filled: self.flows.len() >= self.cap,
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

/// The client configuration table that holds the host exposures. Only the
/// client `config.toml` sets it. A project cannot.
pub const HOST_EXPOSURES_TABLE: &str = "host-exposures";

/// The warning for a project `minimal.toml` with a `[host-exposures]`
/// table.
pub const PROJECT_HOST_EXPOSURES_IGNORED: &str = "minimal.toml has a [host-exposures] table. \
     A project cannot open host ports to its boxes, so the table is ignored. Put the table in \
     your own config.toml instead. Run `min dirs` to find that file.";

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

    /// Broadcast - 2 of the default /16, the daemon's own address on the switch.
    const NODE: [u8; 4] = [100, 64, 255, 253];

    /// Broadcast - 3 of the default /16, where a credentialed lane's listener answers.
    const BEP_PEER: [u8; 4] = [100, 64, 255, 252];

    const IPPROTO_TCP: u8 = 6;

    fn deny_all() -> EgressRules {
        EgressRules::new(
            Some(Vec::new()),
            Some(Vec::new()),
            Some(Vec::new()),
            RESOLVER,
            LEASE,
        )
    }

    fn own_addresses() -> SwitchOwnAddresses {
        SwitchOwnAddresses::new(RESOLVER, HOST_ALIAS, NODE, BEP_PEER)
    }

    /// `allow_subnets` covers the whole switch subnet, so any drop at a switch address is the
    /// own-address subtraction's alone.
    fn covering_with(own: SwitchOwnAddresses) -> EgressRules {
        EgressRules::new(
            None,
            Some(vec![Ipv4Cidr {
                addr: [100, 64, 0, 0],
                prefix: 16,
            }]),
            None,
            RESOLVER,
            LEASE,
        )
        .with_switch_own_addresses(own)
    }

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

    fn admits(frame: &[u8], rules: &EgressRules) -> bool {
        matches!(verdict(&summarize(frame), rules), FrameVerdict::Admit)
    }

    #[test]
    fn families_decided_without_rules() {
        let allow_all = EgressRules::from_policy(None, RESOLVER, LEASE);
        let arp = eth_frame(ETHERTYPE_ARP, &arp_payload(LEASE));
        assert!(
            admits(&arp, &allow_all) && admits(&arp, &deny_all()),
            "ARP is a declared path for every box"
        );
        let ipv6 = eth_frame(ETHERTYPE_IPV6, &[0u8; 40]);
        assert!(
            !admits(&ipv6, &allow_all) && !admits(&ipv6, &deny_all()),
            "IPv6 has no admission path under any declaration"
        );
        for ethertype in [0x8100, 0x88A2, 0x0000] {
            let undeclared = eth_frame(ethertype, &[0u8; 8]);
            let why = match verdict(&summarize(&undeclared), &allow_all) {
                FrameVerdict::Drop(DropReason::UndeclaredFamily(et)) => et,
                other => panic!("expected an undeclared family, got {other:?}"),
            };
            assert_eq!(why, ethertype);
            assert!(
                !admits(&undeclared, &allow_all),
                "ethertype {ethertype:#06x} is not a declared path"
            );
        }
        assert_eq!(
            summarize(&[0u8; 13]).family,
            FrameFamily::Truncated,
            "a frame shorter than an Ethernet header is truncated"
        );
    }

    #[test]
    fn foreign_source_is_rejected_whatever_it_carries() {
        let allow_all = EgressRules::from_policy(None, RESOLVER, LEASE);
        let spoofed = ipv4_frame_from([203, 0, 113, 7], IPPROTO_TCP, [10, 1, 2, 3], 443);
        assert_eq!(
            verdict(&summarize(&spoofed), &allow_all),
            FrameVerdict::Drop(DropReason::ForeignSource {
                src: [203, 0, 113, 7],
                lease: LEASE,
            })
        );
        assert!(admits(
            &ipv4_frame(IPPROTO_TCP, [10, 1, 2, 3], 443),
            &allow_all
        ));

        let dns = ipv4_frame_from([203, 0, 113, 7], IPPROTO_UDP, RESOLVER, DNS_PORT);
        assert_eq!(
            verdict(&summarize(&dns), &deny_all()),
            FrameVerdict::Drop(DropReason::ForeignSource {
                src: [203, 0, 113, 7],
                lease: LEASE,
            })
        );
        assert!(admits(
            &ipv4_frame(IPPROTO_UDP, RESOLVER, DNS_PORT),
            &deny_all()
        ));

        let arp = eth_frame(ETHERTYPE_ARP, &arp_payload(LEASE));
        assert!(admits(&arp, &deny_all()), "the lease's own ARP resolves");
        assert_eq!(summarize(&arp).source(), Some(LEASE));
        let arp_spoof = eth_frame(ETHERTYPE_ARP, &arp_payload([203, 0, 113, 7]));
        assert_eq!(
            verdict(&summarize(&arp_spoof), &deny_all()),
            FrameVerdict::Drop(DropReason::ForeignSource {
                src: [203, 0, 113, 7],
                lease: LEASE,
            })
        );

        // The sender address starts 14 bytes into the ARP payload, so 14 bytes stop short of it.
        let short_arp = eth_frame(ETHERTYPE_ARP, &arp_payload(LEASE)[..14]);
        assert_eq!(summarize(&short_arp).family, FrameFamily::Truncated);
        assert!(!admits(&short_arp, &allow_all));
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

        let allow_all = EgressRules::from_policy(None, RESOLVER, LEASE);
        let foreign = [203, 0, 113, 7];

        let odd = eth_frame(ETHERTYPE_ARP, &arp_claiming(0x1234, 6, 4, &foreign));
        assert_eq!(summarize(&odd).family, FrameFamily::Arp);
        assert_eq!(summarize(&odd).source(), Some(foreign));
        assert_eq!(
            verdict(&summarize(&odd), &allow_all),
            FrameVerdict::Drop(DropReason::ForeignSource {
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
        assert!(
            admits(&own, &deny_all()),
            "the lease's own ARP resolves under a foreign protocol type too"
        );

        let long_hlen = eth_frame(ETHERTYPE_ARP, &arp_claiming(0x0800, 200, 4, &[]));
        assert_eq!(summarize(&long_hlen).family, FrameFamily::Truncated);
        assert!(!admits(&long_hlen, &allow_all));
    }

    #[test]
    fn deny_all_still_reaches_the_resolver() {
        let rules = deny_all();
        assert!(
            admits(&ipv4_frame(IPPROTO_UDP, RESOLVER, DNS_PORT), &rules),
            "DNS to the resolver is the one carve-out from a deny-all verdict"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_UDP, RESOLVER, 54), &rules),
            "the carve-out is by port too"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_TCP, RESOLVER, DNS_PORT), &rules),
            "and by protocol"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_UDP, [100, 64, 0, 2], DNS_PORT), &rules),
            "a neighbouring address is not the resolver"
        );
        let denied_subnet = EgressRules::new(
            Some(Vec::new()),
            Some(Vec::new()),
            Some(vec![Ipv4Cidr {
                addr: [100, 64, 0, 0],
                prefix: 16,
            }]),
            RESOLVER,
            LEASE,
        );
        assert!(
            admits(&ipv4_frame(IPPROTO_UDP, RESOLVER, DNS_PORT), &denied_subnet),
            "the carve-out comes before the deny rules"
        );
    }

    #[test]
    fn proxy_lane_admits_tls_443_and_listener_port_only() {
        const PROXY: [u8; 4] = [100, 64, 255, 252];
        let laned = deny_all().with_credentialed_upstream(PROXY);
        assert!(
            admits(&ipv4_frame(IPPROTO_TCP, PROXY, PROXY_LISTENER_PORT), &laned),
            "TCP to the proxy's listener is admitted for a laned box"
        );
        assert!(
            admits(
                &ipv4_frame(IPPROTO_TCP, PROXY, PROXY_DIRECT_TLS_PORT),
                &laned
            ),
            "TCP 443 at the proxy's address is admitted for a laned box"
        );
        assert!(
            !admits(
                &ipv4_frame(IPPROTO_UDP, PROXY, PROXY_DIRECT_TLS_PORT),
                &laned
            ),
            "UDP 443 at the proxy's address stays rejected"
        );
        assert!(
            !admits(
                &ipv4_frame(IPPROTO_TCP, PROXY, PROXY_DIRECT_TLS_PORT),
                &deny_all().with_box_egress_proxy(PROXY)
            ),
            "a box that declared no lane does not reach port 443 at the proxy's address"
        );
        for port in [80, 444, 8080, 8443] {
            assert!(
                !admits(&ipv4_frame(IPPROTO_TCP, PROXY, port), &laned),
                "TCP {port} at the proxy's address is not the lane's"
            );
        }
        assert!(
            !admits(
                &ipv4_frame(IPPROTO_TCP, [203, 0, 113, 7], PROXY_DIRECT_TLS_PORT),
                &laned
            ),
            "TCP 443 to an outside destination stays denied"
        );
    }

    #[test]
    fn proxy_lane_admits_only_the_listener() {
        const PROXY: [u8; 4] = [100, 64, 255, 252];
        let laned = deny_all().with_credentialed_upstream(PROXY);
        assert!(
            admits(&ipv4_frame(IPPROTO_TCP, PROXY, PROXY_LISTENER_PORT), &laned),
            "TCP to the proxy's listener is admitted beside the deny-all"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_TCP, PROXY, 444), &laned),
            "the lane holds the listener's port and 443 only, not the address"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_TCP, PROXY, 8080), &laned),
            "nor any other port at the proxy's address"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_UDP, PROXY, PROXY_LISTENER_PORT), &laned),
            "and not for any protocol but the listener's"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_UDP, PROXY, 53), &laned),
            "a datagram to the proxy's address is any other destination"
        );
        assert!(
            admits(&ipv4_frame(IPPROTO_UDP, RESOLVER, DNS_PORT), &laned),
            "the resolver carve-out is untouched beside the lane"
        );
        assert!(
            !admits(
                &ipv4_frame_from([203, 0, 113, 7], IPPROTO_TCP, PROXY, PROXY_LISTENER_PORT),
                &laned
            ),
            "a foreign source to the listener is the lease check's drop, never the lane's admit"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_TCP, [203, 0, 113, 7], 443), &laned),
            "an outside destination stays denied"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_TCP, [100, 64, 255, 254], 8118), &laned),
            "the host alias on the same switch is not the lane's address"
        );
        let other_port = ipv4_frame(IPPROTO_TCP, PROXY, 444);
        assert_eq!(
            verdict(&summarize(&other_port), &laned),
            FrameVerdict::Drop(DropReason::UncredentialedProxyDestination {
                dst: PROXY,
                proto: IPPROTO_TCP,
            }),
            "the proxy's address is dropped ahead of the deny rules, named the gate's way"
        );
        let allow_all_laned =
            EgressRules::from_policy(None, RESOLVER, LEASE).with_credentialed_upstream(PROXY);
        let allow_all_unlaned =
            EgressRules::from_policy(None, RESOLVER, LEASE).with_box_egress_proxy(PROXY);
        for (label, rules) in [
            ("an allow-all box that declared the lane", &allow_all_laned),
            ("an allow-all box that declared no lane", &allow_all_unlaned),
        ] {
            let tcp_other_port = ipv4_frame(IPPROTO_TCP, PROXY, 444);
            assert_eq!(
                verdict(&summarize(&tcp_other_port), rules),
                FrameVerdict::Drop(DropReason::UncredentialedProxyDestination {
                    dst: PROXY,
                    proto: IPPROTO_TCP,
                }),
                "{label}: TCP to another port at the proxy's address is the address's drop, not the rules'"
            );
            let steered_quic = ipv4_frame(IPPROTO_UDP, PROXY, 443);
            assert_eq!(
                verdict(&summarize(&steered_quic), rules),
                FrameVerdict::Drop(DropReason::UncredentialedProxyDestination {
                    dst: PROXY,
                    proto: IPPROTO_UDP,
                }),
                "{label}: a UDP datagram to the proxy's address is the address's drop too"
            );
        }
        let listener_triple = ipv4_frame(IPPROTO_TCP, PROXY, PROXY_LISTENER_PORT);
        let refused = FrameVerdict::Drop(DropReason::UncredentialedProxyDestination {
            dst: PROXY,
            proto: IPPROTO_TCP,
        });
        assert_eq!(
            verdict(&summarize(&listener_triple), &allow_all_unlaned),
            refused,
            "a lane-less box's listener triple is the address's drop, not the rules'"
        );
        assert_eq!(
            verdict(
                &summarize(&listener_triple),
                &deny_all().with_box_egress_proxy(PROXY)
            ),
            refused,
            "a deny-all box that declared no lane still reaches no listener"
        );
        assert!(
            !admits(&listener_triple, &deny_all()),
            "the declaration is the one thing that opens the listener"
        );
    }

    #[test]
    fn switch_addresses_egress_dropped_not_reset() {
        let covering = covering_with(own_addresses());
        let allow_all = EgressRules::from_policy(None, RESOLVER, LEASE)
            .with_switch_own_addresses(own_addresses());
        for (label, rules) in [
            ("a covering allow list", &covering),
            ("the allow-all default", &allow_all),
        ] {
            let api = ipv4_frame(IPPROTO_TCP, RESOLVER, 443);
            assert_eq!(
                verdict(&summarize(&api), rules),
                FrameVerdict::Drop(DropReason::InfrastructureDestination {
                    dst: RESOLVER,
                    proto: IPPROTO_TCP,
                }),
                "{label}: TCP to the gateway is the set's drop, whatever the rules admit"
            );
            let api_udp = ipv4_frame(IPPROTO_UDP, RESOLVER, 80);
            assert_eq!(
                verdict(&summarize(&api_udp), rules),
                FrameVerdict::Drop(DropReason::InfrastructureDestination {
                    dst: RESOLVER,
                    proto: IPPROTO_UDP,
                }),
                "{label}: and so is UDP to another port there"
            );
            let icmp = ipv4_frame(1, RESOLVER, 0);
            assert_eq!(
                verdict(&summarize(&icmp), rules),
                FrameVerdict::Drop(DropReason::InfrastructureDestination {
                    dst: RESOLVER,
                    proto: 1,
                }),
                "{label}: ICMP at the gateway is the set's drop with the rest"
            );
            let node_ssh = ipv4_frame(IPPROTO_TCP, NODE, 22);
            assert_eq!(
                verdict(&summarize(&node_ssh), rules),
                FrameVerdict::Drop(DropReason::InfrastructureDestination {
                    dst: NODE,
                    proto: IPPROTO_TCP,
                }),
                "{label}: the node address is not a destination, at any port"
            );
            let peer = ipv4_frame(IPPROTO_TCP, BEP_PEER, PROXY_LISTENER_PORT);
            assert_eq!(
                verdict(&summarize(&peer), rules),
                FrameVerdict::Drop(DropReason::InfrastructureDestination {
                    dst: BEP_PEER,
                    proto: IPPROTO_TCP,
                }),
                "{label}: the proxy's peer without a listener is the set's drop too"
            );
        }
        let reason = DropReason::InfrastructureDestination {
            dst: RESOLVER,
            proto: IPPROTO_TCP,
        };
        assert_eq!(reason.rule(), "egress-infrastructure-destination");
        assert_eq!(reason.destination(), Some(RESOLVER));
        assert_eq!(reason.protocol(), Some(IPPROTO_TCP));
        let sibling = ipv4_frame(IPPROTO_TCP, [100, 64, 0, 10], 80);
        assert!(
            admits(&sibling, &covering),
            "a sibling box's lease is not one of the switch's own addresses"
        );
    }

    #[test]
    fn switch_address_openings_admit_only_their_ports() {
        let deny_all_set = deny_all().with_switch_own_addresses(own_addresses());
        let allow_all = EgressRules::from_policy(None, RESOLVER, LEASE)
            .with_switch_own_addresses(own_addresses());
        let covering = covering_with(own_addresses());

        assert!(
            admits(&ipv4_frame(IPPROTO_UDP, RESOLVER, DNS_PORT), &deny_all_set),
            "the resolver's UDP port answers a deny-all box, as it always did"
        );
        assert!(
            admits(&ipv4_frame(IPPROTO_TCP, RESOLVER, DNS_PORT), &allow_all),
            "a TCP query the rules admit is admitted through the opening"
        );
        assert!(
            !admits(&ipv4_frame(IPPROTO_TCP, RESOLVER, DNS_PORT), &deny_all_set),
            "the opening does not move the rules' floor: a deny-all box's \
             TCP query keeps the refusal its rules give it"
        );
        for proto in [IPPROTO_TCP, IPPROTO_UDP] {
            let neighbouring = ipv4_frame(proto, RESOLVER, 54);
            assert_eq!(
                verdict(&summarize(&neighbouring), &covering),
                FrameVerdict::Drop(DropReason::InfrastructureDestination {
                    dst: RESOLVER,
                    proto,
                }),
                "the resolver's opening is port {DNS_PORT}'s alone, not {proto}'s"
            );
        }

        let laned = deny_all()
            .with_credentialed_upstream(BEP_PEER)
            .with_switch_own_addresses(own_addresses());
        assert!(
            admits(
                &ipv4_frame(IPPROTO_TCP, BEP_PEER, PROXY_LISTENER_PORT),
                &laned
            ),
            "the credentialed lane's listener opens beside a deny-all, set attached"
        );
        let other_port = ipv4_frame(IPPROTO_TCP, BEP_PEER, 444);
        assert_eq!(
            verdict(&summarize(&other_port), &laned),
            FrameVerdict::Drop(DropReason::UncredentialedProxyDestination {
                dst: BEP_PEER,
                proto: IPPROTO_TCP,
            }),
            "another port at the peer is the proxy arm's drop, not the set's: \
             the lane is the address's whole opening"
        );
        let laned_allow_all = EgressRules::from_policy(None, RESOLVER, LEASE)
            .with_credentialed_upstream(BEP_PEER)
            .with_switch_own_addresses(own_addresses());
        assert_eq!(
            verdict(&summarize(&other_port), &laned_allow_all),
            FrameVerdict::Drop(DropReason::UncredentialedProxyDestination {
                dst: BEP_PEER,
                proto: IPPROTO_TCP,
            }),
            "an allow-all box on a credentialed lane cannot reach the peer off the listener"
        );
        assert_eq!(
            verdict(
                &summarize(&ipv4_frame(IPPROTO_TCP, HOST_ALIAS, 80)),
                &allow_all
            ),
            FrameVerdict::Drop(DropReason::InfrastructureDestination {
                dst: HOST_ALIAS,
                proto: IPPROTO_TCP,
            }),
            "with no exposure configured the alias has no opening, even for an allow-all box"
        );
        let exposed = own_addresses().with_host_exposure_ports([18081u16]);
        let allow_all_exposed = EgressRules::from_policy(None, RESOLVER, LEASE)
            .with_switch_own_addresses(exposed.clone());
        assert!(
            admits(
                &ipv4_frame(IPPROTO_TCP, HOST_ALIAS, 18081),
                &allow_all_exposed
            ),
            "an allow-all box reaches the configured exposure under its own rules"
        );
        assert_eq!(
            verdict(
                &summarize(&ipv4_frame(IPPROTO_TCP, HOST_ALIAS, 80)),
                &allow_all_exposed
            ),
            FrameVerdict::Drop(DropReason::InfrastructureDestination {
                dst: HOST_ALIAS,
                proto: IPPROTO_TCP,
            }),
            "and every other alias port is still the set's drop"
        );
        let deny_all_exposed = deny_all().with_switch_own_addresses(exposed);
        assert!(
            !admits(
                &ipv4_frame(IPPROTO_TCP, HOST_ALIAS, 18081),
                &deny_all_exposed
            ),
            "but adds no floor: the deny-all box's rules still refuse the exposure"
        );
    }

    #[test]
    fn switch_address_hostname_proxy_opening_is_interim() {
        const HOSTNAME_PROXY_PORT: u16 = 7654;
        let with_proxy = own_addresses().with_hostname_proxy_port(HOSTNAME_PROXY_PORT);
        let allow_all = EgressRules::from_policy(None, RESOLVER, LEASE)
            .with_switch_own_addresses(with_proxy.clone());
        let deny_all_set = deny_all().with_switch_own_addresses(with_proxy);
        let node_drop =
            |proto| FrameVerdict::Drop(DropReason::InfrastructureDestination { dst: NODE, proto });

        assert!(
            admits(
                &ipv4_frame(IPPROTO_TCP, NODE, HOSTNAME_PROXY_PORT),
                &allow_all
            ),
            "an allow-all box reaches the hostname proxy's port on the node"
        );
        assert_eq!(
            verdict(&summarize(&ipv4_frame(IPPROTO_TCP, NODE, 7655)), &allow_all),
            node_drop(IPPROTO_TCP),
            "and nothing else at the node address"
        );
        assert_eq!(
            verdict(
                &summarize(&ipv4_frame(IPPROTO_UDP, NODE, HOSTNAME_PROXY_PORT)),
                &allow_all
            ),
            node_drop(IPPROTO_UDP),
            "the opening is TCP only: UDP to the proxy's port is the set's drop"
        );
        assert_eq!(
            verdict(
                &summarize(&ipv4_frame(IPPROTO_TCP, NODE, HOSTNAME_PROXY_PORT)),
                &deny_all_set
            ),
            FrameVerdict::Drop(DropReason::UndeclaredProtocol { proto: IPPROTO_TCP }),
            "a deny-all box is refused at the proxy's port by its own rules, not the set"
        );

        let no_proxy = EgressRules::from_policy(None, RESOLVER, LEASE)
            .with_switch_own_addresses(own_addresses());
        assert_eq!(
            verdict(
                &summarize(&ipv4_frame(IPPROTO_TCP, NODE, HOSTNAME_PROXY_PORT)),
                &no_proxy
            ),
            node_drop(IPPROTO_TCP),
            "with no proxy port the node address drops at the proxy's port too"
        );
    }

    #[test]
    fn udp_is_dropped_when_only_tcp_is_allowed() {
        let rules = EgressRules::new(
            Some(vec![IPPROTO_TCP]),
            Some(vec![Ipv4Cidr {
                addr: [10, 0, 0, 0],
                prefix: 8,
            }]),
            None,
            RESOLVER,
            LEASE,
        );
        assert!(
            admits(&ipv4_frame(IPPROTO_TCP, [10, 1, 2, 3], 80), &rules),
            "TCP to a declared subnet is admitted"
        );
        let udp = ipv4_frame(IPPROTO_UDP, [10, 1, 2, 3], 53);
        assert!(!admits(&udp, &rules));
        assert_eq!(
            verdict(&summarize(&udp), &rules),
            FrameVerdict::Drop(DropReason::UndeclaredProtocol { proto: IPPROTO_UDP })
        );
        assert!(!admits(&ipv4_frame(1, [10, 1, 2, 3], 0), &rules));
    }

    #[test]
    fn undeclared_destination_drops_with_its_rule() {
        let rules = EgressRules::new(
            None,
            Some(vec![Ipv4Cidr {
                addr: [10, 0, 0, 0],
                prefix: 8,
            }]),
            None,
            RESOLVER,
            LEASE,
        );
        let denied = ipv4_frame(IPPROTO_TCP, [203, 0, 113, 7], 443);
        assert_eq!(
            verdict(&summarize(&denied), &rules),
            FrameVerdict::Drop(DropReason::UndeclaredSubnet {
                dst: [203, 0, 113, 7],
                proto: 6,
            })
        );
        let subtractive = EgressRules::new(
            None,
            Some(vec![Ipv4Cidr {
                addr: [10, 0, 0, 0],
                prefix: 8,
            }]),
            Some(vec![Ipv4Cidr {
                addr: [10, 6, 6, 0],
                prefix: 24,
            }]),
            RESOLVER,
            LEASE,
        );
        assert!(
            admits(&ipv4_frame(IPPROTO_TCP, [10, 7, 7, 7], 80), &subtractive),
            "the allow holds outside the denied /24"
        );
        let inside = ipv4_frame(IPPROTO_TCP, [10, 6, 6, 7], 80);
        assert_eq!(
            verdict(&summarize(&inside), &subtractive),
            FrameVerdict::Drop(DropReason::DeniedSubnet {
                dst: [10, 6, 6, 7],
                proto: 6,
            })
        );
    }

    #[test]
    fn absent_policy_allows_all() {
        let rules = EgressRules::from_policy(None, RESOLVER, LEASE);
        assert!(admits(
            &ipv4_frame(IPPROTO_UDP, [203, 0, 113, 7], 9999),
            &rules
        ));
        assert!(admits(&ipv4_frame(IPPROTO_TCP, [192, 0, 2, 1], 80), &rules));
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
        assert_eq!(summary.destination_port(), 0);
        assert!(
            !admits(&later, &deny_all()),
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

    fn l4_pair(src_port: u16, dst_port: u16) -> [u8; 4] {
        let mut out = [0u8; 4];
        out[0..2].copy_from_slice(&src_port.to_be_bytes());
        out[2..4].copy_from_slice(&dst_port.to_be_bytes());
        out
    }

    fn ipv4_frame_pair(
        src: [u8; 4],
        src_port: u16,
        proto: u8,
        dst: [u8; 4],
        dst_port: u16,
    ) -> Vec<u8> {
        eth_frame(
            ETHERTYPE_IPV4,
            &ip_payload(proto, src, dst, 0, &l4_pair(src_port, dst_port)),
        )
    }

    #[test]
    fn reply_on_admitted_inbound_flow_passes_egress() {
        let t0 = Instant::now();
        let client = [203, 0, 113, 7];
        let rules = deny_all();
        let opening = FlowTuple::new(IPPROTO_TCP, client, 51000, LEASE, 8080);
        let answer = ipv4_frame_pair(LEASE, 8080, IPPROTO_TCP, client, 51000);
        assert!(
            !admits(&answer, &rules),
            "a deny-all box's answer is not a frame its own rules admit"
        );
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
        assert!(flows.reply_admits(opening.reversed(), TCP_FIN, t0));
        assert_eq!(flows.record_of(opening), None);
        assert!(
            !flows.reply_admits(opening.reversed(), TCP_ACK, t0),
            "a record the box's FIN ended admits nothing after it"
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
        assert!(!flows.reply_admits(opening.reversed(), TCP_ACK, t0));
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
        assert_eq!(flows.record_of(opening), None);
        assert!(!flows.reply_admits(answer, TCP_ACK, now));
        assert_eq!(
            flows.observe_inbound(opening, TCP_SYN, t0),
            InboundFlow::Recorded { filled: false }
        );
        assert_eq!(
            flows.observe_inbound(opening, TCP_FIN | TCP_ACK, t0),
            InboundFlow::Refreshed
        );
        assert!(!flows.reply_admits(answer, TCP_ACK, t0 + REPLY_TCP_IDLE_CAP));
        assert_eq!(flows.record_of(opening), None);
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

/// The frame-level admit-or-drop harness NET-016, NET-062, NET-064,
/// NET-069, NET-070, NET-081's failure case and NET-084 share (spec NET,
/// Tiers): exhaustive over every value the decision reads — the fragment
/// offset, the source, the protocol, the destination and the L4 destination
/// port of an IPv4 frame, plus the lease the source must be — under rule
/// lists of zero or two rules per dimension, at an unwind bound of 6 (the
/// `[u8; 4]` address comparisons lower to a 4-trip `memcmp` loop; see the
/// harness).
///
/// The same proof function carries NET-016's ingress half, the
/// listen-publication decision: exhaustive over every port a process in a
/// box can listen on, under a declaration of zero or two named ports, a
/// permit range that may be absent, and every dynamic stance there is.
/// The two halves decide nothing the other reads — one over frames and
/// egress rules, one over ports and the ingress declaration — so they ride
/// one function at one bound rather than two proofs at two, and the half
/// that regresses fails by itself.
///
/// The module also carries the rebinding intersection's harness
/// ([`kani_rebinding_intersection_admits_no_denied_address`]), which shares
/// [`two_cidrs`] and its pinning rationale and runs at the tighter bound 4
/// its own doc explains.
///
/// The scope is deliberate. This module's first form was exhaustive over a
/// fully symbolic 40-byte header and rule lists of symbolic *length*, and
/// its solve outlived the CI lane — one 60-minute job timeout, then two
/// runs cancelled nine minutes in — because CBMC
/// unwound each rule scan without being able to see it end. The harness
/// below pins what the decision never reads and keeps every list at a
/// concrete length; what is pinned, and why each pin is sound, is
/// documented there.
///
/// Run: `cargo kani -p boxes` (or `./scripts/kani.sh`). Kani pinned at
/// 0.68.0 in CI.
#[cfg(kani)]
mod kani_proofs {
    use super::{
        DNS_PORT, DynamicIngress, ETH_HDR, ETHERTYPE_IPV4, EgressRules, FrameFamily, FrameVerdict,
        IPPROTO_UDP, InfrastructureDenySet, IngressRules, IpProto, Ipv4Cidr, ListenVerdict,
        PROXY_DIRECT_TLS_PORT, rebinding_admits, rebinding_intersection, summarize, verdict,
    };

    /// One dimension's rules under every declaration the compile can
    /// produce: `None` (the dimension is undeclared, so it allows all),
    /// `Some(vec![])` (declared empty, so it allows nothing — the deny-all
    /// box the resolver carve-out must still resolve), or `Some` of two
    /// fully symbolic rules.
    ///
    /// Every arm carries a CONCRETE length, and that is the point: a list
    /// of symbolic element count is what made this proof unaffordable (see
    /// the module doc), because CBMC unwound each scan without being able
    /// to read its trip count off the code. Two rules is what catches a
    /// scan that reads only one element or stops one short of the end; a
    /// third adds no failure shape.
    fn two_protocols() -> Option<Vec<u8>> {
        match (kani::any::<bool>(), kani::any::<bool>()) {
            (false, _) => None,
            (true, false) => Some(Vec::new()),
            (true, true) => Some(Vec::from([kani::any::<u8>(), kani::any::<u8>()])),
        }
    }

    /// [`two_protocols`] for a CIDR dimension: subnets fully symbolic,
    /// prefix lengths included, so the proof also covers the out-of-range
    /// prefixes [`Ipv4Cidr::contains`] must survive — its shift is guarded
    /// at both ends.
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

    /// The ingress half's declared-port dimension, in [`two_protocols`]'s
    /// shape: nothing declared, or two declared internal ports — one per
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

    /// A frame is admitted exactly when it is declared, and a listening port
    /// is published exactly when it is permitted: two iff properties in one
    /// proof, each restated over the same compiled rules so neither arm can
    /// silently become unreachable (the rcache harness pattern). The frame
    /// half is restated over the same summary and rules — the lease first
    /// (NET-084: the source is the lease), then the resolver carve-out,
    /// then the credentialed lane's proxy listener,
    /// then the proxy address's own drop, then the three declared
    /// dimensions conjunctively — so a verdict that checks in a different
    /// order, or that reads `None` as deny-all, fails here. The lane's
    /// half is the whole (address, port, protocol) triple the rules carry,
    /// never the address alone, so a verdict that admits the proxy's
    /// address at any port or protocol fails here; and the drop's half
    /// holds for a lane-less box on a switch that carries the proxy as
    /// much as for a laned one, so a verdict that lets an open dimension
    /// reach the address fails here too. The listen half is
    /// restated over the same ingress rules, below.
    ///
    /// The unwind bound is 6, with one loop to spare over the longest
    /// this proof unwinds: comparing `[u8; 4]` addresses lowers to
    /// CBMC's builtin `memcmp`, a 4-trip loop, so a bound of 4 fails an
    /// unwinding assertion even though every loop the harness itself
    /// writes (the rule scans in `verdict` and below, over lists of at
    /// most two rules) has exited by its third check. The bound has to
    /// clear every trip the compiler generates, not only the ones the
    /// source shows; the lease check's source comparison is one more of
    /// those `memcmp`s, not a longer one. The ingress half's own scans
    /// compare scalars, so they add no trip past that.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_frame_verdict_admits_nothing_undeclared() {
        // One 54-byte Ethernet frame — a 14-byte header and a 40-byte IPv4
        // region, 20 bytes of IPv4 header plus 20 of L4 — the shape the
        // relay hands the verdict for every IPv4 packet it forwards.
        //
        // Symbolic: the fragment offset, the source, the protocol, the
        // destination and the L4 destination port — every value the
        // decision reads — the lease, beside the rules, that the source
        // is checked against (NET-084's property is over every frame and
        // every lease), and the Box Egress Proxy the rules may carry,
        // with the lane beside it, so the proof's oracle holds over a
        // lane-declaring box, a lane-less box whose switch carries the
        // proxy, and a switch that carries none (NET-134: the first
        // alone admits the listener, and the second drops every other
        // frame to the address).
        //
        // Pinned to constants: the EtherType (IPv4, the one family the
        // rules decide; the families decided without rules each have their
        // own pinned-frame unit test) and the version/IHL (4/5, the
        // 20-byte header every real guest emits, which is what puts the
        // L4 port at a readable offset). A fragment with no readable port
        // — the case that must keep the carve-out closed — is still in the
        // proof, via the symbolic fragment offset.
        //
        // Pinned to zero: the two MACs and every byte of the L4 around the
        // port, which the decision never reads and CBMC would otherwise
        // pay for bit by bit.
        let frag: u16 = kani::any();
        let proto: u8 = kani::any();
        let src: [u8; 4] = kani::any();
        let dst: [u8; 4] = kani::any();
        let port: u16 = kani::any();
        let mut frame = [0u8; ETH_HDR + 40];
        let ethertype = ETHERTYPE_IPV4.to_be_bytes();
        frame[12] = ethertype[0];
        frame[13] = ethertype[1];
        let ip = ETH_HDR;
        frame[ip] = 0x45; // version 4, IHL 5
        let frag_bytes = frag.to_be_bytes();
        frame[ip + 6] = frag_bytes[0]; // flags + fragment offset
        frame[ip + 7] = frag_bytes[1];
        frame[ip + 9] = proto;
        frame[ip + 12] = src[0]; // the IPv4 source address
        frame[ip + 13] = src[1];
        frame[ip + 14] = src[2];
        frame[ip + 15] = src[3];
        frame[ip + 16] = dst[0];
        frame[ip + 17] = dst[1];
        frame[ip + 18] = dst[2];
        frame[ip + 19] = dst[3];
        let port_bytes = port.to_be_bytes();
        frame[ip + 22] = port_bytes[0]; // the L4 destination port
        frame[ip + 23] = port_bytes[1];

        let summary = summarize(&frame);
        assert!(matches!(summary.family(), FrameFamily::Ipv4));

        let resolver: [u8; 4] = kani::any();
        let lease: [u8; 4] = kani::any();
        // The proxy, spelled the way the compile produces it: a symbolic
        // address a boolean chooses to attach, and a second boolean that
        // chooses whether the box declared the lane — so the proof covers a
        // lane-declaring box, a lane-less box whose switch carries the
        // proxy, and a switch that carries none. The port and
        // protocol the setters fill are the listener's fixed ones, so the
        // oracle below reads them off the rules the same way the verdict
        // does — over a fully symbolic frame, which is where the triple,
        // not the address, is what the proof pins.
        let proxy_addr: [u8; 4] = kani::any();
        let proxied = kani::any::<bool>();
        let laned = kani::any::<bool>();
        let rules = EgressRules::new(two_protocols(), two_cidrs(), two_cidrs(), resolver, lease);
        let rules = match proxied {
            false => rules,
            true => match laned {
                true => rules.with_credentialed_upstream(proxy_addr),
                false => rules.with_box_egress_proxy(proxy_addr),
            },
        };

        let admitted = matches!(verdict(&summary, &rules), FrameVerdict::Admit);

        let declared = match (summary.source(), summary.destination(), summary.protocol()) {
            (Some(src), Some(dst), Some(proto)) => {
                let lease = src == rules.lease();
                let resolver = proto == IPPROTO_UDP
                    && dst == rules.resolver()
                    && summary.destination_port() == DNS_PORT;
                let lane = rules.credentialed_upstream
                    && rules.proxy.is_some_and(|listener| {
                        proto == listener.proto
                            && dst == listener.addr
                            && (summary.destination_port() == listener.port
                                || summary.destination_port() == PROXY_DIRECT_TLS_PORT)
                    });
                // NET-134's other arm: every frame to the proxy's address
                // the lane did not admit, dropped ahead of the rules — the
                // listener's own triple from a box that declared no lane
                // included, by the one predicate both legs share: the
                // listener opens for a laned box alone, and nothing else at
                // the address opens at all, so no open dimension ever
                // reaches it.
                let at_the_address = rules.proxy.is_some_and(|listener| dst == listener.addr);
                let protocols = rules
                    .allow_protocols
                    .as_ref()
                    .is_none_or(|list| list.contains(&proto));
                let denied = rules
                    .deny_subnets
                    .as_ref()
                    .is_some_and(|list| list.iter().any(|cidr| cidr.contains(dst)));
                let allowed = rules
                    .allow_subnets
                    .as_ref()
                    .is_none_or(|list| list.iter().any(|cidr| cidr.contains(dst)));
                lease && (resolver || lane || (!at_the_address && protocols && !denied && allowed))
            }
            // No readable IPv4 header is never a declared frame.
            _ => false,
        };
        assert_eq!(admitted, declared);

        // NET-016's half: a port a process in the box is listening on, on
        // the transport it listens with, is published exactly when no
        // declaration names it on that transport, the box's stance is
        // `allow`, and the port falls inside the permit range — stated as
        // an iff over the three verdicts, so neither the published nor
        // the withheld arm can silently become unreachable, and a port
        // declared on the listener's transport can never be the listener
        // watcher's to publish or to withdraw (NET-081's
        // sub-requirement). A port declared on the *other* transport
        // alone is in the proof beside it — the one-transport declaration
        // against the both-transport listener — where the verdict must
        // fall to the rules rather than answer `Declared` under a forward
        // that would never answer the listener's protocol.
        //
        // The listened transport rides the same two concrete variants the
        // declaration can name (`two_declared_ports`): TCP and UDP are the
        // only transports a declaration carries, so they bound every
        // already-published shape there is; any other transport declares
        // nothing and reduces to the range-and-stance check the proof
        // covers without it.
        //
        // The half's own loops — the two declared-port scans, one in the
        // decision and one in the oracle below — exit by their second
        // check and compare scalars, not byte arrays, so the 4-trip
        // `memcmp` bound rationale above is still the longest this
        // function unwinds.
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
    /// 4", for the same reason [`two_protocols`] pins two: two rules is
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
    /// loop walks two answers, and — unlike the frame-verdict harness, whose
    /// `[u8; 4]` comparisons lower to a 4-trip `memcmp` — every comparison
    /// here is [`Ipv4Cidr::contains`]'s u32 mask arithmetic, so there is no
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
