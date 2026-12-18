//! The shared network kernel's decision for one frame a box sent, asked with the box's rules and
//! answered as the relay's [`FrameVerdict`].
//!
//! The question is the one the kernel's stateless arms answer: the frame's facts, the box's lease
//! and the rules compiled from its policy. Nothing here reads a table, so replies to inbound flows,
//! DNS admissions and box names are not part of the answer.

use std::net::Ipv4Addr;

use boxes::core::egress::{DropReason, FrameVerdict};
use netcore::frame::{Facts, Reason, parse_frame};
use netcore::judge::SentKind;
use netcore::plan::{Plan, PlanError};
use netcore::policy::{self, Abilities, Declared, Enforced, Net, Rules, Section};
use netcore::route::{Said, frame_of};
use netcore::row::{Cidr, Dest, RowArm, decide_row};

use super::SwitchSubnet;

/// This daemon decides for each box at the host's address, so no declaration is left unenforced
/// for that reason.
const HOST: Abilities = Abilities {
    per_box_host_address: true,
};

/// The block that holds every address. The relay reads an absent `allow_subnets` as every
/// subnet, and the kernel reads an absent section as none, so an absent one is written as this.
const EVERY_SUBNET: Net = Net::V4(Cidr { addr: 0, prefix: 0 });

const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_VLAN: u16 = 0x8100;

/// One box's rules in the shared kernel's terms: the switch's address plan, the rules compiled
/// from the box's policy, the box's lease and whether the host alias is open to it.
pub struct SharedRules {
    plan: Plan,
    rules: Rules,
    lease: u32,
    alias_open: bool,
}

impl SharedRules {
    /// Compiles `policy` for a box at `lease` on `subnet`. A box with no policy reaches every
    /// subnet, as the relay's compiled rules do. An entry the kernel does not enforce (an IPv6
    /// block, a block that cannot be read, a prefix past 32) is left out, as the relay leaves it
    /// out. `alias_open` says whether the host alias is open to this box.
    ///
    /// # Errors
    ///
    /// Returns the kernel's [`PlanError`] when `subnet` is too small to hold the switch's reserved
    /// addresses and a lease.
    pub fn new(
        policy: Option<&boxes::BoxPolicy>,
        subnet: SwitchSubnet,
        lease: Ipv4Addr,
        alias_open: bool,
    ) -> Result<Self, PlanError> {
        let plan = Plan::new(u32::from(subnet.network()), subnet.prefix())?;
        let declared = declared(policy);
        let effective = match policy::effective(&declared, &HOST).enforced() {
            Enforced::Whole(effective) => effective,
            Enforced::Part(part) => part.accept(),
        };
        Ok(Self {
            plan,
            rules: effective.rules(),
            lease: u32::from(lease),
            alias_open,
        })
    }
}

/// The box's policy as the kernel reads a declaration.
fn declared(policy: Option<&boxes::BoxPolicy>) -> Declared {
    let egress = policy.and_then(|policy| policy.egress.as_ref());
    let nets = |list: &[String]| Section::Listed(list.iter().map(|entry| net_of(entry)).collect());
    let allow_subnets = match egress.and_then(|egress| egress.allow_subnets.as_deref()) {
        Some(list) => nets(list),
        None => Section::Listed(vec![EVERY_SUBNET]),
    };
    let deny_subnets = match egress.and_then(|egress| egress.deny_subnets.as_deref()) {
        Some(list) => nets(list),
        None => Section::Absent,
    };
    let allow_protocols = match egress.and_then(|egress| egress.allow_protocols.as_deref()) {
        Some(list) => Section::Listed(list.iter().map(|proto| proto.wire_number()).collect()),
        None => Section::Absent,
    };
    Declared {
        allow_subnets,
        deny_subnets,
        allow_protocols,
        laned: policy.is_some_and(|policy| policy.credentialed_upstream.is_some()),
        host_address: false,
    }
}

/// One subnet entry as the kernel reads it: an IPv4 block, an IPv6 block, or neither.
fn net_of(entry: &str) -> Net {
    let Some((addr, prefix)) = entry.split_once('/') else {
        return Net::Unreadable;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return Net::Unreadable;
    };
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(addr)) => Net::V4(Cidr {
            addr: u32::from(addr),
            prefix,
        }),
        Ok(std::net::IpAddr::V6(_)) => Net::V6,
        Err(_) => Net::Unreadable,
    }
}

/// The shared kernel's answer for one frame the box sent, in the relay's terms.
///
/// A frame from a source other than the lease is dropped first. A frame the kernel cannot read is
/// dropped as the relay names the same family or the same short read. A frame to the node address
/// is dropped as an infrastructure destination, whatever the box's rules allow. Every other frame is
/// decided by the kernel's stateless arms, and each drop arm is named by the relay's drop reason
/// for the same destination.
#[must_use]
pub fn shared_verdict(rules: &SharedRules, frame: &[u8]) -> FrameVerdict {
    let facts = parse_frame(frame);
    let sent = match frame_of(&facts) {
        Said::Frame(frame) => frame.sent,
        Said::ShortHeader => return FrameVerdict::Drop(DropReason::Truncated),
        Said::NotAFrame => return FrameVerdict::Drop(unreadable(&facts, frame)),
    };
    if sent.src != rules.lease {
        return FrameVerdict::Drop(DropReason::ForeignSource {
            src: sent.src.to_be_bytes(),
            lease: rules.lease.to_be_bytes(),
        });
    }
    let dest = match sent.kind {
        SentKind::Arp => Dest::Arp,
        SentKind::V4 { dst, proto, l4 } => Dest::V4 {
            dst,
            proto,
            port: l4.map_or(0, |l4| l4.dport),
        },
    };
    let arm = decide_row(&rules.plan, rules.rules.get(), rules.alias_open, dest);
    let Dest::V4 { dst, proto, .. } = dest else {
        return FrameVerdict::Admit;
    };
    // The node address is one of the switch's own addresses, and `decide_row` has no arm for it.
    if dst == rules.plan.node() {
        return FrameVerdict::Drop(DropReason::InfrastructureDestination {
            dst: dst.to_be_bytes(),
            proto,
        });
    }
    let dst = dst.to_be_bytes();
    match arm {
        RowArm::Arp | RowArm::LaneAdmit | RowArm::Resolver | RowArm::Rules => FrameVerdict::Admit,
        RowArm::ControlSurface
        | RowArm::InfraFixed
        | RowArm::AliasClosed
        | RowArm::InfraPlane
        | RowArm::InfraPrivate => {
            FrameVerdict::Drop(DropReason::InfrastructureDestination { dst, proto })
        }
        RowArm::LaneRefuse => {
            FrameVerdict::Drop(DropReason::UncredentialedProxyDestination { dst, proto })
        }
        RowArm::UndeclaredProtocol => FrameVerdict::Drop(DropReason::UndeclaredProtocol { proto }),
        RowArm::DeniedSubnet => FrameVerdict::Drop(DropReason::DeniedSubnet { dst, proto }),
        RowArm::UndeclaredSubnet => FrameVerdict::Drop(DropReason::UndeclaredSubnet { dst, proto }),
    }
}

/// The relay's drop reason for a frame the kernel reads as neither IPv4 nor ARP.
fn unreadable(facts: &Facts, frame: &[u8]) -> DropReason {
    let ethertype = frame
        .get(12..14)
        .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
        .map_or(0, u16::from_be_bytes);
    match facts {
        Facts::Other(Reason::Ipv6) => DropReason::Ipv6,
        Facts::Other(Reason::Vlan) => DropReason::UndeclaredFamily(ETHERTYPE_VLAN),
        Facts::Other(Reason::ArpShape) => DropReason::UndeclaredFamily(ETHERTYPE_ARP),
        Facts::Other(Reason::OtherEtherType) => DropReason::UndeclaredFamily(ethertype),
        _ => DropReason::Truncated,
    }
}
