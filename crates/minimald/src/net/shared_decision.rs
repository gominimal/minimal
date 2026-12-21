//! The shared network kernel's decision for one frame a box sent, asked with the box's rules and
//! answered as the relay's [`FrameVerdict`], with the name the kernel's table of reasons gives each
//! refusal. The relay and the hostname proxy decide a box's own connections here.
//!
//! The question is the one the kernel's stateless arms answer: the frame's facts, the box's lease
//! and the rules compiled from its policy. Nothing here reads a table, so replies to inbound flows,
//! DNS admissions and box names are not part of the answer. The relay applies those to the
//! undeclared-subnet refusal this answers.

use std::net::Ipv4Addr;

use boxes::core::egress::{DropReason, FrameVerdict};
use netcore::frame::{Facts, Reason, parse_frame};
use netcore::judge::SentKind;
use netcore::plan::{Plan, PlanError};
use netcore::policy::{self, Abilities, Declared, Enforced, Net, Rules, Section};
use netcore::report::{self, Reported};
use netcore::route::{Said, frame_of};
use netcore::row::{Cidr, Dest, PROTO_TCP, PROTO_UDP, RowArm, RowRules, decide_row};
use netcore::split::Arm;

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
/// from the box's policy, the box's lease, whether the host alias is open to it, and the openings
/// the daemon adds at its own addresses.
pub struct SharedRules {
    plan: Plan,
    rules: Rules,
    lease: u32,
    alias_open: bool,
    /// TCP to this port on the node address is decided by the box's rules, because the hostname
    /// proxy listens there. Every other frame to the node address is refused. This opening is
    /// interim. It is removed once the host-OS name resolution hook, the answerer and the
    /// published addresses are all deployed on the host.
    hostname_proxy_port: Option<u16>,
    /// TCP and UDP to the host alias are decided by the box's protocol and deny rules, and an
    /// `allow_subnets` that does not cover the alias does not refuse them, because the VM host
    /// daemon's gate decides them against the current `[host-exposures]` table.
    host_alias_passed_on: bool,
    /// The box runs at the host's address, so a frame to the host's loopback block is a
    /// connection on the host itself and is decided by the box's rules, not refused as
    /// infrastructure.
    host_address: bool,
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
        Self::compile(policy, subnet, lease, alias_open, false)
    }

    /// Compiles `policy` for a box at the host's address, whose connections leave from `source`
    /// and cross no relay. It is [`Self::new`] with the host alias closed, except that TCP and UDP
    /// to the host's loopback block `127.0.0.0/8` are decided by the box's protocol, deny and
    /// allow rules, because the box's own listeners and the hostname proxy's loopback targets are
    /// there.
    ///
    /// # Errors
    ///
    /// Returns the kernel's [`PlanError`] when `subnet` is too small to hold the switch's reserved
    /// addresses and a lease.
    pub fn for_host_address(
        policy: Option<&boxes::BoxPolicy>,
        subnet: SwitchSubnet,
        source: Ipv4Addr,
    ) -> Result<Self, PlanError> {
        Self::compile(policy, subnet, source, false, true)
    }

    fn compile(
        policy: Option<&boxes::BoxPolicy>,
        subnet: SwitchSubnet,
        lease: Ipv4Addr,
        alias_open: bool,
        host_address: bool,
    ) -> Result<Self, PlanError> {
        let plan = Plan::new(u32::from(subnet.network()), subnet.prefix())?;
        let mut declared = declared(policy);
        declared.host_address = host_address;
        let effective = match policy::effective(&declared, &HOST).enforced() {
            Enforced::Whole(effective) => effective,
            Enforced::Part(part) => part.accept(),
        };
        Ok(Self {
            plan,
            rules: effective.rules(),
            lease: u32::from(lease),
            alias_open,
            hostname_proxy_port: None,
            host_alias_passed_on: false,
            host_address,
        })
    }

    /// Opens TCP to `port` on the node address to the box's rules, while the hostname proxy is
    /// served there. `None` leaves the node address refused.
    #[must_use]
    pub fn with_hostname_proxy_port(mut self, port: Option<u16>) -> Self {
        self.hostname_proxy_port = port;
        self
    }

    /// Passes TCP and UDP to the host alias on to the VM host daemon's gate, for a box that names
    /// the host on a relay whose frames cross that gate.
    #[must_use]
    pub fn with_host_alias_passed_on(mut self) -> Self {
        self.host_alias_passed_on = true;
        self
    }

    /// The one source address the box's frames may carry.
    #[must_use]
    pub fn lease(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.lease)
    }
}

/// A frame the shared decision refuses: the relay's drop reason and the name the kernel's table of
/// reasons gives the refusal, which the daemon logs as `rule_matched`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedRefusal {
    /// The relay's drop reason, which carries the destination and protocol the log line names.
    pub reason: DropReason,
    /// The refusal's name in `netcore::report::NAMES`.
    pub rule: &'static str,
}

impl SharedRefusal {
    fn named(reason: DropReason, rule: u8) -> Self {
        Self {
            reason,
            rule: report::NAMES
                .get(usize::from(rule))
                .copied()
                .unwrap_or_else(|| reason.rule()),
        }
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
/// It is [`shared_refusal`] without the refusal's name.
#[must_use]
pub fn shared_verdict(rules: &SharedRules, frame: &[u8]) -> FrameVerdict {
    shared_refusal(rules, frame).map_or(FrameVerdict::Admit, |refusal| {
        FrameVerdict::Drop(refusal.reason)
    })
}

/// The shared kernel's refusal of one frame the box sent, or `None` when it admits the frame.
///
/// A frame from a source other than the lease is refused first. A frame the kernel cannot read is
/// refused as the relay names the same family or the same short read. A frame to the node address
/// is refused as an infrastructure destination, whatever the box's rules allow, except TCP at the
/// hostname proxy's port. Every other frame is decided by the kernel's stateless arms, and each
/// refusing arm is given the relay's drop reason for the same destination and the name the
/// kernel's table gives that arm.
#[must_use]
pub fn shared_refusal(rules: &SharedRules, frame: &[u8]) -> Option<SharedRefusal> {
    let facts = parse_frame(frame);
    let said = frame_of(&facts);
    let sent = match said {
        Said::Frame(frame) => frame.sent,
        Said::ShortHeader => {
            let rule = report::said(said).unwrap_or(report::TRUNCATED_IPV4);
            return Some(SharedRefusal::named(DropReason::Truncated, rule));
        }
        Said::NotAFrame => {
            let rule = match &facts {
                Facts::Other(why) => report::not_a_frame(*why),
                _ => report::TRUNCATED_IPV4,
            };
            return Some(SharedRefusal::named(unreadable(&facts, frame), rule));
        }
    };
    if sent.src != rules.lease {
        let reason = DropReason::ForeignSource {
            src: sent.src.to_be_bytes(),
            lease: rules.lease.to_be_bytes(),
        };
        return Some(SharedRefusal {
            reason,
            rule: reason.rule(),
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
    let Dest::V4 { dst, proto, port } = dest else {
        return None;
    };
    let passed_on = rules.host_alias_passed_on
        && dst == rules.plan.host_alias()
        && (proto == PROTO_TCP || proto == PROTO_UDP);
    let host_loopback =
        rules.host_address && dst >> 24 == 127 && (proto == PROTO_TCP || proto == PROTO_UDP);
    let arm = if host_loopback {
        rules_arm(rules.rules.get(), dst, proto)
    } else {
        decide_row(
            &rules.plan,
            rules.rules.get(),
            rules.alias_open || passed_on,
            dest,
        )
    };
    let infrastructure = DropReason::InfrastructureDestination {
        dst: dst.to_be_bytes(),
        proto,
    };
    // The node address is one of the switch's own addresses, and `decide_row` has no arm for it.
    // The opening for TCP at the hostname proxy port is interim. It is removed once the host-OS
    // name resolution hook, the answerer and the published addresses are all deployed on the host.
    let hostname_proxy = proto == PROTO_TCP && rules.hostname_proxy_port == Some(port);
    if dst == rules.plan.node() && !hostname_proxy {
        return Some(SharedRefusal::named(infrastructure, report::INFRASTRUCTURE));
    }
    let to = dst.to_be_bytes();
    let reason = match arm {
        RowArm::Arp | RowArm::LaneAdmit | RowArm::Resolver | RowArm::Rules => return None,
        RowArm::UndeclaredSubnet if passed_on => return None,
        RowArm::ControlSurface
        | RowArm::InfraFixed
        | RowArm::AliasClosed
        | RowArm::InfraPlane
        | RowArm::InfraPrivate => infrastructure,
        RowArm::LaneRefuse => DropReason::UncredentialedProxyDestination { dst: to, proto },
        RowArm::UndeclaredProtocol => DropReason::UndeclaredProtocol { proto },
        RowArm::DeniedSubnet => DropReason::DeniedSubnet { dst: to, proto },
        RowArm::UndeclaredSubnet => DropReason::UndeclaredSubnet { dst: to, proto },
    };
    let rule = match report::arm(Arm::Row(0, arm), false) {
        Reported::Rule(rule) => rule,
        Reported::Internal => report::INFRASTRUCTURE,
    };
    Some(SharedRefusal::named(reason, rule))
}

/// The arm the box's own rules give `proto` to `dst`, in the order `decide_row` reads them: the
/// protocols, then the denied subnets, then the allowed subnets. A block covers `dst` as the
/// kernel's mask reads it, so a prefix of 32 or more matches one address.
///
/// `decide_row` refuses the loopback block before it reads the rules, so it cannot be asked here.
/// The tests below hold this function to `decide_row` for destinations that reach the rules.
fn rules_arm(rules: &RowRules, dst: u32, proto: u8) -> RowArm {
    let covers = |cidr: &Cidr| match cidr.prefix {
        0 => true,
        1..=31 => (dst ^ cidr.addr) >> (32 - u32::from(cidr.prefix)) == 0,
        _ => dst == cidr.addr,
    };
    if rules
        .allow_protocols
        .as_ref()
        .is_some_and(|list| !list.contains(&proto))
    {
        return RowArm::UndeclaredProtocol;
    }
    if rules.deny.iter().any(covers) {
        return RowArm::DeniedSubnet;
    }
    if rules
        .allow_subnets
        .as_ref()
        .is_some_and(|list| !list.iter().any(covers))
    {
        return RowArm::UndeclaredSubnet;
    }
    RowArm::Rules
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Every combination of protocol, deny and allow lists below, for public destinations that
    /// `decide_row` reads the rules for, gets the same arm from `rules_arm` as from `decide_row`.
    #[test]
    fn host_address_caller_shared_decision_matches_verdict_in_rule_order() {
        const PROTO_ICMP: u8 = 1;
        let plan = Plan::new(0x0a00_0200, 24).expect("10.0.2.0/24 is an aligned /24");
        let block = |a: [u8; 4], prefix: u8| Cidr {
            addr: u32::from_be_bytes(a),
            prefix,
        };
        let protocols = [
            None,
            Some(vec![PROTO_TCP]),
            Some(vec![PROTO_UDP, PROTO_ICMP]),
        ];
        let denies = [
            vec![],
            vec![block([8, 8, 8, 0], 24)],
            vec![block([8, 8, 8, 8], 32)],
            vec![block([8, 8, 8, 8], 33)],
            vec![block([0, 0, 0, 0], 0)],
        ];
        let allows = [
            None,
            Some(vec![]),
            Some(vec![block([8, 0, 0, 0], 8)]),
            Some(vec![block([1, 2, 3, 4], 32), block([203, 0, 113, 0], 25)]),
            Some(vec![block([203, 0, 113, 7], 40)]),
            Some(vec![block([0, 0, 0, 0], 0)]),
        ];
        let destinations = [
            [8, 8, 8, 8],
            [8, 8, 4, 4],
            [1, 2, 3, 4],
            [1, 2, 3, 5],
            [203, 0, 113, 7],
            [203, 0, 113, 200],
        ];
        let mut compared = 0;
        for allow_protocols in &protocols {
            for deny in &denies {
                for allow_subnets in &allows {
                    let rules = RowRules {
                        allow_protocols: allow_protocols.clone(),
                        deny: deny.clone(),
                        allow_subnets: allow_subnets.clone(),
                        laned: false,
                    };
                    for dst in destinations.map(u32::from_be_bytes) {
                        for proto in [PROTO_TCP, PROTO_UDP, PROTO_ICMP] {
                            let kernel = decide_row(
                                &plan,
                                &rules,
                                false,
                                Dest::V4 {
                                    dst,
                                    proto,
                                    port: 443,
                                },
                            );
                            assert_eq!(
                                rules_arm(&rules, dst, proto),
                                kernel,
                                "protocols {allow_protocols:?}, deny {deny:?}, allow {allow_subnets:?}, to {} proto {proto}",
                                Ipv4Addr::from(dst),
                            );
                            compared += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(compared, 3 * 5 * 6 * 6 * 3);
    }
}
