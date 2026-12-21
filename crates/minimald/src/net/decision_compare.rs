//! Runs the replaced egress verdict and the shared kernel's decision on the same frames, and lists
//! each frame the two answer differently. The replaced verdict is kept here, and nowhere in the
//! daemon, as the comparison's reference. The frames are generated ones, decided for a set of box
//! rules, and the connections in `testdata/recorded_frames.json`, each decided for the egress rules
//! of the session end-to-end box that opens it. Those frames are built by hand from the commands
//! the end-to-end proofs run, not captured from a run, so the file holds no user's traffic.
//!
//! Every difference must match an entry of `testdata/expected_differences.json`, which names the
//! box rules and the connections it covers, both answers and the one requirement that gives the
//! shared kernel's answer. Every entry must match at least one difference, so the list holds no
//! entry the decisions no longer disagree on.

use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::net::Ipv4Addr;

use boxes::core::egress::{
    self, DropReason, EgressRules, FrameFamily, FrameSummary, FrameVerdict, IPPROTO_UDP,
    PROXY_DIRECT_TLS_PORT,
};
use boxes::{CredentialedUpstream, EgressPolicy, IpProto};
use serde::Deserialize;

use super::SwitchSubnet;
use super::shared_decision::{SharedRules, shared_verdict};
use super::switch::compiled_egress;
use super::switch::tests::{
    LEASE, RelayHarness, arp_frame as sentinel_frame, read_framed, spawn_test_relay,
};
use crate::test_harness::CaptureWriter;

const EXPECTED: &str = include_str!("testdata/expected_differences.json");

const RECORDED: &str = include_str!("testdata/recorded_frames.json");

/// The spec whose requirements the entries name.
const SPEC: &str =
    include_str!("../../../../docs/specs/34-spec-one-rule-one-place/34-spec-one-rule-one-place.md");

const SUBNET: SwitchSubnet = super::DEFAULT_SUBNET;

fn lease() -> Ipv4Addr {
    Ipv4Addr::from(u32::from(SUBNET.network()) + 10)
}

fn foreign() -> Ipv4Addr {
    Ipv4Addr::from(u32::from(SUBNET.network()) + 11)
}

/// A named set of box rules the comparison decides frames for.
struct BoxRules {
    name: &'static str,
    policy: Option<boxes::BoxPolicy>,
}

fn egress_policy(
    allow: Option<&[&str]>,
    deny: Option<&[&str]>,
    protocols: Option<&[IpProto]>,
) -> EgressPolicy {
    let strings = |list: &[&str]| list.iter().map(|entry| (*entry).to_owned()).collect();
    EgressPolicy {
        allow_subnets: allow.map(strings),
        allow_dns_hosts: None,
        allow_protocols: protocols.map(<[IpProto]>::to_vec),
        deny_subnets: deny.map(strings),
    }
}

fn with_egress(policy: EgressPolicy) -> Option<boxes::BoxPolicy> {
    Some(boxes::BoxPolicy::new(Some(policy), None))
}

fn box_rules() -> Vec<BoxRules> {
    let laned = {
        let mut policy =
            boxes::BoxPolicy::new(Some(egress_policy(Some(&["0.0.0.0/0"]), None, None)), None);
        policy.credentialed_upstream = Some(CredentialedUpstream::default());
        Some(policy)
    };
    vec![
        BoxRules {
            name: "no policy",
            policy: None,
        },
        BoxRules {
            name: "no egress section",
            policy: Some(boxes::BoxPolicy::new(None, None)),
        },
        BoxRules {
            name: "allow all",
            policy: with_egress(egress_policy(Some(&["0.0.0.0/0"]), None, None)),
        },
        BoxRules {
            name: "allow nothing",
            policy: with_egress(egress_policy(Some(&[]), None, None)),
        },
        BoxRules {
            name: "public web over tcp",
            policy: with_egress(egress_policy(
                Some(&["203.0.113.0/24"]),
                None,
                Some(&[IpProto::Tcp]),
            )),
        },
        BoxRules {
            name: "private lan with a denied block",
            policy: with_egress(egress_policy(
                Some(&["10.0.0.0/8", "192.168.0.0/16"]),
                Some(&["10.9.0.0/16"]),
                None,
            )),
        },
        BoxRules {
            name: "deny only",
            policy: with_egress(egress_policy(None, Some(&["203.0.113.0/24"]), None)),
        },
        BoxRules {
            name: "icmp only",
            policy: with_egress(egress_policy(
                Some(&["0.0.0.0/0"]),
                None,
                Some(&[IpProto::Icmp]),
            )),
        },
        BoxRules {
            name: "the switch block",
            policy: with_egress(egress_policy(Some(&["100.64.0.0/10"]), None, None)),
        },
        BoxRules {
            name: "credentialed upstream",
            policy: laned,
        },
    ]
}

/// One frame and the words a person reads for it.
struct Connection {
    words: String,
    frame: Vec<u8>,
}

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// An Ethernet frame holding a whole IPv4 datagram with a whole transport header and no payload.
fn ipv4_frame(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, port: u16) -> Vec<u8> {
    let l4: Vec<u8> = match proto {
        PROTO_TCP => {
            let mut tcp = vec![0u8; 20];
            tcp.splice(0..4, [0xc0, 0x00, (port >> 8) as u8, port as u8]);
            tcp.splice(12..14, [0x50, 0x02]);
            tcp
        }
        PROTO_UDP => {
            let mut udp = vec![0u8; 8];
            udp.splice(0..6, [0xc0, 0x00, (port >> 8) as u8, port as u8, 0, 8]);
            udp
        }
        _ => vec![8, 0, 0, 0, 0, 0, 0, 0],
    };
    let total = u16::try_from(20 + l4.len()).expect("a short datagram");
    let mut frame = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
    frame.extend_from_slice(&[
        0x45,
        0,
        (total >> 8) as u8,
        total as u8,
        0,
        0,
        0,
        0,
        64,
        proto,
        0,
        0,
    ]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&l4);
    frame
}

fn arp_frame(sender: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    let mut frame = vec![
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 2, 0x08, 0x06,
    ];
    frame.extend_from_slice(&[0, 1, 0x08, 0x00, 6, 4, 0, 1, 0x02, 0, 0, 0, 0, 2]);
    frame.extend_from_slice(&sender.octets());
    frame.extend_from_slice(&[0; 6]);
    frame.extend_from_slice(&target.octets());
    frame
}

/// The generated connections, each sent by a box at `lease`.
fn connections(lease: Ipv4Addr) -> Vec<Connection> {
    let base = u32::from(SUBNET.network());
    let destinations = [
        SUBNET.gateway(),
        SUBNET.host_alias(),
        SUBNET.daemon_ip(),
        SUBNET.box_egress_proxy_address(),
        Ipv4Addr::from(base + 20),
        Ipv4Addr::new(100, 100, 0, 1),
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(10, 1, 2, 3),
        Ipv4Addr::new(10, 9, 0, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(203, 0, 113, 7),
        Ipv4Addr::new(198, 51, 100, 7),
        Ipv4Addr::new(224, 0, 0, 251),
        Ipv4Addr::new(255, 255, 255, 255),
    ];
    let services = [
        (PROTO_TCP, 80),
        (PROTO_TCP, 443),
        (PROTO_TCP, 8118),
        (PROTO_TCP, 53),
        (PROTO_UDP, 53),
        (PROTO_UDP, 123),
        (PROTO_ICMP, 0),
    ];
    let mut out = Vec::new();
    for dst in destinations {
        for (proto, port) in services {
            let words = match proto {
                PROTO_TCP => format!("tcp {dst}:{port}"),
                PROTO_UDP => format!("udp {dst}:{port}"),
                _ => format!("icmp {dst}"),
            };
            out.push(Connection {
                words,
                frame: ipv4_frame(lease, dst, proto, port),
            });
        }
    }
    let public = Ipv4Addr::new(203, 0, 113, 7);
    out.push(Connection {
        words: format!("tcp {public}:443 from {}", foreign()),
        frame: ipv4_frame(foreign(), public, PROTO_TCP, 443),
    });
    out.push(Connection {
        words: format!("arp for {}", SUBNET.gateway()),
        frame: arp_frame(lease, SUBNET.gateway()),
    });
    out.push(Connection {
        words: format!("arp for {} from {}", SUBNET.gateway(), foreign()),
        frame: arp_frame(foreign(), SUBNET.gateway()),
    });
    let mut ipv6 = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x86, 0xdd];
    ipv6.extend_from_slice(&[0x60; 40]);
    out.push(Connection {
        words: "ipv6".to_owned(),
        frame: ipv6,
    });
    let mut vlan = vec![
        0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x81, 0x00, 0, 1, 0x08, 0x00,
    ];
    vlan.extend_from_slice(
        ipv4_frame(lease, public, PROTO_TCP, 443)
            .get(14..)
            .expect("a whole frame"),
    );
    out.push(Connection {
        words: "vlan-tagged tcp 203.0.113.7:443".to_owned(),
        frame: vlan,
    });
    let short = ipv4_frame(lease, public, PROTO_TCP, 443);
    out.push(Connection {
        words: "ipv4 cut before its addresses".to_owned(),
        frame: short.get(..24).expect("a whole frame").to_vec(),
    });
    out
}

/// One recorded connection: the words a person reads for it and the Ethernet frame, in hex.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedConnection {
    connection: String,
    frame: String,
}

/// One box an end-to-end proof starts, its egress rules and the connections it opens.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordedBox {
    proof: String,
    #[serde(rename = "box")]
    box_name: String,
    egress: EgressPolicy,
    connections: Vec<RecordedConnection>,
}

/// Box rules, where they come from, and the connections the comparison decides for them.
struct Case {
    rules: String,
    source: String,
    policy: Option<boxes::BoxPolicy>,
    connections: Vec<Connection>,
}

fn recorded() -> Vec<RecordedBox> {
    serde_json_lenient::from_str(RECORDED).expect("the recorded connections read as JSON")
}

fn recorded_cases() -> Vec<Case> {
    recorded()
        .into_iter()
        .map(|recorded| {
            let connections = recorded
                .connections
                .into_iter()
                .map(|c| {
                    let frame = hex::decode(&c.frame).unwrap_or_else(|err| {
                        panic!("the recorded frame of {:?} is not hex: {err}", c.connection)
                    });
                    Connection {
                        words: c.connection,
                        frame,
                    }
                })
                .collect();
            Case {
                rules: recorded.box_name,
                source: format!("modelled on the session e2e proof {}", recorded.proof),
                policy: with_egress(recorded.egress),
                connections,
            }
        })
        .collect()
}

fn generated_cases() -> Vec<Case> {
    box_rules()
        .into_iter()
        .map(|rules| Case {
            rules: rules.name.to_owned(),
            source: "generated".to_owned(),
            policy: rules.policy,
            connections: connections(lease()),
        })
        .collect()
}

fn cases() -> Vec<Case> {
    let mut cases = generated_cases();
    cases.extend(recorded_cases());
    cases
}

/// A frame the two decisions answer differently.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Difference {
    rules: String,
    source: String,
    policy: String,
    connection: String,
    today: String,
    shared: String,
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "box rules \"{}\" ({}, {})\n  connection: {}\n  today:  {}\n  shared: {}",
            self.rules, self.source, self.policy, self.connection, self.today, self.shared
        )
    }
}

/// The port of the resolver Minimal owns for the box.
const DNS_PORT: u16 = 53;

/// The replaced verdict for one frame against one box's compiled rules. The checks run in this
/// order: the lease, the frame's family, the resolver at its port, the credential proxy's listener
/// for a box that declared a credentialed upstream, every other frame to the proxy's address, the
/// switch's own addresses, then `allow_protocols`, `deny_subnets` and `allow_subnets`.
fn replaced_verdict(summary: &FrameSummary, rules: &EgressRules) -> FrameVerdict {
    if let Some(reason) = egress::foreign_source(summary, rules.lease()) {
        return FrameVerdict::Drop(reason);
    }
    match summary.family() {
        FrameFamily::Arp => FrameVerdict::Admit,
        FrameFamily::Ipv6 => FrameVerdict::Drop(DropReason::Ipv6),
        FrameFamily::UndeclaredFamily(ethertype) => {
            FrameVerdict::Drop(DropReason::UndeclaredFamily(ethertype))
        }
        FrameFamily::Truncated => FrameVerdict::Drop(DropReason::Truncated),
        FrameFamily::Ipv4 => replaced_verdict_ipv4(summary, rules),
    }
}

fn replaced_verdict_ipv4(summary: &FrameSummary, rules: &EgressRules) -> FrameVerdict {
    let (Some(dst), Some(proto)) = (summary.destination(), summary.protocol()) else {
        return FrameVerdict::Drop(DropReason::Truncated);
    };
    let port = summary.destination_port();
    if proto == IPPROTO_UDP && dst == rules.resolver() && port == DNS_PORT {
        return FrameVerdict::Admit;
    }
    if let Some(listener) = rules.proxy() {
        let lane = rules.credentialed_upstream()
            && dst == listener.addr
            && proto == listener.proto
            && (port == listener.port || port == PROXY_DIRECT_TLS_PORT);
        if lane {
            return FrameVerdict::Admit;
        }
        if dst == listener.addr {
            return FrameVerdict::Drop(DropReason::UncredentialedProxyDestination { dst, proto });
        }
    }
    if let Some(own) = rules.switch_own()
        && let Some(reason) = own.drop_reason(port, dst, proto, rules.proxy())
    {
        return FrameVerdict::Drop(reason);
    }
    if let Some(allow) = rules.allow_protocols()
        && !allow.contains(&proto)
    {
        return FrameVerdict::Drop(DropReason::UndeclaredProtocol { proto });
    }
    if let Some(deny) = rules.deny_subnets()
        && deny.iter().any(|cidr| cidr.contains(dst))
    {
        return FrameVerdict::Drop(DropReason::DeniedSubnet { dst, proto });
    }
    if let Some(allow) = rules.allow_subnets()
        && !allow.iter().any(|cidr| cidr.contains(dst))
        && !rules
            .switch_own()
            .is_some_and(|own| own.passes_host_alias_on(dst))
    {
        return FrameVerdict::Drop(DropReason::UndeclaredSubnet { dst, proto });
    }
    FrameVerdict::Admit
}

fn answer(verdict: FrameVerdict) -> String {
    match verdict {
        FrameVerdict::Admit => "admit".to_owned(),
        FrameVerdict::Drop(reason) => format!("drop {}", reason.rule()),
    }
}

fn differences(cases: &[Case]) -> Vec<Difference> {
    let mut out = Vec::new();
    for case in cases {
        let today = compiled_egress(case.policy.as_ref(), SUBNET, lease(), None);
        let shared = SharedRules::new(case.policy.as_ref(), SUBNET, lease(), false)
            .expect("the default subnet holds the switch's addresses");
        for connection in &case.connections {
            let today = answer(replaced_verdict(
                &egress::summarize(&connection.frame),
                &today,
            ));
            let shared = answer(shared_verdict(&shared, &connection.frame));
            if today != shared {
                out.push(Difference {
                    rules: case.rules.clone(),
                    source: case.source.clone(),
                    policy: format!("{:?}", case.policy),
                    connection: connection.words.clone(),
                    today,
                    shared,
                });
            }
        }
    }
    out
}

/// One entry of the list of expected differences.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    rules: Vec<String>,
    connections: Vec<String>,
    today: String,
    shared: String,
    requirement: String,
    why: String,
}

impl Expected {
    fn covers(&self, difference: &Difference) -> bool {
        self.rules.contains(&difference.rules)
            && self.connections.contains(&difference.connection)
            && self.today == difference.today
            && self.shared == difference.shared
    }

    /// Whether `difference` is the one this entry states for the box rules `rules` and the
    /// connection `connection`.
    fn covers_pair(&self, rules: &str, connection: &str, difference: &Difference) -> bool {
        difference.rules == rules
            && difference.connection == connection
            && self.today == difference.today
            && self.shared == difference.shared
    }
}

/// One pairing of box rules and a connection that an entry states, and that no difference shows.
struct StalePair<'a> {
    entry: &'a Expected,
    rules: &'a str,
    connection: &'a str,
}

fn expected() -> Vec<Expected> {
    serde_json_lenient::from_str(EXPECTED).expect("the list of expected differences reads as JSON")
}

/// The differences no entry covers, and each pairing of box rules and a connection that an entry
/// states and no difference shows.
fn unnamed<'a>(
    found: &'a [Difference],
    expected: &'a [Expected],
) -> (Vec<&'a Difference>, Vec<StalePair<'a>>) {
    let unnamed = found
        .iter()
        .filter(|difference| !expected.iter().any(|entry| entry.covers(difference)))
        .collect();
    let mut stale = Vec::new();
    for entry in expected {
        for rules in &entry.rules {
            for connection in &entry.connections {
                let shown = found
                    .iter()
                    .any(|difference| entry.covers_pair(rules, connection, difference));
                if !shown {
                    stale.push(StalePair {
                        entry,
                        rules,
                        connection,
                    });
                }
            }
        }
    }
    (unnamed, stale)
}

fn report(unnamed: &[&Difference], stale: &[StalePair<'_>]) -> String {
    let mut text = String::new();
    for difference in unnamed {
        text.push_str(&format!(
            "a difference no expected entry names:\n{difference}\n"
        ));
    }
    for pair in stale {
        text.push_str(&format!(
            "an expected entry states {:?} with {:?}, and no difference shows it: {:?}\n",
            pair.rules, pair.connection, pair.entry
        ));
    }
    text
}

#[test]
fn decision_comparison_lists_each_difference() {
    let found = differences(&cases());
    for difference in &found {
        println!("{difference}");
    }
    let expected = expected();
    let (unnamed, stale) = unnamed(&found, &expected);
    assert!(
        unnamed.is_empty() && stale.is_empty(),
        "{}",
        report(&unnamed, &stale)
    );
}

#[test]
fn decision_comparison_fails_on_an_unnamed_difference() {
    let found = differences(&cases());
    let mut expected = expected();
    let unnamed_before: Vec<Difference> =
        unnamed(&found, &expected).0.into_iter().cloned().collect();
    let Some(dropped) = expected.pop() else {
        panic!("the list of expected differences is empty, so no difference can go unnamed");
    };
    let (unnamed, _) = unnamed(&found, &expected);
    let unnamed: Vec<&Difference> = unnamed
        .into_iter()
        .filter(|difference| !unnamed_before.contains(*difference))
        .collect();
    assert!(
        !unnamed.is_empty(),
        "dropping the entry {dropped:?} left every difference named"
    );
    assert!(unnamed.iter().all(|difference| dropped.covers(difference)));
    let text = report(&unnamed, &[]);
    let first = unnamed.first().expect("checked not empty");
    for part in [
        &first.rules,
        &first.source,
        &first.policy,
        &first.connection,
        &first.today,
        &first.shared,
    ] {
        assert!(
            text.contains(part),
            "the report leaves out {part:?}:\n{text}"
        );
    }
}

#[test]
fn expected_differences_each_name_one_requirement() {
    let expected = expected();
    let cases = cases();
    let rule_names: BTreeSet<&str> = cases.iter().map(|case| case.rules.as_str()).collect();
    let connection_words: BTreeSet<&str> = cases
        .iter()
        .flat_map(|case| case.connections.iter().map(|c| c.words.as_str()))
        .collect();
    for entry in &expected {
        assert!(
            !entry.rules.is_empty() && !entry.connections.is_empty(),
            "{entry:?} covers nothing"
        );
        for rules in &entry.rules {
            assert!(
                rule_names.contains(rules.as_str()),
                "{entry:?} names unknown box rules {rules:?}"
            );
        }
        for connection in &entry.connections {
            assert!(
                connection_words.contains(connection.as_str()),
                "{entry:?} names an unknown connection {connection:?}"
            );
        }
        assert_ne!(entry.today, entry.shared, "{entry:?} states no difference");
        assert!(!entry.why.trim().is_empty(), "{entry:?} gives no reason");
        let id = entry.requirement.as_str();
        let well_formed = id
            .strip_prefix("ORP-")
            .is_some_and(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()));
        assert!(well_formed, "{entry:?} names {id:?}, not one requirement");
        assert!(
            SPEC.contains(&format!("**{id}**")),
            "{entry:?} names {id:?}, which the spec does not state"
        );
    }
}

/// Fails unless the frame parses as the family, destination, protocol and port its words name,
/// sent from the box's lease. A frame either decision reads as malformed gets the same drop from
/// both, so without this check a wrong frame would count as agreement.
fn assert_frame_matches_words(rules: &str, connection: &Connection) {
    let words = connection.words.as_str();
    let summary = egress::summarize(&connection.frame);
    let parsed = (
        summary.family(),
        summary.source(),
        summary.destination(),
        summary.protocol(),
        summary.destination_port(),
    );
    let lease = Some(lease().octets());
    let addr = |text: &str| -> Option<[u8; 4]> {
        Some(
            text.parse::<Ipv4Addr>()
                .unwrap_or_else(|err| panic!("{words:?} in {rules:?} names {text:?}: {err}"))
                .octets(),
        )
    };
    let endpoint = |text: &str| -> (Option<[u8; 4]>, u16) {
        let (ip, port) = text
            .split_once(':')
            .unwrap_or_else(|| panic!("{words:?} in {rules:?} names no port"));
        let port = port
            .parse()
            .unwrap_or_else(|err| panic!("{words:?} in {rules:?} names port {port:?}: {err}"));
        (addr(ip), port)
    };
    let mut parts = words.split(' ');
    let claimed = match (parts.next(), parts.next()) {
        (Some("arp"), Some("for")) => {
            assert_eq!(
                (parsed.0, parsed.1),
                (egress::FrameFamily::Arp, lease),
                "the frame of {words:?} in {rules:?} is not an ARP request from the lease"
            );
            return;
        }
        (Some("tcp"), Some(dst)) => {
            let (ip, port) = endpoint(dst);
            (egress::FrameFamily::Ipv4, lease, ip, Some(PROTO_TCP), port)
        }
        (Some("udp"), Some(dst)) => {
            let (ip, port) = endpoint(dst);
            let rest: Vec<&str> = parts.by_ref().collect();
            match rest.as_slice() {
                [] => {}
                ["asks", query_type, name] => {
                    assert_question_matches(rules, words, &connection.frame, query_type, name);
                }
                _ => panic!("{words:?} in {rules:?} ends in words the comparison does not read"),
            }
            (egress::FrameFamily::Ipv4, lease, ip, Some(PROTO_UDP), port)
        }
        _ => panic!("{words:?} in {rules:?} names no protocol the comparison reads"),
    };
    assert_eq!(
        parsed, claimed,
        "the frame of {words:?} in {rules:?} parses as something else"
    );
}

/// Fails unless the UDP payload of an Ethernet IPv4 frame is a DNS query with exactly one
/// question, for the type and name the words name. The shared decision answers a lookup by its
/// name, so a frame that asks for another name would be decided as a different connection.
fn assert_question_matches(rules: &str, words: &str, frame: &[u8], query_type: &str, name: &str) {
    use hickory_proto::op::{Message, MessageType};

    let ihl = frame
        .get(14)
        .map(|b| usize::from(b & 0x0f) * 4)
        .unwrap_or_else(|| panic!("the frame of {words:?} in {rules:?} has no IPv4 header"));
    let payload = frame
        .get(14 + ihl + 8..)
        .unwrap_or_else(|| panic!("the frame of {words:?} in {rules:?} has no UDP payload"));
    let message = Message::from_vec(payload).unwrap_or_else(|err| {
        panic!("the frame of {words:?} in {rules:?} carries no DNS message: {err}")
    });
    assert_eq!(
        message.metadata.message_type,
        MessageType::Query,
        "the frame of {words:?} in {rules:?} carries a DNS response, not a query"
    );
    let asked: Vec<(String, String)> = message
        .queries
        .iter()
        .map(|q| {
            (
                q.query_type().to_string(),
                boxes::core::dns_name::ascii_form(q.name().iter()),
            )
        })
        .collect();
    assert_eq!(
        asked,
        [(query_type.to_owned(), name.to_owned())],
        "the frame of {words:?} in {rules:?} asks another question"
    );
}

#[test]
fn comparison_covers_recorded_and_generated_connections() {
    let recorded = recorded_cases();
    assert!(!recorded.is_empty(), "the recorded file holds no box");
    for case in &recorded {
        assert!(
            !case.connections.is_empty(),
            "the recorded box {:?} opens no connection",
            case.rules
        );
        let mut words = BTreeSet::new();
        for connection in &case.connections {
            assert_frame_matches_words(&case.rules, connection);
            assert!(
                words.insert(connection.words.as_str()),
                "the recorded box {:?} lists {:?} twice",
                case.rules,
                connection.words
            );
        }
    }

    let mut cases = generated_cases();
    let generated = cases.len();
    cases.extend(recorded);
    let found = differences(&cases);
    let expected = expected();
    let (missing, stale) = unnamed(&found, &expected);
    assert!(
        missing.is_empty() && stale.is_empty(),
        "{}",
        report(&missing, &stale)
    );

    // A recorded box whose traffic gains a connection the two decisions answer differently must
    // fail the comparison, and the report must name the recorded box, its proof, the connection
    // and both answers.
    let changed = cases
        .get_mut(generated)
        .expect("checked that the recorded file holds a box");
    let words = "tcp 169.254.169.254:80";
    changed.connections.push(Connection {
        words: words.to_owned(),
        frame: ipv4_frame(lease(), Ipv4Addr::new(169, 254, 169, 254), PROTO_TCP, 80),
    });
    let rules = changed.rules.clone();
    let source = changed.source.clone();
    let found = differences(&cases);
    let (unnamed, _) = unnamed(&found, &expected);
    let Some(first) = unnamed.first() else {
        panic!(
            "a connection to 169.254.169.254:80 from the recorded box {rules:?} left every difference named"
        );
    };
    assert_eq!(
        (first.rules.as_str(), first.connection.as_str()),
        (rules.as_str(), words)
    );
    let text = report(&unnamed, &[]);
    for part in [&rules, &source, words, &first.today, &first.shared] {
        assert!(
            text.contains(part),
            "the report leaves out {part:?}:\n{text}"
        );
    }
}

/// A host-address caller's proxied requests, sent as direct TCP connections from the node's
/// loopback address to the addresses a route can name: the node's own loopback address, a handed
/// loopback address, and a box's lease on the switch. The shared decision must give each the
/// answer and the reason the caller's compiled egress rules give it.
#[test]
fn host_address_caller_shared_decision_matches_verdict() {
    use super::dns::{DEFAULT_HOST_ID, HostnameRegistry};
    use super::switch::host_address_refusal;

    let node = Ipv4Addr::LOCALHOST;
    let targets = [
        node,
        Ipv4Addr::new(127, 0, 0, 9),
        Ipv4Addr::from(u32::from(SUBNET.network()) + 20),
    ];
    let ports = [22u16, 53, 80, 443, 3000, 8080, 8118];
    let mut rules = box_rules();
    rules.extend([
        BoxRules {
            name: "loopback only",
            policy: with_egress(egress_policy(Some(&["127.0.0.0/8"]), None, None)),
        },
        BoxRules {
            name: "deny the node",
            policy: with_egress(egress_policy(None, Some(&["127.0.0.1/32"]), None)),
        },
        BoxRules {
            name: "udp only",
            policy: with_egress(egress_policy(None, None, Some(&[IpProto::Udp]))),
        },
    ]);
    let mut compared = 0;
    let mut refused = BTreeSet::new();
    let mut mismatches = Vec::new();
    for case in &rules {
        let policy = case
            .policy
            .clone()
            .unwrap_or_else(|| boxes::BoxPolicy::new(None, None));
        for hostname_proxy_port in [None, Some(8080)] {
            let owner = boxes::BoxId::parse_str("00000000-0000-0000-0000-000000000002")
                .expect("a literal UUID");
            let mut registry = HostnameRegistry::new(DEFAULT_HOST_ID, false);
            registry.register_caller(owner, "client", &policy, SUBNET, hostname_proxy_port);
            let caller = registry
                .caller_owning(owner, node)
                .expect("a box with caller facts and no lease is a host-address caller");
            let today = compiled_egress(Some(&policy), SUBNET, node, hostname_proxy_port);
            for target in targets {
                for port in ports {
                    let frame = ipv4_frame(node, target, PROTO_TCP, port);
                    let old = answer(replaced_verdict(&egress::summarize(&frame), &today));
                    let new = host_address_refusal(&caller, target, port).map_or_else(
                        || "admit".to_owned(),
                        |refusal| format!("drop {}", refusal.rule),
                    );
                    compared += 1;
                    if new != "admit" {
                        refused.insert(new.clone());
                    }
                    if old != new {
                        mismatches.push(format!(
                            "box rules {:?}, hostname proxy port {hostname_proxy_port:?}, tcp {target}:{port}: today {old}, shared {new}",
                            case.name
                        ));
                    }
                }
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "the shared decision answers a host-address caller differently:\n{}",
        mismatches.join("\n")
    );
    assert!(compared > 0);
    for rule in [
        "drop egress-undeclared-subnet",
        "drop egress-undeclared-protocol",
        "drop egress-denied-subnet",
    ] {
        assert!(
            refused.contains(rule),
            "no compared request was refused as {rule}: {refused:?}"
        );
    }
}

/// What the running relay does with one frame its box sends: `admit` when the frame comes out on
/// the switch side, `refuse` when a sentinel written after it comes out first.
async fn relay_answer(harness: &mut RelayHarness, frame: &[u8]) -> &'static str {
    let sentinel = sentinel_frame(LEASE);
    harness
        .box_end
        .write_all(frame)
        .expect("the box end takes the frame");
    harness
        .box_end
        .write_all(&sentinel)
        .expect("the box end takes the sentinel");
    let first = tokio::time::timeout(RELAY_DEADLINE, read_framed(&mut harness.switch))
        .await
        .expect("the relay passes the sentinel to the switch")
        .expect("the switch side stays open");
    if first == frame {
        "admit"
    } else {
        assert_eq!(
            first, sentinel,
            "the relay sent a frame that was never written"
        );
        "refuse"
    }
}

/// How long a frame the relay admits takes at most to come out of it.
const RELAY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Every generated connection the replaced and the shared decision answer differently goes
/// through a running relay for its box's rules. The relay must give the shared answer, and log
/// the shared reason for a refusal. A relay that still asked the replaced verdict would give the
/// other answer.
#[tokio::test]
async fn running_daemon_asks_only_the_shared_decision() {
    let log = CaptureWriter::default();
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish(),
    );
    let mut sent = 0;
    let mut failures = Vec::new();
    for rules in box_rules() {
        let Some(policy) = rules.policy else {
            continue;
        };
        let today = compiled_egress(Some(&policy), SUBNET, LEASE, None);
        let shared = SharedRules::new(Some(&policy), SUBNET, LEASE, false)
            .expect("the default subnet holds the switch's addresses");
        let differing: Vec<(Connection, String, String)> = connections(LEASE)
            .into_iter()
            .filter_map(|connection| {
                let replaced = answer(replaced_verdict(
                    &egress::summarize(&connection.frame),
                    &today,
                ));
                let shared = answer(shared_verdict(&shared, &connection.frame));
                (replaced != shared).then_some((connection, replaced, shared))
            })
            .collect();
        for (connection, replaced, shared) in differing {
            // A relay logs one refusal per rule, so each connection gets a relay of its own.
            let mut harness = spawn_test_relay(&policy);
            sent += 1;
            let start = log.contents().len();
            let relay = relay_answer(&mut harness, &connection.frame).await;
            let logged = log.contents().get(start..).unwrap_or_default().to_owned();
            let held = match shared.strip_prefix("drop ") {
                None => relay == "admit",
                Some(rule) => {
                    relay == "refuse" && logged.contains(&format!("rule_matched=\"{rule}\""))
                }
            };
            if !held {
                failures.push(format!(
                    "host: native Linux daemon\n  box rules: {}\n  connection: {}\n  shared:   {shared}\n  replaced: {replaced}\n  the relay answered {relay} and logged: {}",
                    rules.name,
                    connection.words,
                    if logged.trim().is_empty() { "nothing" } else { logged.trim() }
                ));
            }
        }
    }
    assert!(
        sent > 0,
        "no generated connection is answered differently by the two decisions"
    );
    assert!(
        failures.is_empty(),
        "the running relay did not give the shared decision's answer:\n{}",
        failures.join("\n")
    );
}
