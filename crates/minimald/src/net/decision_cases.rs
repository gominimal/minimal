//! Runs each case of the published table of network decisions,
//! `crates/boxes/testdata/network-decisions.json`, through the daemon's relay for one box, and
//! checks the answer and the logged reason name against the table. The VM host daemon runs the same table through its check outside the VM.

use std::io::Write;
use std::net::Ipv4Addr;
use std::time::Duration;

use boxes::core::egress::ListenVerdict;
use boxes::{
    BoxPolicy, CredentialedUpstream, DynamicIngress, EgressPolicy, IngressPolicy, IpProto,
};
use serde::Deserialize;
use tokio::io::AsyncWriteExt;

use super::dns_gate::tests::read_box_frame;
use super::switch::tests::{
    LEASE, RelayHarness, SYN, arp_frame, egress_tcp_segment, read_framed, spawn_test_relay,
};
use super::{DEFAULT_SUBNET, SwitchSubnet};
use crate::test_harness::CaptureWriter;

const TABLE: &str = include_str!("../../../boxes/testdata/network-decisions.json");

/// The source port of every connection and datagram a case's box sends.
const BOX_PORT: u16 = 40000;

/// How long a frame the relay admits takes at most to come out of it.
const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    about: String,
    network: String,
    requirements: Vec<String>,
    lease: Ipv4Addr,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    case: String,
    requirement: Option<String>,
    egress: EgressPolicy,
    #[serde(default)]
    credentialed_upstream: bool,
    listen_range: Option<(u16, u16)>,
    connection: Connection,
    answer: Answer,
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Connection {
    kind: Kind,
    from: Option<Ipv4Addr>,
    protocol: Protocol,
    to: Option<String>,
    port: u16,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Connect,
    Reply,
    Listen,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Protocol {
    Tcp,
    Udp,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Answer {
    Admit,
    Refuse,
}

fn table() -> Table {
    let table: Table =
        serde_json_lenient::from_str(TABLE).expect("the table of network decisions reads as JSON");
    assert!(
        !table.about.trim().is_empty(),
        "the table says what it holds"
    );
    assert_eq!(
        table.network,
        DEFAULT_SUBNET.to_string(),
        "the table's network is the daemon's switch network"
    );
    assert_eq!(
        table.lease, LEASE,
        "the table's lease is the relay harness's"
    );
    table
}

impl Case {
    fn policy(&self) -> BoxPolicy {
        let ingress = self.listen_range.map(|range| IngressPolicy {
            port_mappings: Vec::new(),
            dynamic_allowed_range: Some(range),
            dynamic_ingress: Some(DynamicIngress::Allow),
        });
        let mut policy = BoxPolicy::new(Some(self.egress.clone()), ingress);
        if self.credentialed_upstream {
            policy.credentialed_upstream = Some(CredentialedUpstream::default());
        }
        policy
    }

    /// The far end of the connection: a literal address, or a switch address by its name.
    fn destination(&self, subnet: SwitchSubnet) -> Ipv4Addr {
        let to = self
            .connection
            .to
            .as_deref()
            .unwrap_or_else(|| panic!("case {:?} names no destination", self.case));
        match to {
            "credential proxy" => subnet.box_egress_proxy_address(),
            "gateway" => subnet.gateway(),
            "host alias" => subnet.host_alias(),
            literal => literal.parse().unwrap_or_else(|err| {
                panic!("case {:?}: {literal:?} is not an address: {err}", self.case)
            }),
        }
    }
}

/// An Ethernet frame holding an IPv4 UDP datagram with an empty payload.
fn udp_frame(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16) -> Vec<u8> {
    let mut frame = vec![0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2, 0x08, 0x00];
    frame.extend_from_slice(&[0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&[0, 8, 0, 0]);
    frame
}

fn frame(
    protocol: Protocol,
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
) -> Vec<u8> {
    match protocol {
        Protocol::Tcp => egress_tcp_segment(src, src_port, dst, dst_port, SYN),
        Protocol::Udp => udp_frame(src, src_port, dst, dst_port),
    }
}

/// Whether the relay passes `frame`, sent by the box, on to the switch. An ARP frame from the
/// lease follows it, and the relay passes that one, so the first frame out is the answer.
async fn box_sends(harness: &mut RelayHarness, frame: &[u8]) -> Answer {
    let sentinel = arp_frame(LEASE);
    harness
        .box_end
        .write_all(frame)
        .expect("the box end takes the frame");
    harness
        .box_end
        .write_all(&sentinel)
        .expect("the box end takes the sentinel");
    let first = tokio::time::timeout(DEADLINE, read_framed(&mut harness.switch))
        .await
        .expect("the relay passes the sentinel to the switch")
        .expect("the switch side stays open");
    if first == frame {
        Answer::Admit
    } else {
        assert_eq!(
            first, sentinel,
            "the relay sent a frame that was never written"
        );
        Answer::Refuse
    }
}

/// Whether the relay passes `frame`, sent from the switch side, on to the box.
async fn box_receives(harness: &mut RelayHarness, frame: &[u8]) -> Answer {
    let mut framed = Vec::with_capacity(2 + frame.len());
    framed.extend_from_slice(
        &u16::try_from(frame.len())
            .expect("a short frame")
            .to_le_bytes(),
    );
    framed.extend_from_slice(frame);
    harness
        .switch
        .write_all(&framed)
        .await
        .expect("the switch side takes the frame");
    match read_box_frame(harness).await {
        Ok(delivered) => {
            assert_eq!(
                delivered, frame,
                "the relay delivered a frame that was never sent"
            );
            Answer::Admit
        }
        Err(_) => Answer::Refuse,
    }
}

/// The daemon's answer for one case, from a relay of its own.
async fn daemon_answer(case: &Case) -> Answer {
    let subnet = DEFAULT_SUBNET;
    let mut harness = spawn_test_relay(&case.policy());
    let connection = &case.connection;
    match connection.kind {
        Kind::Connect => {
            let src = connection.from.unwrap_or(LEASE);
            let dst = case.destination(subnet);
            let sent = frame(connection.protocol, src, BOX_PORT, dst, connection.port);
            box_sends(&mut harness, &sent).await
        }
        Kind::Reply => {
            let peer = case.destination(subnet);
            let sent = frame(connection.protocol, LEASE, BOX_PORT, peer, connection.port);
            assert_eq!(
                box_sends(&mut harness, &sent).await,
                Answer::Admit,
                "case {:?}: the box's own datagram is admitted before its reply is asked",
                case.case
            );
            let reply = frame(connection.protocol, peer, connection.port, LEASE, BOX_PORT);
            box_receives(&mut harness, &reply).await
        }
        Kind::Listen => {
            let gate = harness.gate.clone().expect("a box relay has a gate");
            let transport = match connection.protocol {
                Protocol::Tcp => IpProto::Tcp,
                Protocol::Udp => IpProto::Udp,
            };
            assert_eq!(
                gate.listen_verdict(transport, connection.port),
                ListenVerdict::Publish,
                "case {:?}: the box's rules publish the port it listens on",
                case.case
            );
            gate.admit_published(connection.port);
            let client = connection
                .from
                .unwrap_or_else(|| panic!("case {:?} names no client", case.case));
            let dialed = frame(
                connection.protocol,
                client,
                BOX_PORT,
                LEASE,
                connection.port,
            );
            box_receives(&mut harness, &dialed).await
        }
    }
}

/// The text the relay logged while it decided one case.
fn logged_since(log: &CaptureWriter, start: usize) -> String {
    log.contents().get(start..).unwrap_or_default().to_owned()
}

#[tokio::test]
async fn every_decision_case_holds_in_the_daemon() {
    // The relay's tasks run on this test's current-thread runtime, so a subscriber set for this
    // thread captures their logs and no other test's.
    let log = CaptureWriter::default();
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish(),
    );
    let mut failures = Vec::new();
    for case in table().cases {
        let start = log.contents().len();
        let answer = daemon_answer(&case).await;
        let logged = logged_since(&log, start);
        if answer != case.answer {
            failures.push(format!(
                "{:?}: the table says {:?}, the daemon answered {answer:?}",
                case.case, case.answer
            ));
            continue;
        }
        if let Some(reason) = &case.reason {
            let needle = format!("rule_matched=\"{reason}\"");
            if !logged.contains(&needle) {
                failures.push(format!(
                    "{:?}: the table names the reason {reason:?}, the daemon logged: {}",
                    case.case,
                    if logged.trim().is_empty() {
                        "nothing"
                    } else {
                        logged.trim()
                    }
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "cases where the daemon does not give the table's answer:\n{}",
        failures.join("\n")
    );
}

/// The spec that lists what the table must include, relative to this crate's manifest.
const SPEC_PATH: &str = "../../docs/specs/34-spec-one-rule-one-place/34-spec-one-rule-one-place.md";

/// The requirement IDs in the spec's line that lists what the table must include.
///
/// The spec is read when the test runs, not compiled in, so an edit to the spec fails this test
/// and no other.
fn spec_listed_requirements() -> Vec<String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(SPEC_PATH);
    let spec = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("cannot read the spec {}: {err}", path.display()));
    let line = spec
        .lines()
        .find(|line| line.contains("THE SYSTEM SHALL include in the table"))
        .unwrap_or_else(|| {
            panic!(
                "{} has no line that lists what the table must include",
                path.display()
            )
        });
    let listed: Vec<String> = line
        .split('(')
        .skip(1)
        .filter_map(|part| part.split(')').next())
        .map(str::to_owned)
        .collect();
    assert!(
        !listed.is_empty(),
        "the spec's list names no requirement: {line}"
    );
    listed
}

#[test]
fn decision_cases_cover_the_listed_requirements() {
    let table = table();
    let listed = &table.requirements;
    assert!(!listed.is_empty(), "the table lists no requirement");
    let spec_listed = spec_listed_requirements();
    assert_eq!(
        listed, &spec_listed,
        "the table's requirements list differs from the spec's list in {SPEC_PATH}"
    );
    for id in listed {
        let named = table
            .cases
            .iter()
            .any(|case| case.requirement.as_ref() == Some(id));
        assert!(
            named,
            "no case of the table names {id}, which the table lists"
        );
    }
    for case in &table.cases {
        if let Some(id) = &case.requirement {
            assert!(
                listed.contains(id),
                "case {:?} names {id}, which the table's list does not hold: {listed:?}",
                case.case
            );
        }
    }
    assert!(
        table
            .cases
            .iter()
            .any(|case| case.connection.kind == Kind::Reply && case.answer == Answer::Admit),
        "the table holds no reply to an admitted connection"
    );
    for case in &table.cases {
        assert!(
            case.answer == Answer::Refuse || case.reason.is_none(),
            "case {:?} is admitted and still names a reason",
            case.case
        );
    }
}
