//! Runs each case of the published table of network decisions,
//! `crates/boxes/testdata/network-decisions.json`, through the check outside the VM for one box,
//! and checks the answer and the reason name against the table. The frames go straight onto the
//! gate, so the check inside the VM never ran for them.
//!
//! The gate decides each frame a box sends. It passes every frame toward a box on unread, and the
//! box's relay inside the VM decides it, so a case about a frame toward the box checks here that
//! the gate delivers it.

use std::net::Ipv4Addr;
use std::time::Instant;

use boxes::{CredentialedUpstream, DynamicIngress, EgressPolicy, IpProto};
use serde::Deserialize;
use switch::SwitchSubnet;

use super::egress_gate::test_support::{expect_frame, gate_decides, gate_over_shipped, send_frame};
use crate::box_registry::{BoxRegistration, BoxRegistry};

const TABLE: &str = include_str!("../../../boxes/testdata/network-decisions.json");

const SUBNET: SwitchSubnet = switch::DEFAULT_SUBNET;

/// The source port of every connection and datagram a case's box sends.
const BOX_PORT: u16 = 40000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    about: String,
    network: String,
    #[serde(rename = "requirements")]
    _requirements: Vec<String>,
    lease: Ipv4Addr,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    case: String,
    #[serde(rename = "requirement")]
    _requirement: Option<String>,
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
        SUBNET.to_string(),
        "the table's network is the switch network the gate decides for"
    );
    table
}

impl Case {
    /// A registry that holds this case's box at `lease`, as the VM host daemon registers it.
    fn registry(&self, lease: Ipv4Addr) -> BoxRegistry {
        let registry = BoxRegistry::new(SUBNET);
        let mut registration = BoxRegistration::new(&self.case, lease, Ipv4Addr::LOCALHOST)
            .with_egress_policy(self.egress.clone());
        if self.credentialed_upstream {
            registration = registration.with_credentialed_upstream(CredentialedUpstream::default());
        }
        if let Some(range) = self.listen_range {
            registration = registration.with_dynamic_ingress(DynamicIngress::Allow, Some(range));
        }
        registry.register(registration);
        registry
    }

    /// The far end of the connection: a literal address, or a switch address by its name.
    fn destination(&self) -> Ipv4Addr {
        let to = self
            .connection
            .to
            .as_deref()
            .unwrap_or_else(|| panic!("case {:?} names no destination", self.case));
        match to {
            "credential proxy" => SUBNET.box_egress_proxy_address(),
            "gateway" => SUBNET.gateway(),
            "host alias" => SUBNET.host_alias(),
            literal => literal.parse().unwrap_or_else(|err| {
                panic!("case {:?}: {literal:?} is not an address: {err}", self.case)
            }),
        }
    }
}

/// An Ethernet frame holding an IPv4 TCP SYN, or a UDP datagram with an empty payload.
fn frame(
    protocol: Protocol,
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
) -> Vec<u8> {
    let (proto, transport): (u8, Vec<u8>) = match protocol {
        Protocol::Tcp => (
            6,
            [0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0].to_vec(),
        ),
        Protocol::Udp => (17, [0, 8, 0, 0].to_vec()),
    };
    let total = u16::try_from(24 + transport.len()).expect("a short frame");
    let mut frame = vec![0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2, 0x08, 0x00];
    frame.extend_from_slice(&[0x45, 0]);
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 64, proto, 0, 0]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&transport);
    frame
}

/// The gate's decision for one frame the box sent, as the table writes it.
fn box_sends(registry: &BoxRegistry, frame: &[u8]) -> (Answer, Option<&'static str>) {
    match gate_decides(registry, frame) {
        Ok(()) => (Answer::Admit, None),
        Err(rule) => (Answer::Refuse, Some(rule)),
    }
}

/// Fails unless a running gate over `registry` delivers `frame`, sent from the switch side, to
/// the box. `first`, when given, is a frame the box sends before it, which the gate must admit.
async fn gate_delivers(registry: BoxRegistry, first: Option<&[u8]>, frame: &[u8], case: &str) {
    let mut harness = gate_over_shipped(registry).await;
    if let Some(first) = first {
        send_frame(&mut harness.guest, first).await;
        assert_eq!(
            expect_frame(&mut harness.switch).await,
            first,
            "case {case:?}: the box's own frame passes the gate"
        );
    }
    send_frame(&mut harness.switch, frame).await;
    assert_eq!(
        expect_frame(&mut harness.guest).await,
        frame,
        "case {case:?}: the gate delivers the frame toward the box"
    );
}

#[tokio::test]
async fn every_decision_case_holds_outside_the_vm() {
    let table = table();
    let lease = table.lease;
    let mut failures = Vec::new();
    for case in table.cases {
        let registry = case.registry(lease);
        let connection = &case.connection;
        match connection.kind {
            Kind::Connect => {
                let src = connection.from.unwrap_or(lease);
                let sent = frame(
                    connection.protocol,
                    src,
                    BOX_PORT,
                    case.destination(),
                    connection.port,
                );
                let (answer, rule) = box_sends(&registry, &sent);
                if answer != case.answer {
                    failures.push(format!(
                        "{:?}: the table says {:?}, the gate answered {answer:?} ({})",
                        case.case,
                        case.answer,
                        rule.unwrap_or("no reason")
                    ));
                } else if let Some(reason) = &case.reason
                    && rule != Some(reason.as_str())
                {
                    failures.push(format!(
                        "{:?}: the table names the reason {reason:?}, the gate named {rule:?}",
                        case.case
                    ));
                }
            }
            Kind::Reply | Kind::Listen => {
                assert_eq!(
                    case.answer,
                    Answer::Admit,
                    "case {:?}: the gate passes every frame toward a box, so only the box's relay \
                     inside the VM can refuse it, and this test cannot check that refusal",
                    case.case
                );
                let (first, delivered) = if connection.kind == Kind::Reply {
                    let peer = case.destination();
                    (
                        Some(frame(
                            connection.protocol,
                            lease,
                            BOX_PORT,
                            peer,
                            connection.port,
                        )),
                        frame(connection.protocol, peer, connection.port, lease, BOX_PORT),
                    )
                } else {
                    let transport = match connection.protocol {
                        Protocol::Tcp => IpProto::Tcp,
                        Protocol::Udp => IpProto::Udp,
                    };
                    registry
                        .admit_runtime_port(lease, connection.port, transport, Instant::now())
                        .unwrap_or_else(|refusal| {
                            panic!(
                                "case {:?}: the box's rules publish the port it listens on: \
                                 {refusal:?}",
                                case.case
                            )
                        });
                    let client = connection
                        .from
                        .unwrap_or_else(|| panic!("case {:?} names no client", case.case));
                    (
                        None,
                        frame(
                            connection.protocol,
                            client,
                            BOX_PORT,
                            lease,
                            connection.port,
                        ),
                    )
                };
                gate_delivers(registry, first.as_deref(), &delivered, &case.case).await;
            }
        }
    }
    assert!(
        failures.is_empty(),
        "cases where the check outside the VM does not give the table's answer:\n{}",
        failures.join("\n")
    );
}
