//! Host-side DNS readings for the egress gate: a question's name and id ([`question_of`]), the
//! normal form names are matched in ([`normalized`]), the deny-all drop line's reading of a
//! refused datagram ([`deny_all_line`]), the narrowing of an allow-list row's queries
//! ([`unmatched_question`]), the L4 addressing of a frame ([`L4Packet`]), and the test builders
//! other modules' tests share.
//!
//! A forwarded query carries data out in the name it asks. The network kernel passes every UDP
//! query from an `egress.allow_dns_hosts` row to the resolver, so [`unmatched_question`] is the
//! host-side check that narrows it. No theorem covers that narrowing, and its tests pin it.

use std::net::SocketAddrV4;
use std::sync::Arc;

use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use hickory_proto::serialize::binary::BinEncodable;

use crate::box_registry::BoxRecord;

#[cfg(test)]
const IPPROTO_TCP: u8 = 6;
/// A larger datagram is ignored rather than buffered unbounded.
pub(crate) const MAX_DATAGRAM: usize = 4096;

pub(crate) struct L4Packet {
    pub(crate) src: SocketAddrV4,
    pub(crate) dst: SocketAddrV4,
    pub(crate) proto: u8,
    pub(crate) tcp_flags: u8,
}

pub(crate) fn question_of(datagram: &[u8]) -> Option<(String, u16)> {
    let id = u16::from_be_bytes([*datagram.first()?, *datagram.get(1)?]);
    let message = Message::from_vec(datagram).ok()?;
    let question = message.queries.first()?;
    Some((question_name(question.name()), id))
}

/// ASCII-lowercased with the root dot stripped, as the in-VM gate matches names.
pub(crate) fn normalized(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    lowered.strip_suffix('.').unwrap_or(&lowered).to_string()
}

/// The ASCII spelling keeps an internationalized label in the `xn--` form a declared name is
/// written in. The library's printed form shows such a label in Unicode, which no declared name
/// equals.
fn question_name(name: &Name) -> String {
    normalized(&name.to_ascii())
}

/// Whether `name` has at least one label below the apex, whose last two labels are exactly the
/// lowercase bytes of `min.internal`.
fn names_in_zone(name: &Name) -> bool {
    let mut labels = name.iter();
    boxes::core::zone_answer::ZONE_APEX
        .rsplit('.')
        .all(|apex_label| labels.next_back() == Some(apex_label.as_bytes()))
        && labels.next_back().is_some()
}

pub(crate) struct DenyAllRefusal {
    pub(crate) record: Arc<BoxRecord>,
    /// A placeholder in angle brackets when the datagram carried no question to name.
    pub(crate) name: String,
    pub(crate) query_type: Option<RecordType>,
    /// When `false`, the datagram was refused for another reason (its class, a pointer, a
    /// fragment, a part that cannot be read), and the line says so.
    pub(crate) outside_zone: bool,
}

/// Read for the line alone. This decides nothing: whatever it reads, the datagram stays refused.
/// `payload` is `None` when the kernel's reading gave none.
pub(crate) fn deny_all_line(record: Arc<BoxRecord>, payload: Option<&[u8]>) -> DenyAllRefusal {
    let (name, query_type, outside_zone) = deny_all_question(payload);
    DenyAllRefusal {
        record,
        name,
        query_type,
        outside_zone,
    }
}

/// The first question for a name outside the box zone, else the first question, else a
/// placeholder in angle brackets, and whether the question named is outside the zone. The
/// cohort's line takes this bare, naming no box.
pub(crate) fn deny_all_question(payload: Option<&[u8]>) -> (String, Option<RecordType>, bool) {
    let placeholder = |name: &str| (name.to_string(), None, false);
    let Some(Ok(message)) = payload.map(Message::from_vec) else {
        return placeholder("<unparseable>");
    };
    if message.metadata.message_type != MessageType::Query
        || message.metadata.op_code != OpCode::Query
    {
        return placeholder("<not a standard query>");
    }
    let outside = message
        .queries
        .iter()
        .find(|question| !names_in_zone(question.name()));
    match outside.or_else(|| message.queries.first()) {
        Some(question) => (
            question_name(question.name()),
            Some(question.query_type()),
            outside.is_some(),
        ),
        None => placeholder("<no question>"),
    }
}

const DNS_HEADER: usize = 12;

/// The first question of a UDP datagram to the resolver from a row that declared
/// `egress.allow_dns_hosts` that does not pass, with its type, or a placeholder in angle brackets
/// with no type for a `payload` that is not a readable standard query. `None` when the datagram
/// passes.
///
/// A datagram passes when it parses as a standard query with at least one
/// question, and every question:
///
/// * is written on the wire as plain labels, exactly as the library read
///   it, with no compression pointer, so the switch's resolver cannot read
///   another name in the same bytes;
/// * is in class IN, whatever its type;
/// * names a declared name, compared as the DNS pins compare it (in ASCII
///   form, case-insensitive, the root dot ignored), or a name below the box
///   zone's apex, which is lowercase: the zone rule the kernel applies to a
///   deny-all row.
///
/// Every question is read, so a passing name in front carries no other name
/// past the check. `payload` is `None` when the frame carries no whole
/// datagram to read (a first fragment with more to follow): that drops.
pub(crate) fn unmatched_question(
    declared: &[String],
    payload: Option<&[u8]>,
) -> Option<(String, Option<RecordType>)> {
    let placeholder = |name: &str| Some((name.to_string(), None));
    let Some(payload) = payload else {
        return placeholder("<not a whole datagram>");
    };
    let Ok(message) = Message::from_vec(payload) else {
        return placeholder("<unparseable>");
    };
    if message.metadata.message_type != MessageType::Query
        || message.metadata.op_code != OpCode::Query
    {
        return placeholder("<not a standard query>");
    }
    if message.queries.is_empty() {
        return placeholder("<no question>");
    }
    let mut at = DNS_HEADER;
    for question in &message.queries {
        let name = question_name(question.name());
        let wire = question.to_bytes().ok();
        let plain = wire
            .as_ref()
            .is_some_and(|wire| payload.get(at..at + wire.len()) == Some(wire.as_slice()));
        let passes = plain
            && question.query_class() == DNSClass::IN
            && (declared.iter().any(|host| normalized(host) == name)
                || names_in_zone(question.name()));
        if !passes {
            return Some((name, Some(question.query_type())));
        }
        at += wire.map_or(0, |wire| wire.len());
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    //! The deny-all line's proofs, plus the DNS wire builders the gate's relay-level proofs share.
    //! The builders keep honest IPv4 and UDP lengths, because the kernel's reading refuses any
    //! frame whose claimed lengths do not bound its payload.

    use std::net::Ipv4Addr;

    use boxes::EgressPolicy;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use switch::SwitchSubnet;

    use super::{
        IPPROTO_TCP, deny_all_line, deny_all_question, normalized, question_of, unmatched_question,
    };
    use crate::box_registry::{BoxRegistration, BoxRegistry};

    const IPPROTO_UDP: u8 = 17;

    pub(crate) const SUBNET: SwitchSubnet = switch::DEFAULT_SUBNET;

    pub(crate) const LEASE: [u8; 4] = [100, 64, 0, 9];

    pub(crate) const ETH_FRAME_PREFIX: &[u8] = &[
        0x52, 0x54, 0x00, 0x00, 0x00, 0x01, // dst MAC
        0x52, 0x54, 0x00, 0x00, 0x00, 0x02, // src MAC
        0x08, 0x00, // EtherType: IPv4
    ];

    pub(crate) fn udp_payload_frame(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut f = Vec::with_capacity(ETH_FRAME_PREFIX.len() + total);
        f.extend_from_slice(ETH_FRAME_PREFIX);
        f.push(0x45); // IPv4, IHL 5
        f.push(0x00);
        f.extend_from_slice(&(total as u16).to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes()); // identification
        f.extend_from_slice(&0u16.to_be_bytes()); // flags + fragment offset
        f.push(64); // TTL
        f.push(IPPROTO_UDP);
        f.extend_from_slice(&0u16.to_be_bytes()); // header checksum (unread)
        f.extend_from_slice(&src.octets());
        f.extend_from_slice(&dst.octets());
        f.extend_from_slice(&src_port.to_be_bytes());
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&(udp_len as u16).to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes()); // checksum: none
        f.extend_from_slice(payload);
        f
    }

    pub(crate) fn tcp_frame(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        flags: u8,
    ) -> Vec<u8> {
        let total = 20 + 20;
        let mut f = Vec::with_capacity(ETH_FRAME_PREFIX.len() + total);
        f.extend_from_slice(ETH_FRAME_PREFIX);
        f.push(0x45); // IPv4, IHL 5
        f.push(0x00);
        f.extend_from_slice(&(total as u16).to_be_bytes());
        f.extend_from_slice(&0u16.to_be_bytes()); // identification
        f.extend_from_slice(&0u16.to_be_bytes()); // flags + fragment offset
        f.push(64); // TTL
        f.push(IPPROTO_TCP);
        f.extend_from_slice(&0u16.to_be_bytes()); // header checksum (unread)
        f.extend_from_slice(&src.octets());
        f.extend_from_slice(&dst.octets());
        f.extend_from_slice(&src_port.to_be_bytes());
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&0u32.to_be_bytes()); // sequence
        f.extend_from_slice(&0u32.to_be_bytes()); // acknowledgement
        f.push(0x50); // data offset: 5 words
        f.push(flags); // flags — the byte the flow retention reads
        f.extend_from_slice(&0u16.to_be_bytes()); // window
        f.extend_from_slice(&0u16.to_be_bytes()); // checksum: none
        f.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
        f
    }

    pub(crate) fn dns_query(name: &str) -> Vec<u8> {
        let qname = Name::from_utf8(name).expect("query name parses");
        let mut msg = Message::new(0x522a, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(qname, RecordType::A));
        msg.to_vec().expect("query encodes")
    }

    pub(crate) fn dns_query_of(questions: &[(Name, RecordType)]) -> Vec<u8> {
        let mut msg = Message::new(0x522a, MessageType::Query, OpCode::Query);
        for (name, rtype) in questions {
            msg.add_query(Query::query(name.clone(), *rtype));
        }
        msg.to_vec().expect("query encodes")
    }

    pub(crate) fn qname(name: &str) -> Name {
        Name::from_utf8(name).expect("query name parses")
    }

    pub(crate) fn dns_response(name: &str, answers: &[Ipv4Addr]) -> Vec<u8> {
        dns_response_with(0x522a, name, answers)
    }

    pub(crate) fn dns_response_with(id: u16, name: &str, answers: &[Ipv4Addr]) -> Vec<u8> {
        let qname = Name::from_utf8(name).expect("the query name parses");
        let mut response = Message::response(id, OpCode::Query);
        response.metadata.message_type = MessageType::Response;
        response.add_query(Query::query(qname.clone(), RecordType::A));
        for address in answers {
            response.add_answer(Record::from_rdata(qname.clone(), 60, RData::A(A(*address))));
        }
        response.to_vec().expect("the reply encodes")
    }

    fn dns_box(
        registry: &BoxRegistry,
        namespace: &str,
        lease: [u8; 4],
        names: Vec<String>,
        deny: Vec<String>,
    ) {
        registry.register(
            BoxRegistration::new(namespace, Ipv4Addr::from(lease), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(Vec::new()),
                    allow_dns_hosts: Some(names),
                    deny_subnets: (!deny.is_empty()).then_some(deny),
                }),
        );
    }

    fn deny_all_box(registry: &BoxRegistry, namespace: &str, lease: [u8; 4]) {
        registry.register(
            BoxRegistration::new(namespace, Ipv4Addr::from(lease), Ipv4Addr::LOCALHOST)
                .with_egress_policy(EgressPolicy::deny_all()),
        );
    }

    #[expect(
        clippy::unwrap_in_result,
        reason = "a test helper: a refused row the registry does not hold is the test's bug"
    )]
    fn deny_all_decision(
        registry: &BoxRegistry,
        lease: [u8; 4],
        payload: &[u8],
    ) -> Option<(String, Option<RecordType>)> {
        let frame = udp_payload_frame(
            Ipv4Addr::from(lease),
            40000,
            SUBNET.dns_server(),
            53,
            payload,
        );
        let first = registry
            .kernel_for_tests()
            .config()
            .egress_first(&frame, crate::net::kernel_config::ZONE_APEX_WIRE);
        let netcore::split::First::Frame {
            arm: netcore::split::Arm::RowDns(_),
            facts,
            ..
        } = first
        else {
            return None;
        };
        let record = registry
            .table()
            .by_source(lease)
            .expect("a refused row is registered");
        let payload = crate::net::kernel_facts::udp_datagram(&frame, &facts).map(|(_, p)| p);
        let line = deny_all_line(record, payload);
        Some((line.name, line.query_type))
    }

    #[test]
    fn deny_all_row_passes_only_zone_lookups() {
        let registry = BoxRegistry::new(SUBNET);
        deny_all_box(&registry, "sealed", LEASE);
        let decide = |payload: &[u8]| deny_all_decision(&registry, LEASE, payload);

        for rtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::TXT,
            RecordType::MX,
        ] {
            assert_eq!(
                decide(&dns_query_of(&[(qname("example.com."), rtype)])),
                Some(("example.com".to_string(), Some(rtype))),
                "a {rtype:?} lookup outside the zone is dropped, naming the name"
            );
        }
        // A lookalike of the zone is outside it, and so is a name whose
        // labels only spell the zone through an escaped dot: the match is
        // label by label, not by string suffix.
        assert!(
            decide(&dns_query_of(&[(
                qname("web.min.internal.example.com."),
                RecordType::A
            )]))
            .is_some(),
            "a lookalike of the zone is outside it"
        );
        let escaped = Name::from_labels(vec![b"evil.min" as &[u8], b"internal"])
            .expect("a label may carry a dot");
        assert!(
            decide(&dns_query_of(&[(escaped, RecordType::A)])).is_some(),
            "a label holding an escaped dot is not a zone name"
        );

        // The case-bearing names below are built with `from_ascii`, which
        // keeps the case as the guest would put it on the wire; `qname`
        // (`from_utf8`) folds it to lowercase.
        let cased = |name: &str| Name::from_ascii(name).expect("query name parses");

        for name in [
            "web.min.internal.",
            "host.min.internal.",
            "host.min.internal",
            "X.min.internal.",
            "HOST.min.internal",
        ] {
            assert_eq!(
                decide(&dns_query_of(&[(cased(name), RecordType::A)])),
                None,
                "an A lookup of {name} passes"
            );
        }
        // The switch's resolver matches the zone by a case-sensitive
        // `.min.internal.` suffix, so it forwards upstream an A lookup that
        // spells the apex in any other case, and the apex itself: both drop.
        for name in [
            "x.MIN.INTERNAL.",
            "x.Min.Internal.",
            "x.min.INTERNAL.",
            "HOST.Min.Internal",
            "min.internal.",
            "MIN.INTERNAL.",
        ] {
            assert!(
                decide(&dns_query_of(&[(cased(name), RecordType::A)])).is_some(),
                "an A lookup of {name} is dropped"
            );
        }
        let by_hand = |questions: &[(&[u8], u16)]| {
            let count = u16::try_from(questions.len()).expect("a few questions");
            let mut payload = vec![0x52, 0x2a, 0x01, 0x00];
            payload.extend_from_slice(&count.to_be_bytes());
            payload.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
            for (name, rtype) in questions {
                payload.extend_from_slice(name);
                payload.extend_from_slice(&rtype.to_be_bytes());
                payload.extend_from_slice(&[0, 1]);
            }
            payload
        };
        const WEB: &[u8] = b"\x03web\x03min\x08internal\x00";
        const DB: &[u8] = b"\x02db\x03min\x08internal\x00";
        const X: &[u8] = b"\x01x\x03min\x08internal\x00";

        assert_eq!(
            decide(&by_hand(&[(WEB, 1), (DB, 1)])),
            None,
            "every question a plain zone A lookup passes"
        );
        // A multi-question zone query written by a
        // standard encoder carries a compression pointer, and is refused.
        // The switch's resolver rejects any query whose question count is
        // not one in any case, so no answer is lost.
        let encoded = dns_query_of(&[
            (qname("web.min.internal."), RecordType::A),
            (qname("db.min.internal."), RecordType::A),
        ]);
        let second = 12 + WEB.len() + 4;
        assert!(
            encoded[second..].contains(&0xc0),
            "the encoder writes the second question's suffix as a pointer"
        );
        assert_eq!(
            decide(&encoded),
            Some(("web.min.internal".to_string(), Some(RecordType::A))),
            "the encoded pair is refused for its pointer"
        );

        for name in ["x.min.internal.", "host.min.internal."] {
            for rtype in [
                RecordType::TXT,
                RecordType::MX,
                RecordType::SRV,
                RecordType::AAAA,
            ] {
                assert_eq!(
                    decide(&dns_query_of(&[(qname(name), rtype)])),
                    None,
                    "{rtype:?} for {name} passes"
                );
            }
        }

        assert_eq!(
            decide(&dns_query_of(&[
                (qname("web.min.internal."), RecordType::A),
                (qname("leak.example.com."), RecordType::A),
            ])),
            Some(("leak.example.com".to_string(), Some(RecordType::A))),
            "an outside name behind a zone A is dropped"
        );
        assert_eq!(
            decide(&by_hand(&[(X, 1), (X, 16)])),
            None,
            "a zone TXT behind a zone A passes"
        );
        // The same pair as a standard encoder writes it
        // carries a compression pointer (the second name is all pointer), and
        // is refused. The switch's resolver rejects any query whose question
        // count is not one in any case, so no answer is lost.
        let encoded = dns_query_of(&[
            (qname("x.min.internal."), RecordType::A),
            (qname("x.min.internal."), RecordType::TXT),
        ]);
        assert_eq!(encoded[12 + X.len() + 4], 0xc0);
        assert!(decide(&encoded).is_some(), "the encoded pair is refused");

        assert_eq!(
            decide(&[0xde, 0xad, 0xbe, 0xef, 0x00]),
            Some(("<unparseable>".to_string(), None)),
            "an unparseable datagram is dropped"
        );
        assert_eq!(
            decide(&dns_response(
                "example.com",
                &[Ipv4Addr::new(93, 184, 216, 34)]
            )),
            Some(("<not a standard query>".to_string(), None)),
            "a reply-shaped datagram is dropped"
        );
        assert_eq!(
            decide(&dns_query_of(&[])),
            Some(("<no question>".to_string(), None)),
            "a query with no question is dropped"
        );
    }

    #[test]
    fn an_allow_list_query_passes_only_declared_and_zone_names() {
        let declared = ["Example.com.".to_string(), "api.github.com".to_string()];
        let decide = |payload: &[u8]| unmatched_question(&declared, Some(payload));
        let cased = |name: &str| Name::from_ascii(name).expect("query name parses");

        for (name, kind) in [
            ("example.com.", RecordType::A),
            ("EXAMPLE.COM", RecordType::AAAA),
            ("Api.GitHub.com.", RecordType::HTTPS),
            ("web.min.internal.", RecordType::A),
            ("Host.min.internal.", RecordType::TXT),
        ] {
            assert_eq!(
                decide(&dns_query_of(&[(cased(name), kind)])),
                None,
                "a {kind} lookup of {name} passes"
            );
        }
        for name in [
            "example.org.",
            "www.example.com.",
            "x.MIN.INTERNAL.",
            "min.internal.",
            "web.min.internal.example.com.",
        ] {
            assert_eq!(
                decide(&dns_query_of(&[(cased(name), RecordType::A)])),
                Some((normalized(name), Some(RecordType::A))),
                "a lookup of {name} is dropped, naming it"
            );
        }
        let escaped = Name::from_labels(vec![b"evil.min" as &[u8], b"internal"])
            .expect("a label may carry a dot");
        assert!(
            decide(&dns_query_of(&[(escaped, RecordType::A)])).is_some(),
            "a label holding an escaped dot is not a zone name"
        );
        assert_eq!(
            decide(&dns_query_of(&[
                (qname("example.com."), RecordType::A),
                (qname("leak.example.net."), RecordType::A),
            ])),
            Some(("leak.example.net".to_string(), Some(RecordType::A))),
            "an unmatched name behind a declared one is dropped, naming it"
        );
        // A second question an encoder writes as a pointer to the first is
        // not read as plain labels, whatever name it points at.
        let pointed = dns_query_of(&[
            (qname("example.com."), RecordType::A),
            (qname("example.com."), RecordType::AAAA),
        ]);
        assert_eq!(pointed[12 + 13 + 4], 0xc0, "the second name is a pointer");
        assert_eq!(
            decide(&pointed),
            Some(("example.com".to_string(), Some(RecordType::AAAA))),
            "a question written as a pointer is dropped"
        );

        for name in ["web.min.internal.", "example.com."] {
            let mut class_chaos = dns_query_of(&[(qname(name), RecordType::A)]);
            let at = class_chaos.len() - 1;
            class_chaos[at] = 3;
            assert_eq!(
                decide(&class_chaos),
                Some((normalized(name), Some(RecordType::A))),
                "a lookup of {name} in another class is dropped"
            );
        }

        for (payload, placeholder) in [
            (vec![0xde, 0xad, 0xbe, 0xef, 0x00], "<unparseable>"),
            (
                dns_response("example.com", &[Ipv4Addr::new(93, 184, 216, 34)]),
                "<not a standard query>",
            ),
            (dns_query_of(&[]), "<no question>"),
        ] {
            assert_eq!(
                decide(&payload),
                Some((placeholder.to_string(), None)),
                "{placeholder} is dropped"
            );
        }
        assert_eq!(
            unmatched_question(&declared, None),
            Some(("<not a whole datagram>".to_string(), None)),
            "no whole datagram is dropped"
        );
    }

    #[test]
    fn a_declared_name_query_with_an_edns_cookie_passes() {
        let declared = ["example.com".to_string()];
        let mut query = vec![
            0x52, 0x2a, // id
            0x01, 0x20, // RD and AD set, as dig sends
            0x00, 0x01, // one question
            0x00, 0x00, 0x00, 0x00, // no answer or authority
            0x00, 0x01, // one additional record: the OPT
        ];
        query.extend_from_slice(b"\x07example\x03com\x00");
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // type A, class IN
        query.extend_from_slice(&[
            0x00, // the root name
            0x00, 0x29, // type OPT
            0x04, 0xd0, // UDP payload size 1232
            0x00, 0x00, 0x00, 0x00, // extended rcode, version, flags
            0x00, 0x0c, // rdata length
            0x00, 0x0a, 0x00, 0x08, // option COOKIE, eight bytes
            0x1f, 0x2e, 0x3d, 0x4c, 0x5b, 0x6a, 0x79, 0x88, // client cookie
        ]);
        let message = Message::from_vec(&query).expect("the query parses");
        assert!(
            message.edns.is_some(),
            "the library reads the OPT record as EDNS"
        );
        assert_eq!(
            unmatched_question(&declared, Some(&query)),
            None,
            "a declared name with an EDNS cookie passes"
        );
    }

    #[test]
    fn a_declared_punycode_name_matches_a_question_for_it() {
        let declared = ["xn--bcher-kva.example".to_string()];
        let query = dns_query_of(&[(qname("xn--bcher-kva.example."), RecordType::A)]);
        assert_eq!(
            unmatched_question(&declared, Some(&query)),
            None,
            "a lookup of the declared punycode name passes"
        );
        let upper = dns_query_of(&[(
            Name::from_ascii("XN--BCHER-KVA.Example.").expect("query name parses"),
            RecordType::A,
        )]);
        assert_eq!(
            unmatched_question(&declared, Some(&upper)),
            None,
            "the punycode name matches in any case"
        );
        assert_eq!(
            question_of(&query),
            Some(("xn--bcher-kva.example".to_string(), 0x522a)),
            "the pins read the question's name in its punycode form"
        );
        assert_eq!(
            deny_all_question(Some(&query)).0,
            "xn--bcher-kva.example",
            "the deny-all line names the punycode form"
        );
    }

    #[test]
    fn non_deny_all_rows_are_not_decided() {
        let registry = BoxRegistry::new(SUBNET);
        dns_box(
            &registry,
            "weather",
            LEASE,
            vec!["example.com".to_string()],
            Vec::new(),
        );
        let open = [100, 64, 0, 10];
        registry.register(BoxRegistration::new(
            "open",
            Ipv4Addr::from(open),
            Ipv4Addr::LOCALHOST,
        ));
        let closed_names = [100, 64, 0, 11];
        registry.register(
            BoxRegistration::new(
                "closed-names",
                Ipv4Addr::from(closed_names),
                Ipv4Addr::LOCALHOST,
            )
            .with_egress_policy(EgressPolicy {
                allow_protocols: Some(Vec::new()),
                allow_subnets: Some(vec!["203.0.113.0/24".to_string()]),
                allow_dns_hosts: Some(Vec::new()),
                deny_subnets: None,
            }),
        );
        let node = registry.register_node_namespace(7655);

        for (lease, row) in [
            (LEASE, "an allow-list row"),
            (open, "a row with no egress declaration"),
            (closed_names, "a row with closed names but open subnets"),
            (node.switch_addr().octets(), "the node namespace"),
            ([100, 64, 0, 12], "an unregistered source"),
        ] {
            for payload in [
                dns_query_of(&[(qname("example.com."), RecordType::A)]),
                dns_query_of(&[(qname("x.min.internal."), RecordType::TXT)]),
                vec![0xde, 0xad],
            ] {
                assert_eq!(
                    deny_all_decision(&registry, lease, &payload),
                    None,
                    "{row} is not decided by the deny-all gate"
                );
            }
        }
    }
}
