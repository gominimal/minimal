//! The DNS listener inside a VM-backed guest for a deny-all box.
//!
//! Out-of-zone names get NXDOMAIN with the root-owned SOA. In-zone questions are answered empty
//! unless every question is a type-A question for a name the switch answers itself
//! ([`answered_on_the_switch`]), and those are forwarded to the switch gateway's port 53 alone. The listener does not consult
//! `boxes::core::zone_answer`, because on a VM host the zone is the VM host daemon's to serve.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, Metadata, OpCode, ResponseCode};
use hickory_proto::rr::{Record, RecordType};
use tokio::net::UdpSocket;

use super::SwitchSubnet;
use super::answerer::ANSWERER_PORT;
use super::dns_gate::{answered_on_the_switch, out_of_zone_soa_record};

/// The `component` field of every guest listener log line.
const COMPONENT: &str = "guest-dns";

/// Largest datagram the listener reads. A larger one is dropped.
const MAX_DATAGRAM: usize = 4096;

/// The gateway resolver's port.
const DNS_PORT: u16 = 53;

/// The listener's address and port, which the guest's classifier render also names. The port
/// is the answerer's, free inside a guest because the in-VM daemon starts no box-zone answerer.
pub const LISTENER_ADDRESS: Ipv4Addr = Ipv4Addr::LOCALHOST;
pub const LISTENER_PORT: u16 = ANSWERER_PORT;

/// How long a forwarded question waits for the gateway's answer before it is dropped.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on forwards in flight, each of which holds a socket for up to
/// [`FORWARD_TIMEOUT`]. A question that finds no room is dropped.
const MAX_IN_FLIGHT_FORWARDS: usize = 256;

/// Starts the listener on the guest's loopback for the daemon's lifetime. Call it only inside
/// a VM-backed guest, because on the host the box-zone answerer holds the port. A failed bind
/// is logged and the table still denies.
pub async fn start(subnet: SwitchSubnet) {
    let addr = SocketAddr::new(LISTENER_ADDRESS.into(), LISTENER_PORT);
    let gateway = SocketAddr::new(subnet.dns_server().into(), DNS_PORT);
    // Not bound through the answerer's bind: that logs as the box-zone answerer, and a diag
    // bundle must not read this listener as one.
    let socket = match UdpSocket::bind(addr).await {
        Ok(socket) => socket,
        Err(error) => {
            tracing::error!(
                component = COMPONENT,
                remedy = %format!(
                    "free the listen address; `lsof -nP -iUDP:{}` names the holder",
                    addr.port()
                ),
                "the guest's DNS listener could not bind {addr}: {error}"
            );
            return;
        }
    };
    tracing::info!(
        component = COMPONENT,
        %addr,
        status = "listening",
        "the guest's DNS listener is serving; a deny-all box's lookups get NXDOMAIN \
         outside the zone and forward the zone's A questions to {gateway}"
    );
    // Forward tasks send their replies from this socket, hence the `Arc`.
    drop(crate::traced::spawn(async move {
        if let Err(error) = serve(Arc::new(socket), gateway).await {
            tracing::error!(
                component = COMPONENT,
                %error,
                "the guest's DNS listener receive loop exited"
            );
        }
    }));
}

/// Serves one datagram per turn: answered here, forwarded to the gateway, or dropped. A reply
/// that cannot be sent is logged and skipped.
async fn serve(socket: Arc<UdpSocket>, gateway: SocketAddr) -> std::io::Result<()> {
    serve_bounded(socket, gateway, MAX_IN_FLIGHT_FORWARDS).await
}

/// [`serve`] with a caller-chosen forward bound.
async fn serve_bounded(
    socket: Arc<UdpSocket>,
    gateway: SocketAddr,
    max_in_flight: usize,
) -> std::io::Result<()> {
    let in_flight = Arc::new(tokio::sync::Semaphore::new(max_in_flight));
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        let datagram = &buf[..len];
        let query = match parse(datagram) {
            Some(query) => query,
            None => continue,
        };
        let verdict = decide(&query);
        let reply = match verdict {
            Decision::Answer(rcode) => answer(&query, rcode, None),
            Decision::OutOfZone => answer(
                &query,
                ResponseCode::NXDomain,
                Some(out_of_zone_soa_record()),
            ),
            Decision::Forward => {
                // Its own task, so a slow upstream blocks no other lookup. The permit is held for the forward's life.
                let Ok(permit) = in_flight.clone().try_acquire_owned() else {
                    tracing::debug!(
                        component = COMPONENT,
                        %peer,
                        "dropping a lookup at the guest listener: too many forwards in flight"
                    );
                    continue;
                };
                let listener = socket.clone();
                let datagram = datagram.to_vec();
                drop(crate::traced::spawn(async move {
                    forward(listener, gateway, datagram, peer).await;
                    drop(permit);
                }));
                continue;
            }
        };
        if let Some(reply) = reply
            && let Err(error) = socket.send_to(&reply, peer).await
        {
            tracing::debug!(
                component = COMPONENT,
                %peer,
                %error,
                "could not send the guest listener's reply"
            );
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Answer(ResponseCode),
    /// A name outside the switch's own zone match: NXDOMAIN citing the root-owned SOA.
    OutOfZone,
    Forward,
}

/// Parses one datagram into a DNS query, or `None` when it is oversized, unparseable or not a query.
fn parse(datagram: &[u8]) -> Option<Message> {
    if datagram.len() > MAX_DATAGRAM {
        tracing::debug!(
            component = COMPONENT,
            n = datagram.len(),
            "dropping an oversized DNS query at the guest listener"
        );
        return None;
    }
    let query = match Message::from_vec(datagram) {
        Ok(query) => query,
        Err(error) => {
            tracing::debug!(
                component = COMPONENT,
                %error,
                "dropping an unparseable DNS query at the guest listener"
            );
            return None;
        }
    };
    if query.metadata.message_type != MessageType::Query {
        return None;
    }
    Some(query)
}

/// The verdict for one parsed query. Only a deny-all box's lookups reach the listener, so there
/// is no deny-all guard. Every question is read, not only the first. A question
/// outside the switch's own zone match is NXDOMAIN, including the apex and a zone suffix not in
/// exact lowercase, which the gateway would send upstream. The rest is answered empty unless
/// every question is a type-A question for a name the switch answers itself.
fn decide(query: &Message) -> Decision {
    // Without these two checks, an UPDATE or a question-less message would pass the per-question checks below vacuously and be forwarded.
    if query.metadata.op_code != OpCode::Query {
        return Decision::Answer(ResponseCode::NotImp);
    }
    if query.queries.is_empty() {
        return Decision::Answer(ResponseCode::Refused);
    }
    let questions = || query.queries.iter();
    // Not REFUSED: glibc reads REFUSED as a temporary failure and clients retry it.
    if questions().any(|q| !answered_on_the_switch(q.name())) {
        return Decision::OutOfZone;
    }
    // NODATA, because the switch's resolver sends every in-zone type but A on to the host's
    // resolvers, which a deny-all box must not reach.
    let nodata = questions().find(|q| {
        let rtype = q.query_type();
        matches!(
            rtype,
            RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB
        ) || (rtype != RecordType::A && answered_on_the_switch(q.name()))
    });
    match nodata {
        Some(_) => Decision::Answer(ResponseCode::NoError),
        None => Decision::Forward,
    }
}

/// The reply for `query` with `rcode`, the questions echoed and no answers. `soa` goes in the
/// authority section (RFC 2308).
fn answer(query: &Message, rcode: ResponseCode, soa: Option<Record>) -> Option<Vec<u8>> {
    let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
    reply.metadata = Metadata::response_from_request(&query.metadata);
    reply.metadata.response_code = rcode;
    reply.add_queries(query.queries.clone());
    if let Some(soa) = soa {
        reply.add_authority(soa);
    }
    let question = query.queries.first();
    let name = question.map_or_else(String::new, |q| q.name().to_string());
    tracing::debug!(
        component = COMPONENT,
        name = %name,
        query_type = ?question.map_or(RecordType::A, |q| q.query_type()),
        answer = ?rcode,
        "answered a lookup at the guest listener instead of forwarding it"
    );
    reply.to_vec().ok()
}

/// Forwards the datagram to the gateway and relays the reply, both verbatim. The forward
/// socket is connected, so the kernel drops a datagram from any other sender and a forged
/// answer cannot be raced onto the box.
async fn forward(
    listener: Arc<UdpSocket>,
    gateway: SocketAddr,
    datagram: Vec<u8>,
    peer: SocketAddr,
) {
    let forward_socket =
        match UdpSocket::bind(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)).await {
            Ok(socket) => socket,
            Err(error) => {
                tracing::debug!(
                    component = COMPONENT,
                    %error,
                    "could not open a socket to forward a lookup to {gateway}"
                );
                return;
            }
        };
    if let Err(error) = forward_socket.connect(gateway).await {
        tracing::debug!(
            component = COMPONENT,
            %error,
            "could not connect a forward socket to {gateway}"
        );
        return;
    }
    if let Err(error) = forward_socket.send(&datagram).await {
        tracing::debug!(
            component = COMPONENT,
            %error,
            "could not forward a lookup to {gateway}"
        );
        return;
    }
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let reply = match tokio::time::timeout(FORWARD_TIMEOUT, forward_socket.recv(&mut buf)).await {
        Ok(Ok(len)) => buf[..len].to_vec(),
        Ok(Err(error)) => {
            tracing::debug!(
                component = COMPONENT,
                %error,
                "the gateway {gateway} would not take a forwarded lookup"
            );
            return;
        }
        Err(_) => {
            tracing::debug!(
                component = COMPONENT,
                "a forwarded lookup to {gateway} timed out unanswered"
            );
            return;
        }
    };
    if let Err(error) = listener.send_to(&reply, peer).await {
        tracing::debug!(
            component = COMPONENT,
            %peer,
            %error,
            "could not send the gateway's reply to a forwarded lookup"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use hickory_proto::op::{Message, Metadata, OpCode, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use tokio::net::UdpSocket;

    use super::{Decision, MAX_DATAGRAM, answer, decide, out_of_zone_soa_record, parse};

    #[track_caller]
    fn assert_decision(query: &Message, expected: Decision, why: &str) {
        assert_eq!(decide(query), expected, "{why}");
    }

    fn gateway() -> std::net::SocketAddr {
        std::net::SocketAddr::new(crate::net::SwitchSubnet::default().dns_server().into(), 53)
    }

    /// `Name::from_ascii` keeps the case as given, as a box's resolver sends it.
    fn query_of(questions: &[(String, RecordType)]) -> Message {
        let mut query = Message::query();
        for (name, rtype) in questions {
            query.add_query(hickory_proto::op::Query::query(
                Name::from_ascii(name).expect("the test name parses"),
                *rtype,
            ));
        }
        query
    }

    #[test]
    fn out_of_zone_name_is_nxdomain_with_root_soa() {
        let query = query_of(&[("example.com.".to_string(), RecordType::A)]);
        assert_decision(
            &query,
            Decision::OutOfZone,
            "a name outside the box zone is NXDOMAIN, not forwarded",
        );
        let reply = answer(
            &query,
            ResponseCode::NXDomain,
            Some(out_of_zone_soa_record()),
        )
        .expect("the reply encodes");
        let reply = Message::from_vec(&reply).expect("the reply parses");
        assert_eq!(reply.metadata.id, query.metadata.id, "the id is echoed");
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(reply.queries, query.queries, "every question is echoed");
        assert!(reply.answers.is_empty(), "NXDOMAIN answers nothing");
        crate::net::dns_gate::tests::assert_cites_root_soa(&reply);
    }

    #[test]
    fn out_of_zone_non_a_is_nxdomain() {
        for rtype in [RecordType::AAAA, RecordType::TXT] {
            let query = query_of(&[("example.com.".to_string(), rtype)]);
            assert_decision(
                &query,
                Decision::OutOfZone,
                "an out-of-zone question is NXDOMAIN regardless of type",
            );
        }
    }

    #[test]
    fn apex_and_non_lowercase_suffix_are_nxdomain() {
        for name in ["min.internal.", "x.MIN.INTERNAL."] {
            let query = query_of(&[(name.to_string(), RecordType::A)]);
            assert_decision(
                &query,
                Decision::OutOfZone,
                "{name} names the zone in a form the gateway would forward: NXDOMAIN",
            );
        }
    }

    #[test]
    fn zone_non_a_and_mixed_are_nodata() {
        let txt = query_of(&[("host.min.internal.".to_string(), RecordType::TXT)]);
        assert_decision(
            &txt,
            Decision::Answer(ResponseCode::NoError),
            "a zone TXT is answered empty, not forwarded",
        );
        let mixed = query_of(&[
            ("host.min.internal.".to_string(), RecordType::A),
            ("host.min.internal.".to_string(), RecordType::TXT),
        ]);
        assert_decision(
            &mixed,
            Decision::Answer(ResponseCode::NoError),
            "a query with any non-A zone question is answered empty",
        );
        let ridden = query_of(&[
            ("host.min.internal.".to_string(), RecordType::A),
            ("example.com.".to_string(), RecordType::A),
        ]);
        assert_decision(
            &ridden,
            Decision::OutOfZone,
            "an out-of-zone question refuses the query it rides in",
        );
    }

    #[tokio::test]
    async fn zone_a_forwards_to_the_gateway_and_relays_the_reply() {
        let standin = UdpSocket::bind(std::net::SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.into(),
            0,
        ))
        .await
        .expect("a stand-in gateway binds a loopback port");
        let gateway = standin.local_addr().expect("the stand-in names its port");

        let listener = UdpSocket::bind(std::net::SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.into(),
            0,
        ))
        .await
        .expect("the test listener binds a loopback port");
        let relay = listener.local_addr().expect("the listener names its port");
        let served = crate::traced::spawn(super::serve(listener.into(), gateway));

        let query = query_of(&[("host.min.internal.".to_string(), RecordType::A)]);
        let datagram = query.to_vec().expect("the query encodes");
        let box_socket = UdpSocket::bind(std::net::SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.into(),
            0,
        ))
        .await
        .expect("a stand-in box binds a loopback port");
        box_socket
            .send_to(&datagram, relay)
            .await
            .expect("the box's lookup reaches the listener");

        let mut buf = vec![0u8; super::MAX_DATAGRAM];
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), standin.recv_from(&mut buf))
            .await
            .expect("the gateway is asked")
            .expect("the forwarded datagram arrives");
        assert_eq!(&buf[..len], &datagram[..], "the datagram is verbatim");
        let forwarded = Message::from_vec(&buf[..len]).expect("the forwarded query parses");
        assert_eq!(forwarded.metadata.id, query.metadata.id);

        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.metadata = Metadata::response_from_request(&query.metadata);
        reply.metadata.response_code = ResponseCode::NoError;
        let reply_bytes = reply.to_vec().expect("the reply encodes");
        standin
            .send_to(&reply_bytes, from)
            .await
            .expect("the gateway answers");
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), box_socket.recv_from(&mut buf))
            .await
            .expect("the box is answered")
            .expect("the relayed reply arrives");
        assert_eq!(&buf[..len], &reply_bytes[..], "the reply is verbatim");

        served.abort();
    }

    async fn loopback_socket(what: &str) -> UdpSocket {
        UdpSocket::bind(std::net::SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.into(),
            0,
        ))
        .await
        .unwrap_or_else(|e| panic!("{what} binds a loopback port: {e}"))
    }

    #[tokio::test]
    async fn forged_reply_from_a_non_gateway_is_dropped() {
        let standin = loopback_socket("a stand-in gateway").await;
        let gateway = standin.local_addr().expect("the stand-in names its port");
        let listener = loopback_socket("the test listener").await;
        let relay = listener.local_addr().expect("the listener names its port");
        let served = crate::traced::spawn(super::serve(listener.into(), gateway));

        let query = query_of(&[("host.min.internal.".to_string(), RecordType::A)]);
        let datagram = query.to_vec().expect("the query encodes");
        let box_socket = loopback_socket("a stand-in box").await;
        box_socket
            .send_to(&datagram, relay)
            .await
            .expect("the box's lookup reaches the listener");
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let (_, from) = tokio::time::timeout(Duration::from_secs(5), standin.recv_from(&mut buf))
            .await
            .expect("the gateway is asked")
            .expect("the forwarded datagram arrives");

        let mut forged = Message::response(query.metadata.id, query.metadata.op_code);
        forged.metadata = Metadata::response_from_request(&query.metadata);
        forged.metadata.response_code = ResponseCode::ServFail;
        let forged_bytes = forged.to_vec().expect("the forged reply encodes");
        let forger = loopback_socket("a forger").await;
        forger
            .send_to(&forged_bytes, from)
            .await
            .expect("the forger's datagram is sent");

        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.metadata = Metadata::response_from_request(&query.metadata);
        reply.metadata.response_code = ResponseCode::NoError;
        let reply_bytes = reply.to_vec().expect("the reply encodes");
        standin
            .send_to(&reply_bytes, from)
            .await
            .expect("the gateway answers");
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), box_socket.recv_from(&mut buf))
            .await
            .expect("the box is answered")
            .expect("the relayed reply arrives");
        assert_eq!(
            &buf[..len],
            &reply_bytes[..],
            "the box reads the gateway's reply, never the forger's"
        );
        served.abort();
    }

    #[tokio::test]
    async fn forwards_in_flight_are_bounded() {
        let standin = loopback_socket("a stand-in gateway").await;
        let gateway = standin.local_addr().expect("the stand-in names its port");
        let listener = loopback_socket("the test listener").await;
        let relay = listener.local_addr().expect("the listener names its port");
        let served = crate::traced::spawn(super::serve_bounded(listener.into(), gateway, 1));

        let box_socket = loopback_socket("a stand-in box").await;
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let first = query_of(&[("one.min.internal.".to_string(), RecordType::A)])
            .to_vec()
            .expect("the query encodes");
        box_socket
            .send_to(&first, relay)
            .await
            .expect("the first lookup is sent");
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), standin.recv_from(&mut buf))
            .await
            .expect("the first lookup is forwarded")
            .expect("the forwarded datagram arrives");
        assert_eq!(
            &buf[..len],
            &first[..],
            "the first lookup is forwarded verbatim"
        );

        let second = query_of(&[("two.min.internal.".to_string(), RecordType::A)])
            .to_vec()
            .expect("the query encodes");
        box_socket
            .send_to(&second, relay)
            .await
            .expect("the second lookup is sent");
        let forwarded =
            tokio::time::timeout(Duration::from_millis(250), standin.recv_from(&mut buf)).await;
        assert!(
            forwarded.is_err(),
            "a lookup past the bound is dropped, not forwarded: {forwarded:?}"
        );
        served.abort();
    }

    #[tokio::test]
    async fn non_dns_payload_is_dropped() {
        let listener = UdpSocket::bind(std::net::SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.into(),
            0,
        ))
        .await
        .expect("the test listener binds a loopback port");
        let relay = listener.local_addr().expect("the listener names its port");
        let gateway = gateway();
        let served = crate::traced::spawn(super::serve(listener.into(), gateway));

        let box_socket = UdpSocket::bind(std::net::SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.into(),
            0,
        ))
        .await
        .expect("a stand-in box binds a loopback port");
        let payload = b"not a dns query at all".to_vec();
        box_socket
            .send_to(&payload, relay)
            .await
            .expect("the payload reaches the listener");

        // Any `Some` is a reply that should not have come.
        let mut buf = vec![0u8; super::MAX_DATAGRAM];
        let received = tokio::time::timeout(
            Duration::from_millis(250),
            Box::pin(async {
                loop {
                    match box_socket.recv_from(&mut buf).await {
                        Ok((len, _)) if len > 0 => return Some(len),
                        Ok(_) => continue,
                        Err(_) => return None,
                    }
                }
            }),
        )
        .await;
        assert!(
            matches!(received, Err(_) | Ok(None)),
            "the listener never answers a non-DNS payload: {received:?}"
        );
        served.abort();
    }

    #[test]
    fn zone_match_is_the_switchs_own() {
        let query = query_of(&[
            ("host.min.internal.".to_string(), RecordType::A),
            ("apex.min.internal.".to_string(), RecordType::A),
        ]);
        assert_decision(
            &query,
            Decision::Forward,
            "in-zone A names below the apex forward",
        );
        let cased = query_of(&[("host.MIN.internal.".to_string(), RecordType::A)]);
        assert_decision(
            &cased,
            Decision::OutOfZone,
            "a zone suffix not in the exact lowercase form is NXDOMAIN",
        );
    }

    #[test]
    fn questionless_and_non_query_opcodes_are_not_forwarded() {
        assert_decision(
            &query_of(&[]),
            Decision::Answer(ResponseCode::Refused),
            "a query with no question is refused, not forwarded",
        );
        let mut update = query_of(&[("host.min.internal.".to_string(), RecordType::A)]);
        update.metadata.op_code = OpCode::Update;
        assert_decision(
            &update,
            Decision::Answer(ResponseCode::NotImp),
            "an UPDATE naming an in-zone A is answered NOTIMP, not forwarded",
        );
        let parsed = parse(&update.to_vec().expect("the update encodes"))
            .expect("an UPDATE is a query-type message and parses");
        assert_decision(
            &parsed,
            Decision::Answer(ResponseCode::NotImp),
            "the parsed UPDATE is answered NOTIMP, not forwarded",
        );
    }

    #[test]
    fn oversized_datagram_is_dropped_by_parse() {
        assert!(parse(&[0u8; MAX_DATAGRAM + 1]).is_none());
    }
}
