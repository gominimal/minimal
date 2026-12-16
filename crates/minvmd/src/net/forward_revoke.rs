//! Host-side revocation of a box's published forwards when the box ends: the per-connection
//! tracking, the reset frames, and the switch exchanges (expose, unexpose and frame injection).
//!
//! An established connection's switch-side endpoint would wait out its TCP timeouts against a box
//! that is gone, so after the unexpose the gate also resets the connections it tracked
//! ([`ForwardedFlows`], [`reset_frames`], [`inject`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use boxes::core::egress::{IPPROTO_TCP, IPPROTO_UDP, TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

const ETH_HDR: usize = 14;

const ETHERTYPE_IPV4: u16 = 0x0800;

const ETHERTYPE_ARP: u16 = 0x0806;

const ARP_REQUEST: u16 = 1;

const ARP_REPLY: u16 = 2;

/// How long one frame connection has to answer the probe. gVisor's stack answers an ARP request
/// for its own address at once, so a silent connection lost the probe to the hijack
/// ([`dial_frames`]).
const PROBE_WINDOW: Duration = Duration::from_millis(250);

/// How long the gate waits between writing the upgrade and the probe on the first dial. Each later
/// dial waits one step longer.
const UPGRADE_SETTLE: Duration = Duration::from_millis(10);

/// The bound on one switch exchange made at box end. A switch that accepts the connection and then
/// stalls must not hold the revocation of the next withdrawn box.
pub(crate) const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

/// How many forwarded connections the gate tracks across every box. At the bound the entry seen
/// longest ago is evicted, which only leaves that connection to its TCP timeouts at box end.
const FORWARDED_FLOWS_TRACKED: usize = 4096;

/// The cap in bytes on one switch answer. gvproxy's answers are a status line and a short body.
const MAX_ANSWER: usize = 64 * 1024;

/// How long the gate listens for a challenge ACK (RFC 5961) after writing the resets. gVisor's
/// stack answers an in-window reset at the wrong sequence number at once.
pub(crate) const CHALLENGE_WINDOW: Duration = Duration::from_millis(500);

/// The body gvproxy answers an unexpose with, as an HTTP 500, when no forward is bound at the
/// listener (`PortsForwarder::Unexpose`).
const NOT_BOUND_BODY: &str = "proxy not found";

/// The body gvproxy answers an expose with, as an HTTP 500, when a forward is already bound at the
/// listener (`PortsForwarder::Expose`). The gate gives a publish it holds back the same answer
/// ([`held_answer`]).
const ALREADY_BOUND_BODY: &str = "proxy already running";

/// The answer gvproxy gives an expose of a listener it already holds, as the daemon's client reads
/// it.
pub(crate) fn held_answer() -> Vec<u8> {
    format!(
        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\r\n{ALREADY_BOUND_BODY}\n",
        ALREADY_BOUND_BODY.len() + 1
    )
    .into_bytes()
}

/// The answer gvproxy gives an expose it bound. The gate gives it for a publish of a forward its own
/// expose already bound for the box ([`expose`]).
pub(crate) fn bound_answer() -> &'static [u8] {
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
}

/// One forwarded TCP connection, keyed from the box's side: the box's address and port, then the
/// peer's. The peer is the switch's own stack, which dials the box for the host-side listener.
pub(crate) type FlowKey = ([u8; 4], u16, [u8; 4], u16);

/// What a reset for a tracked connection is built from: both hardware addresses and two readings of
/// the sequence number the switch expects next from the box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowTail {
    box_mac: [u8; 6],
    peer_mac: [u8; 6],
    /// The acknowledgement number the switch last sent toward the box.
    peer_ack: Option<u32>,
    /// The sequence number just past the box's last segment.
    box_next: Option<u32>,
    seen: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TcpSegment {
    pub(crate) dst_mac: [u8; 6],
    pub(crate) src_mac: [u8; 6],
    pub(crate) src: [u8; 4],
    pub(crate) dst: [u8; 4],
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) flags: u8,
    /// Payload bytes plus one each for SYN and FIN.
    pub(crate) advance: u32,
}

/// `None` for anything but a whole Ethernet II + IPv4 + TCP frame. A hostile frame yields `None`,
/// never an out-of-bounds read.
pub(crate) fn parse_tcp_segment(frame: &[u8]) -> Option<TcpSegment> {
    let eth = frame.get(..ETH_HDR)?;
    if u16::from_be_bytes([*eth.get(12)?, *eth.get(13)?]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = frame.get(ETH_HDR..)?;
    let ihl = usize::from(*ip.first()? & 0x0f) * 4;
    if ihl < 20 || *ip.get(9)? != IPPROTO_TCP {
        return None;
    }
    // A fragment carries no whole TCP header to read.
    let fragment = u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]);
    if fragment & 0x3fff != 0 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([*ip.get(2)?, *ip.get(3)?]));
    let tcp = ip.get(ihl..total.min(ip.len()))?;
    let data_offset = usize::from(*tcp.get(12)? >> 4) * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return None;
    }
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_be_bytes(tcp.get(at..at + 4)?.try_into().ok()?))
    };
    let flags = *tcp.get(13)?;
    let payload = u32::try_from(tcp.len() - data_offset).ok()?;
    let advance = payload + u32::from(flags & TCP_SYN != 0) + u32::from(flags & TCP_FIN != 0);
    Some(TcpSegment {
        dst_mac: eth.get(0..6)?.try_into().ok()?,
        src_mac: eth.get(6..12)?.try_into().ok()?,
        src: ip.get(12..16)?.try_into().ok()?,
        dst: ip.get(16..20)?.try_into().ok()?,
        src_port: u16::from_be_bytes([*tcp.first()?, *tcp.get(1)?]),
        dst_port: u16::from_be_bytes([*tcp.get(2)?, *tcp.get(3)?]),
        seq: word(4)?,
        ack: word(8)?,
        flags,
        advance,
    })
}

/// The forwarded connections the gate has seen. An entry is opened only by a frame delivered toward
/// a box at a port one of its applied publishes dials, so only connections through a published
/// forward are tracked. The box's own frames update an entry and never open one. A reset either way
/// closes it.
#[derive(Debug, Default)]
pub(crate) struct ForwardedFlows {
    flows: Mutex<BTreeMap<FlowKey, FlowTail>>,
}

impl ForwardedFlows {
    pub(crate) fn observe_toward_box(&self, segment: &TcpSegment, now: Instant) {
        let key = (segment.dst, segment.dst_port, segment.src, segment.src_port);
        let mut flows = self.lock();
        if segment.flags & TCP_RST != 0 {
            flows.remove(&key);
            return;
        }
        if !flows.contains_key(&key) && flows.len() >= FORWARDED_FLOWS_TRACKED {
            let oldest = flows
                .iter()
                .min_by_key(|(_, tail)| tail.seen)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                flows.remove(&oldest);
            }
        }
        let tail = flows.entry(key).or_insert(FlowTail {
            box_mac: segment.dst_mac,
            peer_mac: segment.src_mac,
            peer_ack: None,
            box_next: None,
            seen: now,
        });
        tail.box_mac = segment.dst_mac;
        tail.peer_mac = segment.src_mac;
        if segment.flags & TCP_ACK != 0 {
            tail.peer_ack = Some(segment.ack);
        }
        tail.seen = now;
    }

    pub(crate) fn observe_from_box(&self, segment: &TcpSegment, now: Instant) {
        let key = (segment.src, segment.src_port, segment.dst, segment.dst_port);
        let mut flows = self.lock();
        if segment.flags & TCP_RST != 0 {
            flows.remove(&key);
            return;
        }
        if let Some(tail) = flows.get_mut(&key) {
            tail.box_next = Some(segment.seq.wrapping_add(segment.advance));
            tail.seen = now;
        }
    }

    pub(crate) fn take_at(&self, addr: [u8; 4]) -> Vec<(FlowKey, FlowTail)> {
        let mut flows = self.lock();
        let taken: Vec<FlowKey> = flows
            .keys()
            .filter(|(box_addr, _, _, _)| *box_addr == addr)
            .copied()
            .collect();
        taken
            .into_iter()
            .filter_map(|key| flows.remove(&key).map(|tail| (key, tail)))
            .collect()
    }

    #[cfg_attr(not(minvmd_libkrun), allow(dead_code))]
    pub(crate) fn take_at_port(&self, addr: [u8; 4], port: u16) -> Vec<(FlowKey, FlowTail)> {
        let mut flows = self.lock();
        let taken: Vec<FlowKey> = flows
            .keys()
            .filter(|(box_addr, box_port, _, _)| *box_addr == addr && *box_port == port)
            .copied()
            .collect();
        taken
            .into_iter()
            .filter_map(|key| flows.remove(&key).map(|tail| (key, tail)))
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<FlowKey, FlowTail>> {
        self.flows
            .lock()
            .expect("the forwarded-flow table's lock is held only across one update")
    }
}

/// The resets that end one tracked connection. The switch accepts a reset only at the exact
/// sequence number it expects next, so one goes out at each reading the gate holds: past the box's
/// last segment, and the switch's last acknowledgement. A stale reading is ignored by the switch or
/// answered with an ACK toward an address no box holds any more, so nothing is reset that should not
/// be.
pub(crate) fn reset_frames(key: &FlowKey, tail: &FlowTail) -> Vec<Vec<u8>> {
    let mut seqs: Vec<u32> = tail.box_next.into_iter().chain(tail.peer_ack).collect();
    seqs.dedup();
    seqs.into_iter()
        .map(|seq| rst_frame(key, tail, seq))
        .collect()
}

/// The reset that answers a challenge ACK, when `frame` is one. gVisor follows RFC 5961: a reset
/// inside the receive window but not at the exact next sequence number draws an ACK carrying that
/// number. One answer per connection keeps a peer that keeps acknowledging from turning the gate into
/// a reset loop.
pub(crate) fn challenge_reset(
    frame: &[u8],
    flows: &[(FlowKey, FlowTail)],
    answered: &mut BTreeSet<FlowKey>,
) -> Option<Vec<u8>> {
    let segment = parse_tcp_segment(frame)?;
    if segment.flags & TCP_ACK == 0 || segment.flags & (TCP_RST | TCP_SYN) != 0 {
        return None;
    }
    let key = (segment.dst, segment.dst_port, segment.src, segment.src_port);
    let (_, tail) = flows.iter().find(|(tracked, _)| *tracked == key)?;
    if !answered.insert(key) {
        return None;
    }
    let tail = FlowTail {
        box_mac: segment.dst_mac,
        peer_mac: segment.src_mac,
        ..*tail
    };
    Some(rst_frame(&key, &tail, segment.ack))
}

fn rst_frame(key: &FlowKey, tail: &FlowTail, seq: u32) -> Vec<u8> {
    let (box_addr, box_port, peer_addr, peer_port) = *key;
    let mut ip = Vec::with_capacity(40);
    ip.push(0x45); // IPv4, IHL 5
    ip.push(0x00);
    ip.extend_from_slice(&40u16.to_be_bytes()); // total length
    ip.extend_from_slice(&0u16.to_be_bytes()); // identification
    ip.extend_from_slice(&0x4000u16.to_be_bytes()); // don't fragment
    ip.push(64); // TTL
    ip.push(IPPROTO_TCP);
    ip.extend_from_slice(&0u16.to_be_bytes()); // header checksum, below
    ip.extend_from_slice(&box_addr);
    ip.extend_from_slice(&peer_addr);
    let ip_sum = checksum(&ip, 0).to_be_bytes();
    if let Some(slot) = ip.get_mut(10..12) {
        slot.copy_from_slice(&ip_sum);
    }

    let mut tcp = Vec::with_capacity(20);
    tcp.extend_from_slice(&box_port.to_be_bytes());
    tcp.extend_from_slice(&peer_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&0u32.to_be_bytes()); // acknowledgement: none
    tcp.push(0x50); // data offset: 5 words
    tcp.push(TCP_RST);
    tcp.extend_from_slice(&0u16.to_be_bytes()); // window
    tcp.extend_from_slice(&0u16.to_be_bytes()); // checksum, below
    tcp.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
    let pseudo = pseudo_header_sum(box_addr, peer_addr, 20);
    let tcp_sum = checksum(&tcp, pseudo).to_be_bytes();
    if let Some(slot) = tcp.get_mut(16..18) {
        slot.copy_from_slice(&tcp_sum);
    }

    let mut frame = Vec::with_capacity(ETH_HDR + 40);
    frame.extend_from_slice(&tail.peer_mac);
    frame.extend_from_slice(&tail.box_mac);
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&tcp);
    frame
}

fn pseudo_header_sum(src: [u8; 4], dst: [u8; 4], tcp_len: u16) -> u32 {
    let words = |addr: [u8; 4]| {
        u32::from(u16::from_be_bytes([addr[0], addr[1]]))
            + u32::from(u16::from_be_bytes([addr[2], addr[3]]))
    };
    words(src) + words(dst) + u32::from(IPPROTO_TCP) + u32::from(tcp_len)
}

fn checksum(bytes: &[u8], initial: u32) -> u16 {
    let mut sum = bytes
        .chunks(2)
        .map(|pair| match pair {
            [high, low] => u32::from(u16::from_be_bytes([*high, *low])),
            [high] => u32::from(u16::from_be_bytes([*high, 0])),
            _ => 0,
        })
        .fold(initial, u32::wrapping_add);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).expect("the fold leaves at most sixteen bits")
}

pub(crate) fn protocol_name(proto: u8) -> Option<&'static str> {
    match proto {
        IPPROTO_TCP => Some("tcp"),
        IPPROTO_UDP => Some("udp"),
        _ => None,
    }
}

/// The switch keys a forward by this string, so it must be spelled as the daemon's client spells
/// its expose.
pub(crate) fn listener_local(addr: [u8; 4], port: u16) -> String {
    format!("{}:{port}", Ipv4Addr::from(addr))
}

#[derive(serde::Serialize)]
struct UnexposeBody<'a> {
    local: &'a str,
    protocol: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unexposed {
    Unbound,
    /// The switch held no forward at the listener, so the goal state holds and a retry counts it as
    /// done.
    NotBound,
}

pub(crate) async fn unexpose(
    switch_sock: &Path,
    local: &str,
    protocol: &str,
    bound: Duration,
) -> io::Result<Unexposed> {
    let body =
        serde_json_lenient::to_vec(&UnexposeBody { local, protocol }).map_err(io::Error::other)?;
    let (status, body) = post_forwarder(switch_sock, "unexpose", &body, bound).await?;
    let body = String::from_utf8_lossy(&body);
    if (200..300).contains(&status) {
        Ok(Unexposed::Unbound)
    } else if status == 500 && body.trim() == NOT_BOUND_BODY {
        Ok(Unexposed::NotBound)
    } else {
        Err(io::Error::other(format!(
            "the switch answered the unexpose with HTTP {status}: {:?}",
            body.trim()
        )))
    }
}

#[derive(serde::Serialize)]
struct ExposeBody<'a> {
    local: &'a str,
    remote: &'a str,
    protocol: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Exposed {
    Bound,
    /// The switch already held a forward at the listener, so the goal state holds and a retry counts
    /// it as done.
    AlreadyBound,
}

/// A switch that refused bound nothing, but a switch whose answer never arrived may have bound the
/// listener all the same.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ExposeError {
    #[error("the switch answered the expose with HTTP {status}: {body:?}")]
    Refused { status: u16, body: String },
    /// The switch may have bound the listener before the answer was lost.
    #[error("the expose went unanswered: {0}")]
    Unanswered(#[from] io::Error),
    #[error("the forward names a protocol the switch has no spelling for")]
    Unspellable,
}

pub(crate) async fn expose(
    switch_sock: &Path,
    local: &str,
    remote: &str,
    protocol: &str,
    bound: Duration,
) -> Result<Exposed, ExposeError> {
    let body = serde_json_lenient::to_vec(&ExposeBody {
        local,
        remote,
        protocol,
    })
    .map_err(io::Error::other)?;
    let (status, body) = post_forwarder(switch_sock, "expose", &body, bound).await?;
    let body = String::from_utf8_lossy(&body);
    if (200..300).contains(&status) {
        Ok(Exposed::Bound)
    } else if status == 500 && body.trim() == ALREADY_BOUND_BODY {
        Ok(Exposed::AlreadyBound)
    } else {
        Err(ExposeError::Refused {
            status,
            body: body.trim().to_owned(),
        })
    }
}

async fn post_forwarder(
    switch_sock: &Path,
    verb: &str,
    body: &[u8],
    bound: Duration,
) -> io::Result<(u16, Vec<u8>)> {
    let mut request = format!(
        "POST /services/forwarder/{verb} HTTP/1.1\r\nHost: localhost\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    tokio::time::timeout(bound, async {
        let mut switch = UnixStream::connect(switch_sock).await?;
        switch.write_all(&request).await?;
        read_answer(&mut switch).await
    })
    .await
    .map_err(|_elapsed| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("the switch did not answer an {verb} within {bound:?}"),
        )
    })?
}

async fn read_answer(switch: &mut UnixStream) -> io::Result<(u16, Vec<u8>)> {
    let mut answer = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    let head_end = loop {
        if let Some(at) = answer.windows(4).position(|window| window == b"\r\n\r\n") {
            break Some(at + 4);
        }
        if answer.len() >= MAX_ANSWER {
            return Err(io::Error::other(
                "the switch's answer exceeded the size cap before its head ended",
            ));
        }
        let n = switch.read(&mut chunk).await?;
        if n == 0 {
            break None;
        }
        answer.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let line = answer
        .split(|&byte| byte == b'\r' || byte == b'\n')
        .next()
        .unwrap_or_default();
    let status = std::str::from_utf8(line)
        .ok()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::other(format!(
                "malformed switch status line: {:?}",
                String::from_utf8_lossy(line)
            ))
        })?;
    let Some(head_end) = head_end else {
        return Ok((status, Vec::new()));
    };
    let length = content_length(answer.get(..head_end).unwrap_or_default())
        .unwrap_or(0)
        .min(MAX_ANSWER);
    let body_end = head_end + length;
    while answer.len() < body_end {
        let n = switch.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        answer.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    let body = answer
        .get(head_end..body_end.min(answer.len()))
        .unwrap_or_default()
        .to_vec();
    Ok((status, body))
}

fn content_length(head: &[u8]) -> Option<usize> {
    std::str::from_utf8(head).ok()?.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

fn frame_onto(stream: &mut Vec<u8>, frames: &[Vec<u8>]) -> io::Result<()> {
    for frame in frames {
        let len = u16::try_from(frame.len()).map_err(io::Error::other)?;
        stream.extend_from_slice(&len.to_le_bytes());
        stream.extend_from_slice(frame);
    }
    Ok(())
}

fn take_frame(buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    let len = usize::from(u16::from_le_bytes([*buf.first()?, *buf.get(1)?]));
    let frame = buf.get(2..2 + len)?.to_vec();
    buf.drain(..2 + len);
    Some(frame)
}

/// The probe that proves a frame connection reaches the switch: an ARP request from the box's
/// addresses for the switch stack's address. The switch learns the box's hardware address from it,
/// so the answer and any later challenge ACK come back on this connection.
pub(crate) fn arp_probe(key: &FlowKey, tail: &FlowTail) -> Vec<u8> {
    let (box_addr, _, peer_addr, _) = *key;
    let mut frame = Vec::with_capacity(ETH_HDR + 28);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&tail.box_mac);
    frame.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes()); // hardware: Ethernet
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame.extend_from_slice(&[6, 4]); // address lengths
    frame.extend_from_slice(&ARP_REQUEST.to_be_bytes());
    frame.extend_from_slice(&tail.box_mac);
    frame.extend_from_slice(&box_addr);
    frame.extend_from_slice(&[0; 6]);
    frame.extend_from_slice(&peer_addr);
    frame
}

pub(crate) fn is_probe_answer(frame: &[u8], key: &FlowKey, tail: &FlowTail) -> bool {
    let (_, _, peer_addr, _) = *key;
    frame.get(12..14) == Some(&ETHERTYPE_ARP.to_be_bytes()[..])
        && frame.get(ETH_HDR + 6..ETH_HDR + 8) == Some(&ARP_REPLY.to_be_bytes()[..])
        && frame.get(ETH_HDR + 14..ETH_HDR + 18) == Some(&peer_addr[..])
        && frame.get(ETH_HDR + 18..ETH_HDR + 24) == Some(&tail.box_mac[..])
}

/// Dials the switch until a frame connection answers the probe for `probe_flow`, and returns it with
/// whatever it read past the answer. gvproxy upgrades a connection by hijacking it out of its HTTP
/// server and writes nothing back, and the bytes the server read ahead of the hijack are dropped
/// with its buffer. So the gate writes the upgrade alone, waits, writes the probe, and takes an
/// answer within [`PROBE_WINDOW`] as proof that its frames now reach the switch whole. A silent
/// connection is dropped for a fresh one that waits longer before its probe.
async fn dial_frames(
    switch_sock: &Path,
    connect_request: &[u8],
    probe_flow: &(FlowKey, FlowTail),
) -> io::Result<(UnixStream, Vec<u8>)> {
    let (key, tail) = probe_flow;
    let mut probe = Vec::new();
    frame_onto(&mut probe, &[arp_probe(key, tail)])?;
    let mut settle = UPGRADE_SETTLE;
    loop {
        let mut switch = UnixStream::connect(switch_sock).await?;
        switch.write_all(connect_request).await?;
        tokio::time::sleep(settle).await;
        switch.write_all(&probe).await?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 2048];
        let window_end = tokio::time::Instant::now() + PROBE_WINDOW;
        while let Ok(read) = tokio::time::timeout_at(window_end, switch.read(&mut chunk)).await {
            let n = read?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
            while let Some(frame) = take_frame(&mut buf) {
                if is_probe_answer(&frame, key, tail) {
                    return Ok((switch, buf));
                }
            }
        }
        settle += UPGRADE_SETTLE;
    }
}

/// Ends the tracked connections `flows` over a frame connection of the gate's own. It waits for the
/// switch to answer a probe ([`dial_frames`]), writes each connection's resets, then for
/// `challenge_window` answers each challenge ACK with one reset ([`challenge_reset`]) and closes its
/// side. Returns how many challenge ACKs it answered.
pub(crate) async fn inject(
    switch_sock: &Path,
    connect_request: &[u8],
    flows: &[(FlowKey, FlowTail)],
    bound: Duration,
    challenge_window: Duration,
) -> io::Result<usize> {
    let Some(probe_flow) = flows.first() else {
        return Ok(0);
    };
    let resets: Vec<Vec<u8>> = flows
        .iter()
        .flat_map(|(key, tail)| reset_frames(key, tail))
        .collect();
    let mut stream = Vec::new();
    frame_onto(&mut stream, &resets)?;
    tokio::time::timeout(bound, async {
        let (mut switch, mut buf) = dial_frames(switch_sock, connect_request, probe_flow).await?;
        switch.write_all(&stream).await?;
        let mut answered = BTreeSet::new();
        let mut chunk = [0u8; 2048];
        let window_end = tokio::time::Instant::now() + challenge_window;
        while answered.len() < flows.len() {
            let Ok(read) = tokio::time::timeout_at(window_end, switch.read(&mut chunk)).await
            else {
                break;
            };
            let n = read?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
            while let Some(frame) = take_frame(&mut buf) {
                if let Some(reset) = challenge_reset(&frame, flows, &mut answered) {
                    let mut framed = Vec::new();
                    frame_onto(&mut framed, &[reset])?;
                    switch.write_all(&framed).await?;
                }
            }
        }
        switch.shutdown().await?;
        Ok(answered.len())
    })
    .await
    .map_err(|_elapsed| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("the switch did not answer the probe or take the resets within {bound:?}"),
        )
    })?
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tracing::Instrument as _;

    const BOX: [u8; 4] = [100, 64, 0, 9];
    const PEER: [u8; 4] = [100, 64, 0, 1];
    const BOX_MAC: [u8; 6] = [0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xee];
    const PEER_MAC: [u8; 6] = [0x5a, 0x94, 0xef, 0xe4, 0x0c, 0xdd];

    fn arp_answer(request: &[u8]) -> Option<Vec<u8>> {
        let asked = request.get(ETH_HDR..ETH_HDR + 28)?;
        if request.get(12..14)? != ETHERTYPE_ARP.to_be_bytes()
            || asked.get(6..8)? != ARP_REQUEST.to_be_bytes()
        {
            return None;
        }
        let (requester_mac, requester) = (asked.get(8..14)?, asked.get(14..18)?);
        let mut answer = Vec::new();
        answer.extend_from_slice(requester_mac);
        answer.extend_from_slice(&PEER_MAC);
        answer.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        answer.extend_from_slice(asked.get(..6)?);
        answer.extend_from_slice(&ARP_REPLY.to_be_bytes());
        answer.extend_from_slice(&PEER_MAC);
        answer.extend_from_slice(asked.get(24..28)?);
        answer.extend_from_slice(requester_mac);
        answer.extend_from_slice(requester);
        Some(answer)
    }

    pub(crate) async fn answer_the_probe(switch: &mut UnixStream, connect_request: &[u8]) {
        let mut head = vec![0u8; connect_request.len()];
        switch
            .read_exact(&mut head)
            .await
            .expect("reading the upgrade");
        assert_eq!(head, connect_request, "the upgrade comes first, alone");
        let mut len = [0u8; 2];
        switch
            .read_exact(&mut len)
            .await
            .expect("reading the probe's length");
        let mut probe = vec![0u8; usize::from(u16::from_le_bytes(len))];
        switch
            .read_exact(&mut probe)
            .await
            .expect("reading the probe");
        let answer = arp_answer(&probe).expect("the probe is an ARP request");
        let mut framed = Vec::new();
        frame_onto(&mut framed, &[answer]).expect("framing the answer");
        switch
            .write_all(&framed)
            .await
            .expect("answering the probe");
    }

    /// Stands in for gvproxy's switch socket: the hijack drops the upgrade and whatever arrived
    /// behind it, so only bytes read afterwards reach the switch. ARP requests are answered and each
    /// reset is sent on `resets`.
    async fn hijacking_switch(
        listener: tokio::net::UnixListener,
        resets: tokio::sync::mpsc::UnboundedSender<TcpSegment>,
    ) {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let resets = resets.clone();
            let serve = async move {
                let mut chunk = [0u8; 4096];
                let mut head = Vec::new();
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match conn.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let mut buf = Vec::new();
                while let Ok(n) = conn.read(&mut chunk).await {
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(frame) = take_frame(&mut buf) {
                        if let Some(answer) = arp_answer(&frame) {
                            let mut framed = Vec::new();
                            frame_onto(&mut framed, &[answer]).expect("framing the answer");
                            if conn.write_all(&framed).await.is_err() {
                                return;
                            }
                        } else if let Some(segment) = parse_tcp_segment(&frame)
                            && segment.flags & TCP_RST != 0
                        {
                            let _ = resets.send(segment);
                        }
                    }
                }
            };
            tokio::spawn(serve.in_current_span());
        }
    }

    fn segment(
        (src_mac, src, src_port): ([u8; 6], [u8; 4], u16),
        (dst_mac, dst, dst_port): ([u8; 6], [u8; 4], u16),
        (seq, ack, flags): (u32, u32, u8),
        payload: usize,
    ) -> Vec<u8> {
        let total = u16::try_from(40 + payload).unwrap();
        let mut f = Vec::new();
        f.extend_from_slice(&dst_mac);
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let [total_high, total_low] = total.to_be_bytes();
        f.extend_from_slice(&[
            0x45,
            0,
            total_high,
            total_low,
            0,
            0,
            0x40,
            0,
            64,
            IPPROTO_TCP,
            0,
            0,
        ]);
        f.extend_from_slice(&src);
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src_port.to_be_bytes());
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&seq.to_be_bytes());
        f.extend_from_slice(&ack.to_be_bytes());
        f.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        f.extend(std::iter::repeat_n(0xab, payload));
        f
    }

    fn toward_box(seq: u32, ack: u32, flags: u8, payload: usize) -> TcpSegment {
        parse_tcp_segment(&segment(
            (PEER_MAC, PEER, 40000),
            (BOX_MAC, BOX, 8080),
            (seq, ack, flags),
            payload,
        ))
        .expect("a well-formed segment parses")
    }

    fn from_box(seq: u32, ack: u32, flags: u8, payload: usize) -> TcpSegment {
        parse_tcp_segment(&segment(
            (BOX_MAC, BOX, 8080),
            (PEER_MAC, PEER, 40000),
            (seq, ack, flags),
            payload,
        ))
        .expect("a well-formed segment parses")
    }

    #[test]
    fn a_segment_parses_its_addressing_and_sequence_state() {
        let parsed = from_box(1000, 7, TCP_ACK | TCP_FIN, 5);
        assert_eq!(parsed.src, BOX);
        assert_eq!(parsed.dst, PEER);
        assert_eq!((parsed.src_port, parsed.dst_port), (8080, 40000));
        assert_eq!((parsed.seq, parsed.ack), (1000, 7));
        assert_eq!(parsed.advance, 6, "five payload bytes and the FIN");
        assert_eq!((parsed.src_mac, parsed.dst_mac), (BOX_MAC, PEER_MAC));
    }

    #[test]
    fn short_and_non_tcp_frames_do_not_parse() {
        let frame = segment(
            (BOX_MAC, BOX, 8080),
            (PEER_MAC, PEER, 40000),
            (1, 1, TCP_ACK),
            0,
        );
        assert!(parse_tcp_segment(&frame[..30]).is_none());
        let mut udp = frame.clone();
        udp[ETH_HDR + 9] = IPPROTO_UDP;
        assert!(parse_tcp_segment(&udp).is_none());
        let mut fragment = frame;
        fragment[ETH_HDR + 7] = 8;
        assert!(parse_tcp_segment(&fragment).is_none());
    }

    #[test]
    fn a_tracked_connection_is_reset_at_the_sequence_the_switch_expects() {
        let flows = ForwardedFlows::default();
        let now = Instant::now();
        flows.observe_from_box(&from_box(500, 1, TCP_ACK, 10), now);
        assert!(flows.take_at(BOX).is_empty());
        flows.observe_toward_box(&toward_box(1, 0, TCP_SYN, 0), now);
        flows.observe_from_box(&from_box(500, 2, TCP_SYN | TCP_ACK, 0), now);
        flows.observe_toward_box(&toward_box(2, 501, TCP_ACK, 3), now);
        flows.observe_from_box(&from_box(501, 5, TCP_ACK, 100), now);

        let taken = flows.take_at(BOX);
        assert_eq!(taken.len(), 1);
        assert!(
            flows.take_at(BOX).is_empty(),
            "the box's end takes them all"
        );
        let (key, tail) = taken.first().unwrap();
        assert_eq!(*key, (BOX, 8080, PEER, 40000));

        let resets = reset_frames(key, tail);
        assert_eq!(resets.len(), 2, "one per distinct reading: 601 and 501");
        let parsed: Vec<TcpSegment> = resets
            .iter()
            .map(|frame| parse_tcp_segment(frame).expect("a reset parses"))
            .collect();
        assert_eq!(
            parsed.iter().map(|reset| reset.seq).collect::<Vec<_>>(),
            [601, 501]
        );
        for (frame, reset) in resets.iter().zip(&parsed) {
            assert_eq!(reset.flags, TCP_RST);
            assert_eq!((reset.src, reset.src_port), (BOX, 8080));
            assert_eq!((reset.dst, reset.dst_port), (PEER, 40000));
            assert_eq!((reset.src_mac, reset.dst_mac), (BOX_MAC, PEER_MAC));
            let ip = &frame[ETH_HDR..ETH_HDR + 20];
            assert_eq!(checksum(ip, 0), 0, "the IPv4 header checksum verifies");
            let tcp = &frame[ETH_HDR + 20..];
            assert_eq!(
                checksum(tcp, pseudo_header_sum(BOX, PEER, 20)),
                0,
                "the TCP checksum verifies"
            );
        }
    }

    #[test]
    fn a_reset_either_way_ends_the_tracking() {
        let flows = ForwardedFlows::default();
        let now = Instant::now();
        flows.observe_toward_box(&toward_box(1, 0, TCP_SYN, 0), now);
        flows.observe_toward_box(&toward_box(2, 0, TCP_RST, 0), now);
        assert!(flows.take_at(BOX).is_empty());
        flows.observe_toward_box(&toward_box(1, 0, TCP_SYN, 0), now);
        flows.observe_from_box(&from_box(9, 0, TCP_RST, 0), now);
        assert!(flows.take_at(BOX).is_empty());
    }

    #[test]
    fn the_table_is_bounded_and_evicts_the_oldest() {
        let flows = ForwardedFlows::default();
        let start = Instant::now();
        let peer_ports = (0..=u16::try_from(FORWARDED_FLOWS_TRACKED).unwrap()).map(|n| n + 1000);
        for (offset, port) in peer_ports.enumerate() {
            let mut seg = toward_box(1, 0, TCP_SYN, 0);
            seg.src_port = port;
            flows.observe_toward_box(
                &seg,
                start + Duration::from_millis(u64::try_from(offset).unwrap()),
            );
        }
        let taken = flows.take_at(BOX);
        assert_eq!(taken.len(), FORWARDED_FLOWS_TRACKED);
        assert!(
            taken.iter().all(|((_, _, _, port), _)| *port != 1000),
            "the connection seen longest ago was the one evicted"
        );
    }

    /// Resets written in the same breath as the upgrade are dropped by the hijack, so the gate holds
    /// them until the switch has answered its probe.
    #[tokio::test]
    async fn the_resets_reach_a_switch_that_drops_what_was_read_before_its_hijack() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        let listener = tokio::net::UnixListener::bind(&sock).expect("binding the stand-in switch");
        let (resets_tx, mut resets_rx) = tokio::sync::mpsc::unbounded_channel();
        let switch = tokio::spawn(hijacking_switch(listener, resets_tx).in_current_span());
        let flows = ForwardedFlows::default();
        let now = Instant::now();
        flows.observe_toward_box(&toward_box(1, 0, TCP_SYN, 0), now);
        flows.observe_from_box(&from_box(500, 2, TCP_SYN | TCP_ACK, 0), now);
        flows.observe_toward_box(&toward_box(2, 501, TCP_ACK, 3), now);
        flows.observe_from_box(&from_box(501, 5, TCP_ACK, 100), now);
        let taken = flows.take_at(BOX);

        let answered = inject(
            &sock,
            b"POST /connect HTTP/1.0\r\nHost: localhost\r\n\r\n",
            &taken,
            Duration::from_secs(5),
            Duration::from_millis(100),
        )
        .await
        .expect("the inject");
        assert_eq!(answered, 0, "no challenge ACK was drawn");

        let mut seqs = Vec::new();
        while seqs.len() < 2 {
            let reset = tokio::time::timeout(Duration::from_secs(5), resets_rx.recv())
                .await
                .expect("the gate's resets reach the switch")
                .expect("the stand-in switch is up");
            assert_eq!((reset.src, reset.src_port), (BOX, 8080));
            assert_eq!((reset.dst, reset.dst_port), (PEER, 40000));
            seqs.push(reset.seq);
        }
        assert_eq!(seqs, [601, 501]);
        switch.abort();
    }

    fn frames_in(mut bytes: Vec<u8>) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        while let Some(frame) = take_frame(&mut bytes) {
            frames.push(frame);
        }
        assert!(bytes.is_empty(), "a partial frame was left over");
        frames
    }

    /// A challenge ACK is answered once with a reset at its number, and an ACK on a connection the
    /// gate is not ending is never answered.
    #[tokio::test]
    async fn a_challenge_ack_is_answered_once_with_a_reset_at_its_number() {
        let dir = tempfile::TempDir::new().expect("a tempdir");
        let sock = dir.path().join("switch.sock");
        let listener = tokio::net::UnixListener::bind(&sock).expect("binding the stand-in switch");
        let flows = ForwardedFlows::default();
        let now = Instant::now();
        flows.observe_toward_box(&toward_box(1, 0, TCP_SYN, 0), now);
        flows.observe_from_box(&from_box(500, 2, TCP_SYN | TCP_ACK, 0), now);
        flows.observe_toward_box(&toward_box(2, 501, TCP_ACK, 3), now);
        flows.observe_from_box(&from_box(501, 5, TCP_ACK, 100), now);
        let taken = flows.take_at(BOX);
        let connect: &'static [u8] = b"POST /connect HTTP/1.1\r\n\r\n";
        let inject_fut = async move {
            inject(
                &sock,
                connect,
                &taken,
                Duration::from_secs(5),
                Duration::from_secs(2),
            )
            .await
        };
        let injecting = tokio::spawn(inject_fut.in_current_span());

        let (mut switch, _) = listener.accept().await.expect("accepting the gate's dial");
        answer_the_probe(&mut switch, connect).await;
        let mut first = vec![0u8; 2 * (2 + ETH_HDR + 40)];
        switch
            .read_exact(&mut first)
            .await
            .expect("reading the first resets");
        let seqs: Vec<u32> = frames_in(first)
            .iter()
            .map(|frame| parse_tcp_segment(frame).expect("a reset parses").seq)
            .collect();
        assert_eq!(seqs, [601, 501]);

        // An ACK on a connection the gate is not ending, then two challenge
        // ACKs on the one it is, carrying the exact number 777.
        let stranger = segment(
            (PEER_MAC, PEER, 40001),
            (BOX_MAC, BOX, 8080),
            (2, 900, TCP_ACK),
            0,
        );
        let challenge = segment(
            (PEER_MAC, PEER, 40000),
            (BOX_MAC, BOX, 8080),
            (2, 777, TCP_ACK),
            0,
        );
        let mut written = Vec::new();
        frame_onto(&mut written, &[stranger, challenge.clone(), challenge])
            .expect("framing the ACKs");
        switch.write_all(&written).await.expect("writing the ACKs");

        let mut rest = Vec::new();
        switch
            .read_to_end(&mut rest)
            .await
            .expect("reading to the gate's close");
        let answers = frames_in(rest);
        assert_eq!(
            answers.len(),
            1,
            "one answer, to the tracked connection only"
        );
        let answer = parse_tcp_segment(answers.first().expect("one answer")).expect("it parses");
        assert_eq!(answer.flags, TCP_RST);
        assert_eq!(
            answer.seq, 777,
            "the reset is at the number the challenge ACK carries"
        );
        assert_eq!((answer.src, answer.src_port), (BOX, 8080));
        assert_eq!((answer.dst, answer.dst_port), (PEER, 40000));
        assert_eq!(
            injecting
                .await
                .expect("the inject task")
                .expect("the inject"),
            1,
            "one challenge answered"
        );
    }

    #[test]
    fn a_listener_is_spelled_as_the_client_spells_it() {
        assert_eq!(listener_local([127, 0, 64, 9], 18096), "127.0.64.9:18096");
        assert_eq!(protocol_name(IPPROTO_TCP), Some("tcp"));
        assert_eq!(protocol_name(IPPROTO_UDP), Some("udp"));
        assert_eq!(protocol_name(1), None);
    }
}
