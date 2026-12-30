//! Parsing of a refused frame, the TCP reset that answers it, and the rate-limited audit line.
//!
//! Everything here is bytes and arithmetic on an arriving frame. The module does no I/O, so the
//! caller writes the reply and the log line.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const ETH_HDR: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

/// FIN: the sender is done, one sequence number of weight.
pub const TCP_FIN: u8 = 0x01;
/// SYN: a connection's first packet, one sequence number of weight.
pub const TCP_SYN: u8 = 0x02;
/// RST: the reset itself.
pub const TCP_RST: u8 = 0x04;
/// ACK: an acknowledgement rides along.
pub const TCP_ACK: u8 = 0x10;

/// The L4 addressing and TCP control state of one IPv4 frame, as [`classify`] extracts it.
///
/// `tcp_flags`, `seq`, `ack` and `payload_len` are `0` for UDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
    pub proto: u8,
    pub tcp_flags: u8,
    pub seq: u32,
    /// TCP acknowledgement number, unspecified when ACK is not set.
    pub ack: u32,
    /// The TCP payload length in bytes, bounded by the bytes the frame carries so a frame that
    /// overstates its IPv4 total length buys no acknowledgement for bytes it never sent.
    pub payload_len: u16,
}

impl Segment {
    /// Whether this is a TCP segment.
    pub fn is_tcp(&self) -> bool {
        self.proto == IPPROTO_TCP
    }

    /// Whether this is a UDP datagram.
    pub fn is_udp(&self) -> bool {
        self.proto == IPPROTO_UDP
    }

    /// Whether the segment is itself a reset, which a refusal never answers: a reset answered with
    /// a reset loops (RFC 9293 §3.5.2).
    pub fn carries_reset(&self) -> bool {
        self.is_tcp() && self.tcp_flags & TCP_RST != 0
    }

    /// Whether the segment carries an ACK.
    pub fn carries_ack(&self) -> bool {
        self.is_tcp() && self.tcp_flags & TCP_ACK != 0
    }

    /// Whether the segment is a bare SYN: SYN set and ACK clear.
    pub fn is_bare_syn(&self) -> bool {
        self.is_tcp() && self.tcp_flags & TCP_SYN != 0 && self.tcp_flags & TCP_ACK == 0
    }

    /// Whether the segment opens a connection the refusing side holds no state for: a bare TCP
    /// SYN, or any UDP datagram.
    pub fn is_first_packet(&self) -> bool {
        self.is_bare_syn() || self.is_udp()
    }
}

/// Parses an Ethernet II + IPv4 + TCP/UDP frame into its [`Segment`], or `None` for non-IPv4
/// (ARP/IPv6/VLAN), non-TCP/UDP, IP fragments, and short or malformed frames. Every length is
/// checked, so a truncated or hostile frame yields `None` rather than an out-of-bounds read.
pub fn classify(frame: &[u8]) -> Option<Segment> {
    if frame.len() < ETH_HDR + 20 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = &frame[ETH_HDR..];
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        return None;
    }
    let proto = ip[9];
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return None;
    }
    // A later fragment has no L4 header at `ihl`.
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff != 0 {
        return None;
    }
    let l4 = &ip[ihl..];
    // TCP needs through the flags byte (offset 13), UDP its 8-byte header.
    let need = if proto == IPPROTO_TCP { 14 } else { 8 };
    if l4.len() < need {
        return None;
    }
    let (seq, ack) = if proto == IPPROTO_TCP {
        (
            u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
            u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]),
        )
    } else {
        (0, 0)
    };
    // The payload a reply must acknowledge, bounded by the bytes the frame carries. A total length
    // that overstates the frame buys no acknowledgement for bytes that never arrived, and one that
    // understates it loses the tail.
    let payload_len = if proto == IPPROTO_TCP {
        let data_offset = ((l4[12] >> 4) as usize) * 4;
        let claimed = (u16::from_be_bytes([ip[2], ip[3]]) as usize)
            .saturating_sub(ihl)
            .saturating_sub(data_offset);
        let present = ip.len().saturating_sub(ihl).saturating_sub(data_offset);
        claimed.min(present)
    } else {
        0
    };
    Some(Segment {
        src: SocketAddrV4::new(
            Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
            u16::from_be_bytes([l4[0], l4[1]]),
        ),
        dst: SocketAddrV4::new(
            Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
            u16::from_be_bytes([l4[2], l4[3]]),
        ),
        proto,
        tcp_flags: if proto == IPPROTO_TCP { l4[13] } else { 0 },
        seq,
        ack,
        payload_len: u16::try_from(payload_len).unwrap_or(u16::MAX),
    })
}

/// The ones' complement sum of `bytes` as 16-bit big-endian words (RFC 1071):
/// the accumulator widened so the carries survive to be folded back in.
pub fn ones_sum(bytes: &[u8]) -> u32 {
    let (words, tail) = bytes.as_chunks::<2>();
    let sum: u32 = words
        .iter()
        .map(|word| u32::from(u16::from_be_bytes(*word)))
        .sum();
    // A trailing odd byte counts as the high half of a final word.
    if let Some(tail) = tail.first() {
        sum + (u32::from(*tail) << 8)
    } else {
        sum
    }
}

/// Folds a ones' complement `sum` into the 16-bit checksum that carries it:
/// the carries added back in, then the complement.
pub fn ones_complement(sum: u32) -> u16 {
    let mut sum = sum;
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The IPv4 header checksum of `header` (a whole header, the checksum field zeroed).
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    ones_complement(ones_sum(header))
}

/// The TCP checksum of `segment` carried from `src` to `dst`: the IPv4 pseudo-header folded into
/// the segment's own ones' complement sum. TCP has no zero-checksum option, so a frame must carry
/// a real one.
pub fn tcp_checksum(segment: &[u8], src: Ipv4Addr, dst: Ipv4Addr) -> u16 {
    let mut sum = ones_sum(src.octets().as_slice());
    sum += ones_sum(dst.octets().as_slice());
    // The pseudo-header's `[zero][protocol]` word is big-endian `[0x00][0x06]`, so the protocol is
    // added unshifted. Placing it in the zero byte's position gives a checksum no TCP stack
    // accepts.
    sum += u32::from(IPPROTO_TCP);
    sum += u32::from(u16::try_from(segment.len()).unwrap_or(u16::MAX));
    sum += ones_sum(segment);
    ones_complement(sum)
}

/// The acknowledgement for a segment of `payload_len` bytes at `seq` with `flags`: the payload
/// plus one each for SYN and FIN (RFC 793 §2.7). Wrapping, because sequence numbers live on a
/// circle.
pub fn seq_acknowledging(seq: u32, payload_len: u16, flags: u8) -> u32 {
    seq.wrapping_add(u32::from(payload_len))
        .wrapping_add(u32::from(flags & TCP_SYN != 0))
        .wrapping_add(u32::from(flags & TCP_FIN != 0))
}

/// Assembles the Ethernet + IPv4 + TCP reset frame, written from `src` to `dst`.
///
/// `eth_dst` is the reset's destination MAC. `acknowledges` selects RST|ACK, otherwise RST alone
/// (RFC 793 §3.4).
pub fn tcp_reset_frame(
    eth_dst: [u8; 6],
    eth_src: [u8; 6],
    src: SocketAddrV4,
    dst: SocketAddrV4,
    seq: u32,
    ack: u32,
    acknowledges: bool,
) -> Vec<u8> {
    const TCP_HDR: usize = 20;
    const RST_ACK: u8 = TCP_RST | TCP_ACK;
    let mut frame = Vec::with_capacity(ETH_HDR + 2 * TCP_HDR);
    frame.extend_from_slice(&eth_dst);
    frame.extend_from_slice(&eth_src);
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    let mut header = [0u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&((2 * TCP_HDR) as u16).to_be_bytes());
    header[8] = 64;
    header[9] = IPPROTO_TCP;
    header[12..16].copy_from_slice(&src.ip().octets());
    header[16..20].copy_from_slice(&dst.ip().octets());
    let checksum = ipv4_checksum(&header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    frame.extend_from_slice(&header);
    let mut tcp = [0u8; TCP_HDR];
    tcp[0..2].copy_from_slice(&src.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&dst.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack.to_be_bytes());
    tcp[12] = 0x50; // data offset 5, reserved
    tcp[13] = if acknowledges { RST_ACK } else { TCP_RST };
    let checksum = tcp_checksum(&tcp, *src.ip(), *dst.ip());
    tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
    frame.extend_from_slice(&tcp);
    frame
}

/// The reset that refuses one TCP `segment` carried in `frame`, written from `leg_mac`.
///
/// `leg_mac` is the refusing link's own MAC, never one read off the frame. A SYN sent to the
/// broadcast address reaches the leg too, and a reset sourced from the broadcast MAC is a frame no
/// switch forwards. The reset is addressed to the segment's own source MAC, so a refusal cannot be
/// steered at a third party.
///
/// Returns `None` for a frame too short to carry both Ethernet addresses and for a segment that is
/// itself a reset.
///
/// A segment that carries an ACK is answered with RST alone, using its own acknowledgement number
/// as the sequence so the reset lands in-window. Any other segment is answered from sequence zero
/// with RST|ACK, acknowledging its sequence number plus its data plus one for the SYN (RFC 793
/// §3.4).
pub fn refused_tcp_reset_from(
    leg_mac: [u8; 6],
    frame: &[u8],
    segment: &Segment,
) -> Option<Vec<u8>> {
    if segment.carries_reset() {
        return None;
    }
    let (_, rest) = frame.split_first_chunk::<6>()?;
    let (peer_mac, _) = rest.split_first_chunk::<6>()?;
    let (seq, ack, acknowledges) = if segment.carries_ack() {
        (segment.ack, 0, false)
    } else {
        (
            0,
            seq_acknowledging(segment.seq, segment.payload_len, segment.tcp_flags),
            true,
        )
    };
    Some(tcp_reset_frame(
        *peer_mac,
        leg_mac,
        segment.dst,
        segment.src,
        seq,
        ack,
        acknowledges,
    ))
}

/// The relay legs' shape of [`refused_tcp_reset_from`]: the frame arrived addressed to the
/// refusing box, so its destination MAC is the one the reset is written from.
pub fn refused_tcp_reset(frame: &[u8], segment: &Segment) -> Option<Vec<u8>> {
    let (leg_mac, _) = frame.split_first_chunk::<6>()?;
    refused_tcp_reset_from(*leg_mac, frame, segment)
}

/// Rule text for a segment to a port the target's declaration does not
/// publish: no listener is mapped to the port.
pub const NO_INGRESS_MAPPING_RULE: &str = "no ingress mapping";

/// Rule text for a segment to a port whose published ingress was revoked.
pub const REVOKED_INGRESS_PORT_RULE: &str = "revoked ingress port";

/// Rule text for the box egress proxy's pre-screen refusing a connection from a source no
/// registered row holds.
pub const NO_REGISTERED_ROW_RULE: &str = "no registered row";

/// Rule text for the box egress proxy's pre-screen refusing a connection whose frame's source MAC
/// is not the address's switch-derived MAC.
pub const FOREIGN_SOURCE_MAC_RULE: &str = "foreign source mac";

/// Rule text for the box egress proxy's pre-screen refusing a connection from
/// a source already holding its share's cap of the listener pool.
pub const SHARE_SPENT_RULE: &str = "per-source share spent";

/// Rule text for the box egress proxy's pool aborting an accepted connection from a source whose
/// box holds no attachment.
pub const NO_ATTACHMENT_RULE: &str = "no box attachment";

/// What a refusal answers for: the audit line's rule and its reason. The rules are the codebase's
/// constants, which bounds the emitter's overflow buckets (keyed by rule alone).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Class {
    pub rule: &'static str,
    pub reason: &'static str,
}

/// A connection to a port the target publishes no listener for.
pub const UNPUBLISHED_PORT: Class = Class {
    rule: NO_INGRESS_MAPPING_RULE,
    reason: "no listener is published for the port",
};

/// A connection to a port whose published ingress was revoked.
pub const REVOKED_PORT: Class = Class {
    rule: REVOKED_INGRESS_PORT_RULE,
    reason: "the port's published ingress was revoked",
};

/// A connection the box egress proxy's pre-screen refused because no registered row holds its
/// source.
pub const NO_REGISTERED_ROW: Class = Class {
    rule: NO_REGISTERED_ROW_RULE,
    reason: "the source's box has no registered row",
};

/// A connection the box egress proxy's pre-screen refused because its frame
/// arrived from a MAC the switch would never lease to the source address.
pub const FOREIGN_SOURCE_MAC: Class = Class {
    rule: FOREIGN_SOURCE_MAC_RULE,
    reason: "the source MAC is not the address's switch-derived MAC",
};

/// A connection the box egress proxy's pre-screen refused because its source
/// already holds its share's cap of the listener pool.
pub const SHARE_SPENT: Class = Class {
    rule: SHARE_SPENT_RULE,
    reason: "the source already holds its share of the pool",
};

/// An accepted connection the box egress proxy's pool aborted because its source's box holds no
/// attachment to attribute a delivery to.
pub const NO_ATTACHMENT: Class = Class {
    rule: NO_ATTACHMENT_RULE,
    reason: "the source's box holds no proxy attachment",
};

/// What the refused connection reached for: the port it addressed, or the name the target answered
/// for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum About {
    Port(u16),
    Name(String),
}

/// One refused connection, as the emitter records it and the audit line names it.
pub struct Refusal {
    pub class: Class,
    /// The refused connection's source, the key of the per-source bound.
    pub source: Ipv4Addr,
    /// The address that refused the connection.
    pub address: Ipv4Addr,
    pub about: About,
}

/// What the emitter says about one refusal — write the reply or not, and
/// say the audit line or not.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Log `line`, and write the reply when the caller has one. The line is said at a window's
    /// first refusal and counts the refusals since the last line said for the source, so a
    /// window's opening line carries the closed window's total.
    Emit(String),
    /// Write the reply, and say nothing.
    Quiet,
    /// Write nothing at all, and say nothing: the source has spent this window's quota.
    Suppressed,
}

/// How many per-(source, rule) rows the production emitter holds, which bounds the limiter's
/// memory.
pub const REFUSAL_ROWS: usize = 512;

/// How many replies one source is written per window before it is suppressed.
pub const REFUSALS_PER_WINDOW: u32 = 16;

/// How long one window of the per-source quota lasts.
pub const REFUSAL_WINDOW: Duration = Duration::from_secs(1);

/// One window's counters, held by every row and every overflow bucket.
struct Window {
    started: Instant,
    written: u32,
    /// Refusals counted since the last line said through this window. Kept across the roll so the
    /// next window's opening line carries the closed window's count, and cleared by the flushes so
    /// no count is said twice.
    since_line: u32,
    said: bool,
    /// What the window's end-of-window line is said about, from the last refusal it counted.
    owed: Option<Owed>,
}

/// What a window's owed line is said about: every field of the audit line but the count, from the
/// last refusal the window counted.
struct Owed {
    class: Class,
    source: Ipv4Addr,
    address: Ipv4Addr,
    about: About,
}

/// One per-(source, rule) limiter row. A source that refuses under two rules holds two rows, so a
/// flood under one rule spends none of the other's quota.
struct Row {
    key: (Ipv4Addr, &'static str),
    window: Window,
    /// Updated on every refusal: the eviction order among rows whose windows have expired.
    last: Instant,
}

/// The bucket a refusal collapses into when no row holds its source and no expired row can be
/// evicted for it. Keyed by rule alone, so one window and one quota are shared by every source.
struct Overflow {
    window: Window,
}

/// The limiter's state under one lock: the rows and the overflow buckets.
struct Limiter {
    /// Never longer than the emitter's `rows` bound.
    rows: Vec<Row>,
    /// One bucket per rule for the sources no row holds.
    overflow: HashMap<&'static str, Overflow>,
    /// Lines evicted rows owed before a new source took their place, held for the flushes to drain.
    /// Bounded by the emitter's `rows`, and at the bound the newest line is dropped.
    owed: Vec<String>,
}

/// The bounded, rate-limited refusal audit every refusal goes through.
///
/// Each (source, rule) row has its own quota of [`REFUSALS_PER_WINDOW`] replies per
/// [`REFUSAL_WINDOW`], so a flooding source spends only its own. The row table is fixed-size
/// (`rows`, [`REFUSAL_ROWS`] in production). A new (source, rule) takes a free slot, then the
/// least-recently-used row whose window has expired, never a live one, so a flood of distinct
/// sources cannot take live siblings' rows. When every row is live, the refusal collapses into one
/// bucket keyed by rule alone, with the source in the line.
///
/// It says one audit line per (source, rule) per window ([`Outcome::Emit`]), at the window's first
/// refusal, carrying the refusals counted since the last line. When no further refusal comes to
/// carry a window's count, [`Self::flush_expired`] says it, and [`Self::flush_pending`] says every
/// count at teardown. The caller drives both flushes, and the emitter logs nothing itself.
pub struct RefusalEmitter {
    state: Mutex<Limiter>,
    rows: usize,
    per_window: u32,
    window: Duration,
}

impl RefusalEmitter {
    /// An emitter holding `rows` per-(source, rule) rows, writing at most
    /// `per_window` replies per source per `window`.
    pub fn new(rows: usize, per_window: u32, window: Duration) -> Self {
        Self {
            state: Mutex::new(Limiter {
                rows: Vec::new(),
                overflow: HashMap::new(),
                owed: Vec::new(),
            }),
            rows,
            per_window,
            window,
        }
    }

    /// Records one refusal at `now` and decides what the caller writes and says.
    ///
    /// `answered` says whether the refusing side has a reply to write, which it does not for a
    /// segment no honest builder answers, such as a spoofed ACK no held flow matches. An
    /// unanswered refusal still counts toward its window and says its line, but spends none of the
    /// source's reply quota.
    pub fn refuse(&self, refusal: &Refusal, answered: bool, now: Instant) -> Outcome {
        let mut limiter = self.state.lock().expect("refusal emitter lock poisoned");
        let rule = refusal.class.rule;
        if let Some(row) = limiter
            .rows
            .iter_mut()
            .find(|row| row.key == (refusal.source, rule))
        {
            row.last = now;
            return self.account(&mut row.window, refusal, answered, now);
        }
        // No row: a free slot first, then the least-recently-used row whose window has expired.
        let slot = if limiter.rows.len() < self.rows {
            limiter.rows.push(Row {
                key: (refusal.source, rule),
                window: Window {
                    started: now,
                    written: 0,
                    since_line: 0,
                    said: false,
                    owed: None,
                },
                last: now,
            });
            limiter.rows.last_mut().expect("the row was just pushed")
        } else if let Some(index) = expired_lru_index(&limiter.rows, now, self.window) {
            // The evicted row may still owe a line. Hold it for the flushes to drain.
            if let Some(line) = self.take_owed(&mut limiter.rows[index].window) {
                self.hold(&mut limiter, line);
            }
            limiter.rows[index] = Row {
                key: (refusal.source, rule),
                window: Window {
                    started: now,
                    written: 0,
                    since_line: 0,
                    said: false,
                    owed: None,
                },
                last: now,
            };
            &mut limiter.rows[index]
        } else {
            let bucket = limiter.overflow.entry(rule).or_insert(Overflow {
                window: Window {
                    started: now,
                    written: 0,
                    since_line: 0,
                    said: false,
                    owed: None,
                },
            });
            return self.account(&mut bucket.window, refusal, answered, now);
        };
        self.account(&mut slot.window, refusal, answered, now)
    }

    /// Charges one refusal against one window and decides what the caller says. The window's first
    /// refusal says its line, the rest write quietly while the source's quota has room, and past
    /// the quota nothing is written. An unanswered refusal counts and says, but spends none of the
    /// quota.
    fn account(
        &self,
        window: &mut Window,
        refusal: &Refusal,
        answered: bool,
        now: Instant,
    ) -> Outcome {
        if now.saturating_duration_since(window.started) >= self.window {
            window.started = now;
            window.written = 0;
            window.said = false;
            // The closed window's count rides the line this refusal says.
            window.owed = None;
        }
        // The last refusal counted through the window is what its end-of-window line is said about.
        window.owed = Some(Owed {
            class: refusal.class,
            source: refusal.source,
            address: refusal.address,
            about: refusal.about.clone(),
        });
        // The window's one line, at its first refusal. The count is every refusal counted since
        // the last line, so a rolled window's opening line carries the closed window's total.
        if !window.said {
            window.said = true;
            let refusals = window.since_line + 1;
            window.since_line = 0;
            let line = self.line(refusal, refusals);
            if answered && window.written < self.per_window {
                window.written += 1;
            }
            return Outcome::Emit(line);
        }
        window.since_line += 1;
        if !answered {
            return Outcome::Quiet;
        }
        if window.written >= self.per_window {
            return Outcome::Suppressed;
        }
        window.written += 1;
        Outcome::Quiet
    }

    /// Renders the one audit line every leg's log tail carries.
    fn line(&self, refusal: &Refusal, refusals: u32) -> String {
        format!(
            "rule_matched=\"{rule}\" address={address} {about} reason=\"{reason}\" source={source} refusals={refusals}",
            rule = refusal.class.rule,
            address = refusal.address,
            about = match &refusal.about {
                About::Port(port) => format!("port={port}"),
                About::Name(name) => format!("name=\"{name}\""),
            },
            reason = refusal.class.reason,
            source = refusal.source,
        )
    }

    /// The limiter's state, tolerating a lock another thread's panic poisoned: a flush at teardown
    /// must not take the teardown with it.
    fn limiter(&self) -> MutexGuard<'_, Limiter> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Takes the line a window owes when it ends holding a count no line has said, clearing the
    /// count so it is never said twice. `None` while the window holds nothing unsaid.
    fn take_owed(&self, window: &mut Window) -> Option<String> {
        if window.since_line == 0 {
            return None;
        }
        let count = window.since_line + 1;
        window.since_line = 0;
        let owed = window.owed.take()?;
        let refusal = Refusal {
            class: owed.class,
            source: owed.source,
            address: owed.address,
            about: owed.about,
        };
        Some(self.line(&refusal, count))
    }

    /// Holds one line an evicted row owed, bounded by `rows`. At the cap the newest is dropped, so
    /// the oldest, which a drain writes first, survives.
    fn hold(&self, limiter: &mut Limiter, line: String) {
        if limiter.owed.len() < self.rows {
            limiter.owed.push(line);
        }
    }

    /// Takes every line the limiter's windows owe, the eviction queue first. `expired_at` is `Some`
    /// for the expiry flush, which says only windows whose time is out, and `None` for teardown,
    /// which says every count it holds because nothing after it exists to carry one.
    fn drain(&self, limiter: &mut Limiter, expired_at: Option<Instant>) -> Vec<String> {
        let mut lines = std::mem::take(&mut limiter.owed);
        let windows = limiter.rows.iter_mut().map(|row| &mut row.window).chain(
            limiter
                .overflow
                .values_mut()
                .map(|bucket| &mut bucket.window),
        );
        for window in windows {
            if expired_at
                .is_some_and(|now| now.saturating_duration_since(window.started) < self.window)
            {
                continue;
            }
            if let Some(line) = self.take_owed(window) {
                lines.push(line);
            }
        }
        lines
    }

    /// The lines windows that ended holding an unsaid count now owe, taken for the caller to
    /// write: every row and overflow bucket whose window has expired at `now`, plus whatever
    /// evictions queued since the last flush. Call it before every refusal, so a rolled window's
    /// count is said at its own window, and on a cadence of its own, so a source that falls silent
    /// still has its last window's count said.
    pub fn flush_expired(&self, now: Instant) -> Vec<String> {
        let mut limiter = self.limiter();
        self.drain(&mut limiter, Some(now))
    }

    /// Every line any window still holds unsaid, live or ended: the teardown flush. Nothing after
    /// the emitter exists to carry a count.
    pub fn flush_pending(&self) -> Vec<String> {
        let mut limiter = self.limiter();
        self.drain(&mut limiter, None)
    }
}

impl Default for RefusalEmitter {
    /// The production emitter: [`REFUSAL_ROWS`] rows, [`REFUSALS_PER_WINDOW`]
    /// replies per source per [`REFUSAL_WINDOW`].
    fn default() -> Self {
        Self::new(REFUSAL_ROWS, REFUSALS_PER_WINDOW, REFUSAL_WINDOW)
    }
}

/// The index of the least-recently-used row whose window has expired, if any has.
fn expired_lru_index(rows: &[Row], now: Instant, window: Duration) -> Option<usize> {
    rows.iter()
        .enumerate()
        .filter(|(_, row)| now.saturating_duration_since(row.window.started) >= window)
        .min_by_key(|(_, row)| row.last)
        .map(|(index, _)| index)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEASE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 5);
    const OTHER_PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 6);

    /// The MAC each test address carries on the switch: the crate's own derivation.
    fn mac_of(ip: Ipv4Addr) -> [u8; 6] {
        crate::MacAddr::for_switch_ip(ip).0
    }

    /// An Ethernet II + IPv4 (IHL 5, honest checksum) + L4 frame.
    fn eth_ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(ETH_HDR + 20 + l4.len());
        frame.extend_from_slice(&mac_of(dst));
        frame.extend_from_slice(&mac_of(src));
        frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let mut header = [0u8; 20];
        header[0] = 0x45;
        header[2..4].copy_from_slice(&(20 + l4.len() as u16).to_be_bytes());
        header[8] = 64;
        header[9] = proto;
        header[12..16].copy_from_slice(&src.octets());
        header[16..20].copy_from_slice(&dst.octets());
        let checksum = ipv4_checksum(&header);
        header[10..12].copy_from_slice(&checksum.to_be_bytes());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(l4);
        frame
    }

    /// A TCP segment with the flags, sequence and acknowledgement the
    /// refusal builders read, over an honest pseudo-header checksum.
    #[expect(
        clippy::too_many_arguments,
        reason = "the fields are exactly what the refusal builders read"
    )]
    fn tcp_segment(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = vec![0u8; 20 + payload.len()];
        tcp[0..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        tcp[20..].copy_from_slice(payload);
        let checksum = tcp_checksum(&tcp, src, dst);
        tcp[16..18].copy_from_slice(&checksum.to_be_bytes());
        eth_ipv4(src, dst, IPPROTO_TCP, &tcp)
    }

    /// The RFC 1071 checksum of `bytes`, written from the definition rather than the builder's
    /// helper, so a wrong checksum in a built frame is caught.
    fn rfc1071(bytes: &[u8]) -> u16 {
        let (words, tail) = bytes.as_chunks::<2>();
        let mut sum: u32 = words
            .iter()
            .map(|word| u32::from(u16::from_be_bytes(*word)))
            .sum();
        if let Some(tail) = tail.first() {
            sum += u32::from(*tail) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn assert_checksums_verify_on_the_wire(frame: &[u8]) {
        assert_eq!(
            rfc1071(&frame[ETH_HDR..ETH_HDR + 20]),
            0,
            "the IPv4 header checksum must verify"
        );
        let src = &frame[ETH_HDR + 12..ETH_HDR + 16];
        let dst = &frame[ETH_HDR + 16..ETH_HDR + 20];
        let segment = &frame[ETH_HDR + 20..];
        let mut covered = Vec::with_capacity(12 + segment.len());
        covered.extend_from_slice(src);
        covered.extend_from_slice(dst);
        covered.push(0);
        covered.push(IPPROTO_TCP);
        covered.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        covered.extend_from_slice(segment);
        assert_eq!(
            rfc1071(&covered),
            0,
            "the TCP checksum must verify on the wire"
        );
    }

    /// The TCP header of a frame the builders produce (Ethernet + 20-byte
    /// IPv4, the only shape they emit).
    fn tcp_of(frame: &[u8]) -> &[u8] {
        &frame[ETH_HDR + 20..]
    }

    #[test]
    fn refusal_rst_carries_rfc_seq_ack() {
        let syn = tcp_segment(PEER, LEASE, 40000, 9999, TCP_SYN, 0, 0, &[]);
        let segment = classify(&syn).expect("a TCP frame classifies");
        assert!(segment.is_bare_syn());
        let reset = refused_tcp_reset(&syn, &segment).expect("a SYN is answered");
        assert_eq!(&reset[0..6], &syn[6..12]);
        assert_eq!(&reset[6..12], &syn[0..6]);
        assert_eq!(
            &reset[ETH_HDR + 12..ETH_HDR + 16],
            LEASE.octets().as_slice()
        );
        assert_eq!(&reset[ETH_HDR + 16..ETH_HDR + 20], PEER.octets().as_slice());
        let tcp = tcp_of(&reset);
        assert_eq!(&tcp[0..2], 9999u16.to_be_bytes());
        assert_eq!(&tcp[2..4], 40000u16.to_be_bytes());
        assert_eq!(tcp[4..8], 0u32.to_be_bytes());
        assert_eq!(tcp[8..12], 1u32.to_be_bytes());
        assert_eq!(tcp[13], TCP_RST | TCP_ACK);
        assert_eq!(reset.len(), ETH_HDR + 40);
        assert_checksums_verify_on_the_wire(&reset);

        let syn = tcp_segment(PEER, LEASE, 40000, 9999, TCP_SYN, u32::MAX, 0, &[]);
        let segment = classify(&syn).expect("a TCP frame classifies");
        let reset = refused_tcp_reset(&syn, &segment).expect("a SYN is answered");
        assert_eq!(tcp_of(&reset)[8..12], 0u32.to_be_bytes());
        assert_checksums_verify_on_the_wire(&reset);

        let established = tcp_segment(PEER, LEASE, 40000, 9999, TCP_ACK, 5000, 7777, b"data");
        let segment = classify(&established).expect("a TCP frame classifies");
        assert!(!segment.is_bare_syn());
        let reset = refused_tcp_reset(&established, &segment).expect("an ACK is answered");
        let tcp = tcp_of(&reset);
        assert_eq!(tcp[4..8], 7777u32.to_be_bytes());
        assert_eq!(tcp[8..12], 0u32.to_be_bytes());
        assert_eq!(tcp[13], TCP_RST);
        assert_checksums_verify_on_the_wire(&reset);

        let rst = tcp_segment(PEER, LEASE, 40000, 9999, TCP_RST | TCP_ACK, 1, 1, &[]);
        let segment = classify(&rst).expect("a TCP frame classifies");
        assert!(segment.carries_reset());
        assert_eq!(refused_tcp_reset(&rst, &segment), None);
        assert_eq!(refused_tcp_reset(&[], &segment), None);

        let arp = [0u8; 20];
        assert_eq!(classify(&arp), None);
    }

    #[test]
    fn refusal_rst_acks_a_syn_carrying_data() {
        let syn = tcp_segment(PEER, LEASE, 40000, 9999, TCP_SYN, 1000, 0, b"0123456789");
        let segment = classify(&syn).expect("a TCP frame classifies");
        assert_eq!(segment.payload_len, 10);
        let reset = refused_tcp_reset(&syn, &segment).expect("a SYN is answered");
        let tcp = tcp_of(&reset);
        assert_eq!(tcp[13], TCP_RST | TCP_ACK);
        // The sequence plus the ten data bytes plus the SYN's own weight.
        assert_eq!(tcp[8..12], 1011u32.to_be_bytes());
        assert_checksums_verify_on_the_wire(&reset);

        let mut lie = tcp_segment(PEER, LEASE, 40000, 9999, TCP_SYN, 7000, 0, b"abcd");
        lie[ETH_HDR + 2..ETH_HDR + 4].copy_from_slice(&80u16.to_be_bytes());
        let segment = classify(&lie).expect("a TCP frame classifies");
        assert_eq!(segment.payload_len, 4);
        let reset = refused_tcp_reset(&lie, &segment).expect("a SYN is answered");
        assert_eq!(tcp_of(&reset)[8..12], 7005u32.to_be_bytes());
        assert_checksums_verify_on_the_wire(&reset);

        let mut to_broadcast = tcp_segment(PEER, LEASE, 40000, 9999, TCP_SYN, 42, 0, b"");
        to_broadcast[0..6].copy_from_slice(&[0xff; 6]);
        let leg_mac = mac_of(LEASE);
        let segment = classify(&to_broadcast).expect("a TCP frame classifies");
        let reset =
            refused_tcp_reset_from(leg_mac, &to_broadcast, &segment).expect("a SYN is answered");
        assert_eq!(&reset[0..6], &to_broadcast[6..12]);
        assert_eq!(reset[6..12], leg_mac);
        assert_eq!(tcp_of(&reset)[8..12], 43u32.to_be_bytes());
        assert_checksums_verify_on_the_wire(&reset);
        let reset = refused_tcp_reset(&to_broadcast, &segment).expect("a SYN is answered");
        assert_eq!(&reset[6..12], &[0xff; 6]);
    }

    /// One refused SYN, for the emitter tests.
    fn refusal_from(source: Ipv4Addr) -> Refusal {
        Refusal {
            class: UNPUBLISHED_PORT,
            source,
            address: LEASE,
            about: About::Port(9999),
        }
    }

    #[test]
    fn refusal_emitter_is_bounded_and_rate_limited() {
        let emitter = RefusalEmitter::new(8, 4, Duration::from_millis(50));
        let t0 = Instant::now();
        match emitter.refuse(&refusal_from(PEER), true, t0) {
            Outcome::Emit(line) => {
                assert!(line.contains("rule_matched=\"no ingress mapping\""));
                assert!(line.contains("source=100.64.0.5"));
                assert!(line.ends_with("refusals=1"));
            }
            _ => panic!("the first refusal of a window says its line"),
        }
        assert_eq!(
            emitter.refuse(&refusal_from(PEER), true, t0),
            Outcome::Quiet
        );
        assert_eq!(
            emitter.refuse(&refusal_from(PEER), true, t0),
            Outcome::Quiet
        );
        assert_eq!(
            emitter.refuse(&refusal_from(PEER), true, t0),
            Outcome::Quiet
        );
        for _ in 0..10 {
            assert_eq!(
                emitter.refuse(&refusal_from(PEER), true, t0),
                Outcome::Suppressed
            );
        }
        match emitter.refuse(&refusal_from(OTHER_PEER), true, t0) {
            Outcome::Emit(line) => {
                assert!(line.contains("source=100.64.0.6"));
                assert!(line.ends_with("refusals=1"));
            }
            _ => panic!("a sibling's first refusal says its own line"),
        }
        let revoked = Refusal {
            class: REVOKED_PORT,
            ..refusal_from(PEER)
        };
        match emitter.refuse(&revoked, true, t0) {
            Outcome::Emit(line) => {
                assert!(line.contains("rule_matched=\"revoked ingress port\""))
            }
            _ => panic!("a second rule is a second row"),
        }
        // The closed window saw fourteen refusals, of which four were answered.
        let t1 = t0 + Duration::from_millis(60);
        match emitter.refuse(&refusal_from(PEER), true, t1) {
            Outcome::Emit(line) => assert!(line.ends_with("refusals=14")),
            _ => panic!("a rolled window answers the source again"),
        }
    }

    #[test]
    fn refusal_limiter_key_space_is_bounded() {
        let emitter = RefusalEmitter::new(2, 3, Duration::from_millis(50));
        let t0 = Instant::now();
        let a = Ipv4Addr::new(100, 64, 0, 1);
        let b = Ipv4Addr::new(100, 64, 0, 2);
        let c = Ipv4Addr::new(100, 64, 0, 3);
        let d = Ipv4Addr::new(100, 64, 0, 4);
        assert!(matches!(
            emitter.refuse(&refusal_from(a), true, t0),
            Outcome::Emit(_)
        ));
        assert!(matches!(
            emitter.refuse(&refusal_from(b), true, t0),
            Outcome::Emit(_)
        ));
        match emitter.refuse(&refusal_from(c), true, t0) {
            Outcome::Emit(line) => assert!(line.contains("source=100.64.0.3")),
            _ => panic!("a source no row holds collapses into the rule's bucket"),
        }
        // The bucket is keyed by rule alone, so D and C share its quota.
        assert_eq!(emitter.refuse(&refusal_from(d), true, t0), Outcome::Quiet);
        assert_eq!(emitter.refuse(&refusal_from(d), true, t0), Outcome::Quiet);
        assert_eq!(
            emitter.refuse(&refusal_from(d), true, t0),
            Outcome::Suppressed
        );
        assert_eq!(
            emitter.refuse(&refusal_from(c), true, t0),
            Outcome::Suppressed
        );
        assert_eq!(emitter.refuse(&refusal_from(a), true, t0), Outcome::Quiet);
        assert_eq!(emitter.refuse(&refusal_from(b), true, t0), Outcome::Quiet);

        // A's refusal makes A the most recently used row, so B is the one evicted for C.
        let t1 = t0 + Duration::from_millis(60);
        assert!(matches!(
            emitter.refuse(&refusal_from(a), true, t1),
            Outcome::Emit(_)
        ));
        assert!(matches!(
            emitter.refuse(&refusal_from(c), true, t1),
            Outcome::Emit(_)
        ));
        assert_eq!(emitter.refuse(&refusal_from(c), true, t1), Outcome::Quiet);
        assert_eq!(emitter.refuse(&refusal_from(c), true, t1), Outcome::Quiet);
        match emitter.refuse(&refusal_from(b), true, t1) {
            Outcome::Emit(line) => assert!(line.contains("source=100.64.0.2")),
            _ => panic!("an evicted source is answered through the bucket"),
        }

        // A flood of distinct sources cannot grow the key space past its bound.
        let flood = RefusalEmitter::new(2, 3, Duration::from_millis(50));
        let mut answered = 0;
        let mut suppressed = 0;
        for last in 5u8..40 {
            match flood.refuse(&refusal_from(Ipv4Addr::new(100, 64, 0, last)), true, t0) {
                Outcome::Emit(_) | Outcome::Quiet => answered += 1,
                Outcome::Suppressed => suppressed += 1,
            }
        }
        assert_eq!(answered, 2 + 3);
        assert_eq!(suppressed, 30);
    }

    #[test]
    fn refusal_audit_line_names_rule_address_port_and_reason() {
        let emitter = RefusalEmitter::default();
        let line = match emitter.refuse(&refusal_from(PEER), true, Instant::now()) {
            Outcome::Emit(line) => line,
            _ => panic!("the first refusal of a window says its line"),
        };
        assert_eq!(
            line,
            "rule_matched=\"no ingress mapping\" address=100.64.0.9 port=9999 \
             reason=\"no listener is published for the port\" source=100.64.0.5 refusals=1"
        );
        let named = Refusal {
            class: REVOKED_PORT,
            source: OTHER_PEER,
            address: LEASE,
            about: About::Name("web".to_owned()),
        };
        let line = match emitter.refuse(&named, true, Instant::now()) {
            Outcome::Emit(line) => line,
            _ => panic!("a new source's first refusal says its line"),
        };
        assert_eq!(
            line,
            "rule_matched=\"revoked ingress port\" address=100.64.0.9 name=\"web\" \
             reason=\"the port's published ingress was revoked\" source=100.64.0.6 refusals=1"
        );
    }

    #[test]
    fn refusal_line_carries_the_window_count() {
        let emitter = RefusalEmitter::new(8, REFUSALS_PER_WINDOW, Duration::from_millis(50));
        let t0 = Instant::now();
        match emitter.refuse(&refusal_from(PEER), true, t0) {
            Outcome::Emit(line) => assert!(line.ends_with("refusals=1")),
            _ => panic!("the first refusal of a window says its line"),
        }
        for _ in 0..30 {
            assert!(matches!(
                emitter.refuse(&refusal_from(PEER), true, t0),
                Outcome::Quiet | Outcome::Suppressed
            ));
        }
        // The count is the thirty-one refusals the window saw, not the sixteen replies it wrote.
        let t1 = t0 + Duration::from_millis(60);
        match emitter.refuse(&refusal_from(PEER), true, t1) {
            Outcome::Emit(line) => assert!(line.ends_with("refusals=31")),
            _ => panic!("the next window opens with the closed one's count"),
        }

        for _ in 0..7 {
            assert!(matches!(
                emitter.refuse(&refusal_from(OTHER_PEER), false, t0),
                Outcome::Emit(_) | Outcome::Quiet
            ));
        }
        match emitter.refuse(
            &refusal_from(OTHER_PEER),
            false,
            t0 + Duration::from_millis(60),
        ) {
            Outcome::Emit(line) => assert!(line.ends_with("refusals=7")),
            _ => panic!("an unanswered refusal still counts in its window's line"),
        }
    }

    /// A window's last count is said by `flush_expired` when no further refusal comes to carry it.
    #[test]
    fn refusal_final_window_count_emitted_on_expiry() {
        let emitter = RefusalEmitter::new(2, 4, Duration::from_millis(50));
        let t0 = Instant::now();
        match emitter.refuse(&refusal_from(PEER), true, t0) {
            Outcome::Emit(line) => assert!(line.ends_with("refusals=1")),
            _ => panic!("the window's first refusal says its line"),
        }
        for _ in 0..8 {
            assert!(matches!(
                emitter.refuse(&refusal_from(PEER), true, t0),
                Outcome::Quiet | Outcome::Suppressed
            ));
        }
        let t1 = t0 + Duration::from_millis(60);
        let flushed = emitter.flush_expired(t1);
        assert_eq!(
            flushed.len(),
            1,
            "the one window that ended holding a count says its one line"
        );
        assert_eq!(
            flushed[0],
            "rule_matched=\"no ingress mapping\" address=100.64.0.9 port=9999 \
             reason=\"no listener is published for the port\" source=100.64.0.5 refusals=9"
        );
        assert!(
            emitter.flush_expired(t1).is_empty(),
            "the window's count is said once, never twice"
        );
        let t2 = t1 + Duration::from_millis(10);
        match emitter.refuse(&refusal_from(PEER), true, t2) {
            Outcome::Emit(line) => assert!(
                line.ends_with("refusals=1"),
                "the next window's opening line carries its own count: {line}"
            ),
            _ => panic!("a further refusal opens the next window with its own count"),
        }
        assert!(
            emitter.flush_pending().is_empty(),
            "and nothing after it still holds an unsaid count"
        );
    }

    /// A count an evicted row still owed is held for the flush to drain, in a queue bounded by the
    /// emitter's rows.
    #[test]
    fn refusal_pending_count_emitted_on_eviction() {
        let emitter = RefusalEmitter::new(2, 4, Duration::from_millis(50));
        let t0 = Instant::now();
        let a = Ipv4Addr::new(100, 64, 0, 1);
        let b = Ipv4Addr::new(100, 64, 0, 2);
        let c = Ipv4Addr::new(100, 64, 0, 3);
        match emitter.refuse(&refusal_from(a), true, t0) {
            Outcome::Emit(line) => assert!(line.ends_with("refusals=1")),
            _ => panic!("A's window opens with its line"),
        }
        for _ in 0..4 {
            assert!(matches!(
                emitter.refuse(&refusal_from(a), true, t0),
                Outcome::Quiet | Outcome::Suppressed
            ));
        }
        let t1 = t0 + Duration::from_millis(10);
        assert!(matches!(
            emitter.refuse(&refusal_from(b), true, t1),
            Outcome::Emit(_)
        ));
        let t2 = t0 + Duration::from_millis(60);
        match emitter.refuse(&refusal_from(c), true, t2) {
            Outcome::Emit(line) => {
                assert!(line.contains("source=100.64.0.3"));
                assert!(line.ends_with("refusals=1"));
            }
            _ => panic!("the new source's refusal opens its own row's line"),
        }
        let flushed = emitter.flush_expired(t2);
        assert_eq!(
            flushed.len(),
            1,
            "the evicted row's owed count, and the clean rows' nothing: {flushed:?}"
        );
        assert_eq!(
            flushed[0],
            "rule_matched=\"no ingress mapping\" address=100.64.0.9 port=9999 \
             reason=\"no listener is published for the port\" source=100.64.0.1 refusals=5"
        );
        assert!(
            emitter.flush_pending().is_empty(),
            "the owed count is said once, never twice"
        );

        // With one row the queue holds one line, and the newest is the one dropped.
        let flood = RefusalEmitter::new(1, 4, Duration::from_millis(50));
        let held = Ipv4Addr::new(100, 64, 0, 11);
        let dropped = Ipv4Addr::new(100, 64, 0, 12);
        let t = Instant::now();
        assert!(matches!(
            flood.refuse(&refusal_from(held), true, t),
            Outcome::Emit(_)
        ));
        assert_eq!(flood.refuse(&refusal_from(held), true, t), Outcome::Quiet);
        let t1 = t + Duration::from_millis(60);
        assert!(matches!(
            flood.refuse(&refusal_from(dropped), true, t1),
            Outcome::Emit(_)
        ));
        assert_eq!(
            flood.refuse(&refusal_from(dropped), true, t1),
            Outcome::Quiet
        );
        let t2 = t1 + Duration::from_millis(60);
        assert!(matches!(
            flood.refuse(&refusal_from(held), true, t2),
            Outcome::Emit(_)
        ));
        let drained = flood.flush_expired(t2);
        assert_eq!(
            drained.len(),
            1,
            "the queue's one bound, and the expiry's nothing beside it: {drained:?}"
        );
        assert!(
            drained[0].contains("source=100.64.0.11"),
            "the oldest line is the one the drain writes: {drained:?}"
        );
        assert!(
            drained
                .iter()
                .all(|line| !line.contains("source=100.64.0.12")),
            "the dropped row's count is the one the bound drops: {drained:?}"
        );
    }
}
