//! DNS-pinned egress admission at the relay (NET-066, NET-067, NET-136,
//! NET-141, NET-006).
//!
//! The relay ([`super::switch`]) is the one place every one of a box's
//! frames passes, so it is the one place a name rule can be enforced as
//! *addresses*: the frame verdict already decides by destination, and this
//! gate is what turns "the box allows `github.com`" into "the box reaches
//! the addresses `github.com` resolved to, and nothing else".
//!
//! Two tables hold that admission now, one per leg of the path a box's
//! frames take (NET-081). On a VM-backed host the *deciding* copy is the
//! host-side one, `minvmd`'s `net::dns_pins`: the box's frames reach it
//! outside the VM, and it decides an undeclared destination against the DNS
//! replies the box's own lookups received — filled from the same answers,
//! held to the same intersection and the same numbers, all of them read
//! from the one place both legs hold them, [`boxes::core::egress`] — so
//! nothing inside the VM, not even a relay replaced with a hostile one,
//! can widen a box's destinations. This gate is then the *precision* copy
//! inside the VM: it still intercepts the box's queries, answers the
//! record types v1 does not carry (NET-136) itself, and pins from the same
//! replies under the same rules, so the decision is exact at the relay for
//! the path the box actually rides.
//!
//! Its jobs, each tied to a requirement:
//!
//! * **Pinning** (NET-066) — every DNS reply from the box's own resolver
//!   (the switch gateway, NET-079's carve-out address) that answers a query
//!   for a name the box's `egress.allow_dns_hosts` declared is split by the
//!   pure rebinding intersection ([`boxes::core::egress`]): the answers
//!   that survive the box's denies and the infrastructure deny set are
//!   admitted into a per-box table for [`ADMISSION_WINDOW`], capped at
//!   [`MAX_ADDRESSES_PER_NAME`] addresses per name per family (design
//!   §5.3), and the relay's egress leg accepts a frame to an admitted
//!   address it would otherwise drop as an undeclared destination. A pin
//!   lifts only that one drop: the protocol rules keep governing pinned
//!   addresses, and a denied range stays refused whatever resolved into it.
//!
//!   A pin the box *used* outlives its window. The first frame a pin
//!   admits establishes its flow, and an established flow keeps its
//!   admitted destination past window expiry until the flow ends — a FIN
//!   or RST, or [`FLOW_IDLE_CAP`] reclaiming a flow nothing has ridden for
//!   a day (design §5.3's conntrack-aware retention): a `git clone` or a
//!   long keep-alive to an allowed name is not severed at the window's
//!   edge, while a *new* connection to the same address after the window
//!   is refused until the box re-resolves ([`admits_flow`]).
//! * **Refusing denied ranges** (NET-067) — an answer the intersection
//!   refuses never enters the table, and each refusal says so through the
//!   session's rate limiter with the name and the answer, once per name per
//!   rule per minute. The limiter and the warn log are the ones the frame
//!   drops share; the *bucket* deliberately is not — a refusal keys its
//!   rate limit by name as well as rule, so a drop's line never silences
//!   a refused name's, nor one name's burst silence another's
//!   ([`PolicyWarnLimiter::warn_dns_refusal`]).
//! * **NODATA for the record types v1 does not carry** (NET-136) — AAAA,
//!   HTTPS (65) and SVCB (64) queries toward this box's resolver are
//!   answered empty by the relay itself and never written on to the switch,
//!   so the box has no IPv6 or alternative-endpoints path to chase (guest
//!   IPv6 has no admission path, NET-082) and nothing upstream can answer
//!   them differently.
//! * **NXDOMAIN for names the allow list does not match** (NET-141) — when
//!   the box declared a non-empty `egress.allow_dns_hosts` (a partial
//!   list), or is of the deny-all shape `boxes::EgressPolicy::deny_all`
//!   materializes (the empty list with nothing else admitted), a query toward this box's resolver that asks for a name
//!   the list does not match and that is outside the box zone, of any
//!   record type, is answered NXDOMAIN (rcode 3) by the relay itself and
//!   never written on to the switch. The reply cites a root-owned SOA in its
//!   authority section ([`out_of_zone_soa_record`]), whose 15 s minimum
//!   bounds the negative cache. It is not REFUSED: glibc reads REFUSED as a
//!   temporary failure, and clients such as npm retry it for a minute. The match is the one the ingress leg
//!   admits answers by: exact, case-insensitive, a trailing dot ignored.
//!   The refusal comes before any onward query: a forwarded query carries
//!   data out in the queried name even though the connection after it is
//!   dropped. Each refusal writes one warning, rate-limited per box and
//!   name, that names the box and the name, and is counted in the box's
//!   record of refused names that `min box show <box> --network` reads
//!   ([`super::refused_names`], NET-172). Zone names (NET-072,
//!   `host.min.internal` among them) are not refused. For a deny-all box
//!   they pass for A alone: the switch's resolver answers a zone A itself
//!   but sends every other type for a zone name on to the host's
//!   resolvers, so a deny-all box's zone query with any question that is
//!   not an A is answered NODATA here, its id and questions kept. For a
//!   deny-all box "the zone" is the switch's own, narrower match: a name
//!   strictly below the apex whose last two labels are exactly the
//!   lowercase `min` and `internal`. The apex and `x.MIN.INTERNAL` are
//!   forwarded upstream by the switch's resolver, so they are refused here.
//!   A box with a partial list reads the zone in any case, and the
//!   NXDOMAIN rule below answers those names. A box that declared no names
//!   is not refused here: its queries keep the forwarding above, under the
//!   zone rules below. Neither is a box whose list is empty but that admits
//!   subnets (`--allow-subnets 0.0.0.0/0` alone): `boxes::effective_egress`
//!   gives it `allow_dns_hosts = Some([])`, and its names still forward.
//! * **NODATA for non-A queries on box-zone names** (NET-006) — a TXT, MX,
//!   CNAME, SRV or NS query for a `*.min.internal` name is answered empty by
//!   the relay itself and never written on to the switch, so the box's
//!   non-A lookups for its own zone cannot leak to the host's upstream
//!   resolvers; A queries for zone names still forward, because resolution
//!   is the one path no box can be denied (NET-079). The switch's resolver
//!   answers a zone A itself only when the name is strictly below the apex
//!   and its zone suffix is the exact lowercase `min.internal` (a
//!   case-sensitive suffix match), and sends the apex or `x.MIN.INTERNAL`
//!   upstream; any such zone name, of any type, is answered NXDOMAIN here
//!   instead. Every question in a query is read, not only the first, since
//!   the switch's resolver walks them all. A zone name whose first label is
//!   not lowercase (`X.min.internal`) still has the exact suffix, so the
//!   switch's resolver answers it on the machine; its record lookup is
//!   case-sensitive, so `HOST.min.internal` gets NXDOMAIN, not the host
//!   address.
//!
//! What the gate deliberately is not: a DNS server. Only the resolver
//! Minimal owns for the box is watched, only standard queries to it are
//! intercepted, and every reply — including one whose every answer was
//! refused — passes through to the box: resolution is honest; it is the
//! *connection* to a refused address that is not admitted.
//!
//! An undeclared `allow_dns_hosts` (`None`) pins nothing. The field's
//! schema doc calls `None` "allow-all hosts", and for the *address*
//! dimensions that is exactly right — but a name grant is the one thing in
//! the egress policy that can lift another dimension's declared deny (an
//! empty `allow_subnets`), so it is earned only by an entry. Reading it the
//! other way would turn every deny-all box into a resolve-anything box,
//! which is the opposite of what NET-063 established.
//!
//! The box zone is the one carve-out (NET-072): a sibling's
//! `<box>.min.internal` resolves with no entry, because every attached
//! box's name is registered in that zone by the daemon itself — the grant
//! is the daemon's, not the box's policy's. The carve-out is the fabric
//! plane's alone, and it is exact in both directions: a zone answer is
//! admitted inside the plane and nowhere else, so a reply to a zone name
//! that carries any other address — the A records of an upstream path the
//! question reached, RFC 1918, a public host — is refused by the rebinding
//! intersection like any other infrastructure answer and pins nothing.
//!
//! And the carve-out is the *resolution's* alone: a zone answer is
//! validated by that intersection and never enters the pin table. The
//! design's admission windows come from `egress.allow_dns_hosts` matches
//! alone (§5.3), and a zone answer that became a pin would be a
//! name-scoped grant of a sibling's lease — the one thing the connect-time
//! half of NET-073 exists to refuse. A sibling is reached by a CIDR entry
//! the box declared in `allow_subnets`, and what the zone's answer grants
//! is the name's resolution, nothing more: the connection to it is decided
//! by the resolving box's own egress rules and the target's ingress ones,
//! never by a pin.
//!
//! The zone's host row is the one zone answer that never reaches the
//! intersection (NET-003): inside a box, `host.min.internal` answers with
//! the switch's NAT'd host alias — an address the infrastructure deny set
//! names in its fixed range, because it is infrastructure by design — so
//! its reply passes through, pins nothing, and warns nothing. The
//! intersection would refuse the answer the spec mandates and the limiter
//! would write a false infrastructure refusal for every box that resolves
//! the host; refusing the *reach* is right — reach over the name is local
//! reach under the box's egress rules, decided at connect by the frame
//! verdict, never by a pin — and skipping the pass keeps that verdict the
//! only decider without logging the lookup as a violation.
//!
//! What a box may then *do* with an admitted answer is the connect-time
//! conjunction (NET-073): the sibling's ingress rules beside the resolving
//! box's own egress ones.
//!
//! ## The window, and the one place this gate departs from design §5.3
//!
//! §5.3 defines the admission window as TTL-bounded — an answer holds for
//! its own TTL, floored at 600 s and capped at 24 h — where that cap is a
//! proposal in the design text. This gate ships a fixed
//! [`ADMISSION_WINDOW`] instead, as a deliberate deviation toward the tight
//! side, and names its reason:
//!
//! * A TTL-bounded window hands the *duration* of the box's grant to the
//!   upstream zone's TTL — a value the box's policy does not control and a
//!   rebinding-controlled zone can set to the cap. The fixed window keeps
//!   the duration in the box host, whatever the answer says about itself.
//! * §5.3's floor alone would double the reach every answer holds here.
//! * What the floor buys — covering the gap between resolution and use,
//!   and an application-level resolver cache outliving the box's own — is
//!   covered for established flows by the retention above, and for new
//!   connections by re-resolution: the box's libc holds no DNS cache, so
//!   every new `getaddrinfo` rides the relay again and re-admits. The one
//!   case the floor covers that this gate does not is an application that
//!   caches an answer for longer than five minutes and then opens a new
//!   connection to it; that connection is refused the way every undeclared
//!   destination is, and the application's retry re-resolves.
//!
//! ## Known loose ends, named so nobody has to re-derive them
//!
//! * The forward NODATA of NET-136 carries no SOA in its authority section,
//!   deliberately. An SOA is a statement by the zone's authority, and this
//!   gate is authoritative for no forward zone — there is no record it
//!   could honestly carry. The same crate's box-zone answerer does add one
//!   to every negative ([`super::answerer`], NET-124), because *it* owns
//!   its zone and because the host resolver it serves must cache the
//!   negative; the gate's empty answer serves the box's own resolver
//!   stack, which holds no cache to warm (the same fact the window's
//!   rationale rests on), so the omission costs one more relay ride per
//!   lookup and asserts no authority the gate lacks. Borrowing the
//!   answerer's SOA would not close that gap but lie in it: the reply is
//!   already non-authoritative (`Metadata::response_from_request` clears
//!   the AA bit), and RFC 2308's negative answer carries the SOA of the
//!   zone holding the *asked* name — so `min.internal`'s SOA on a
//!   `github.com` answer is a record its owner does not cover, one a
//!   caching resolver either discards (back to no negative cache) or
//!   treats as a broken reply, which is a worse outcome than the honest
//!   empty answer that keeps `getaddrinfo` degrading to IPv4.
//! * Reply matching here is loose, and the source check is the whole defence
//!   this gate keeps: it reads a reply's first question for the name and
//!   nothing else — not the query id, not the qtype, and not whether the box
//!   ever asked the question. A forged reply from the resolver's address —
//!   hairpinned through the switch by a peer — could pin an
//!   attacker-chosen address, and that defence is the relay's own
//!   source-address check (NET-084), which is what stops any non-lease
//!   source from imitating the resolver; until it is in force, this gate
//!   inherits that hole rather than widening it, since it admits nothing
//!   the box could not already have reached by resolving through the real
//!   resolver. The deciding copy does not share it: the host-side table
//!   above records each of the box's own outstanding queries on its egress
//!   leg — the question, the transaction id, and the port the query left
//!   from — and a reply pins there only by answering one, consuming the
//!   entry, so a forged or replayed reply pins nothing on the host; its
//!   entrance is closed there too, where a reply-shaped frame on the
//!   guest→switch leg is decided like any other frame and pins nothing.
//!   This gate keeps the loose match as the precision copy: it adds no
//!   per-query state of its own, and on a VM-backed host the reach a reply
//!   buys is the host's decision to make, not this one's.
//! * DNS over TCP is not carried. A deny-all box's TCP to the resolver is
//!   dropped by the frame verdict, so a `TC=1` answer cannot be retried
//!   over TCP and that resolution fails. Not a rebinding vector — the gate
//!   admits nothing on the TCP path — but a resolution failure this module
//!   records rather than fixes: the UDP datagram is the only DNS path v1
//!   carries, and the one the gate knows how to read.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, Metadata, Query, ResponseCode};
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{Name, RData, Record, RecordType};

use super::policy::PolicyWarnLimiter;
use super::switch::L4Packet;
use boxes::core::egress::{self, EgressRules, InfrastructureDenySet};

/// The port DNS is served on: the resolver's destination port on the query
/// leg and its source port on the reply leg.
const DNS_PORT: u16 = 53;

/// The `component` field every DNS-gate log line carries, matching the
/// answerer's `zone-answerer` convention.
const COMPONENT: &str = "dns-gate";

/// The admission window NET-066 admits one resolution's addresses for.
///
/// The window is not the rebinding defense — the intersection is: a denied
/// range is refused the moment it is answered, whenever that happens. The
/// window only bounds *staleness*, and its shape follows from what the box's
/// own resolver stack does: the box's libc holds no DNS cache of its own, so
/// every `getaddrinfo` rides the relay again and re-admits the addresses it
/// connects to. What the window has to cover on its own is the gap between
/// a resolution and the connection that uses it — a real toolchain's
/// resolve-then-connect (and the retry of a dropped idle connection) fits
/// comfortably inside five minutes, the system's other short-expiry window
/// (BEP-007's renewal boundary), without keeping a box's long-dead
/// resolutions reachable for the rest of its uptime.
///
/// It is a *fixed* window where design §5.3's is TTL-bounded (floored at
/// 600 s, capped at 24 h); the module doc states that departure and its
/// reason. An established flow does not depend on it at all — see
/// [`admits_flow`].
///
/// This leg does not own the number: both admission tables hold the same
/// window, and both read it from the one place it lives,
/// [`boxes::core::egress::DNS_ADMISSION_WINDOW`], so a pin can never
/// outlive its window on one leg while it lives on in the other.
pub(crate) const ADMISSION_WINDOW: Duration = boxes::core::egress::DNS_ADMISSION_WINDOW;

/// Design §5.3's cap on a name's admitted addresses: at most this many per
/// name per family, fail closed. A reply whose A records run past the cap
/// has its tail refused, so a hostile or pathological answer cannot grow
/// the box's grant one address at a time. The cap counts what a name
/// *holds*: an admission whose window has passed is released before the
/// cap is spent, so a name whose resolved address set rotates keeps its
/// grant, and the table stays proportionate to the box's declared names
/// rather than to what its resolver chose to say. Only IPv4 addresses are
/// ever admitted here (AAAA is answered NODATA, NET-136), so the family
/// half of the cap is the IPv4 half alone.
///
/// Both admission tables hold the same cap, read from
/// [`boxes::core::egress::DNS_MAX_ADDRESSES_PER_NAME`].
const MAX_ADDRESSES_PER_NAME: usize = boxes::core::egress::DNS_MAX_ADDRESSES_PER_NAME;

/// Sweep expired admissions once the table crosses this many entries — the
/// per-box backstop behind the per-name cap, bounding memory without a
/// background timer (the conntrack's pattern). It is the *table's* bound:
/// `admit` already releases a name's expired entries when it counts that
/// name's cap, so what reaches this threshold is the entries of names
/// that stopped resolving.
const ADMISSION_SWEEP_AT: usize = 4096;

/// TCP FIN: the box's half-close, the end of its outbound use of a flow.
const TCP_FIN: u8 = 0x01;
/// TCP RST: an abortive end of a flow.
const TCP_RST: u8 = 0x04;

/// How long an established flow keeps its pinned destination with no frame
/// riding it (design §5.3): the retention's one staleness bound, enforced at
/// every lookup — the conntrack's pattern, `UdpConntrack::allows_ingress` in
/// `super::switch`, which reads its TTL on every lookup — and not only by the
/// sweep under table pressure. A day is past any live transport's keep-alive
/// interval and past every retransmission schedule, so an idle day is a flow
/// that ended without a FIN — and it is the only release a UDP flow ever
/// gets, since UDP carries no close signal for [`admits_flow`] to read
/// (`tcp_flags` is zero for it). The bound exists so a flow the box leaked
/// cannot hold its pin for the rest of the box's uptime, which ends the whole
/// table anyway.
///
/// Both admission tables hold the same retention cap, read from
/// [`boxes::core::egress::DNS_FLOW_IDLE_CAP`].
const FLOW_IDLE_CAP: Duration = boxes::core::egress::DNS_FLOW_IDLE_CAP;

/// Sweep idle flows once the table crosses this many entries: the bound's
/// *memory* half, reclaiming entries no frame ever comes back to look up.
/// The *staleness* half is [`FLOW_IDLE_CAP`], checked at lookup, so this
/// sweep only decides when the table is walked, never what it admits (the
/// conntrack's pattern again).
const FLOW_SWEEP_AT: usize = 4096;

/// Largest DNS datagram the gate reads — the answerer's bound: a DNS message
/// fits far below it, and a larger datagram is ignored rather than buffered
/// unbounded.
const MAX_DATAGRAM: usize = 4096;

/// One admitted address: the name whose resolution admitted it — §5.3's
/// cap is per name, so the owner is what the cap counts — and the instant
/// its window ends.
struct Admission {
    name: Arc<str>,
    expires: Instant,
}

/// The identity of one flow the box opened through a pin: the transport,
/// the destination, and the two ports. The source address is the box's own
/// lease — the one address the relay moves for it — so the ports are what
/// tells two flows to the same destination apart.
#[derive(Hash, PartialEq, Eq)]
struct FlowKey {
    /// The flow's IPv4 protocol number.
    proto: u8,
    /// The flow's source port, `0` when the transport has none.
    src_port: u16,
    /// The destination the pin admitted.
    dst: [u8; 4],
    /// The flow's destination port, `0` when the transport has none.
    dst_port: u16,
}

/// One box's DNS-pinned admission state, built at attach and shared between
/// the relay's two legs through the [`super::switch::BoxGate`]: the
/// egress leg asks it what an undeclared-destination drop may be lifted for
/// and hands it the box's queries, the ingress leg hands it the resolver's
/// replies.
pub(crate) struct DnsGate {
    /// The names the box's `egress.allow_dns_hosts` declared, normalized to
    /// the form DNS names are matched in; `None` when the box declared no
    /// names, which pins nothing (see the module doc).
    names: Option<HashSet<String>>,
    /// Whether the box's egress is the deny-all shape
    /// ([`boxes::EgressPolicy::admits_nothing`]): its refusal (NET-141)
    /// reads the box zone as the switch's own, narrower match, so the apex
    /// and a zone suffix not in exact lowercase are refused too.
    deny_all: bool,
    /// The box's compiled egress rules: the subnet dimensions the
    /// intersection reads, and the resolver's address both legs gate on.
    rules: EgressRules,
    /// The infrastructure deny set the intersection subtracts from every
    /// answer (design §5.3, NET-067).
    infrastructure: InfrastructureDenySet,
    /// The subnet's host-alias address — the answer the zone's host row
    /// (`host.min.internal`, NET-003) carries inside a box, and the one
    /// the deny set above names in its fixed range, because the alias is
    /// infrastructure by design. The row's reply never reaches the
    /// intersection ([`Self::observe_response`]): the mandated answer would
    /// be refused and warned as infrastructure, while the reach it grants
    /// was never the intersection's to give — reach over the name is local
    /// reach under the box's own egress rules, decided at connect by the
    /// frame verdict, never by a pin.
    host_alias: [u8; 4],
    /// The addresses admitted by resolution, each with the name that
    /// admitted it — §5.3's cap is per name, so the owner is what the cap
    /// counts — and the instant its window ends.
    admitted: Mutex<HashMap<[u8; 4], Admission>>,
    /// The flows the box opened through a pin — established while the
    /// window held, retained past it until the flow ends — each with the
    /// instant its last frame rode it (the idle bound's clock).
    flows: Mutex<HashMap<FlowKey, Instant>>,
    /// The admission window, [`ADMISSION_WINDOW`] in production. A field so
    /// the relay-level proof of the retention can shrink it: expiry cannot
    /// be observed in a test that would have to wait five minutes.
    window: Duration,
    /// The flow idle cap, [`FLOW_IDLE_CAP`] in production. A field for the
    /// same reason as [`Self::window`]: the release of an idle flow cannot
    /// be observed in a test that would have to wait a day for it.
    flow_idle_cap: Duration,
<<<<<<< HEAD
    /// The box's switch IP: the `switch_addr` of this gate's debug lines,
    /// the R2.7 refusal warning's `session_id`, and the limiter's key.
    label: String,
    /// The session's rate limiter, the same instance the frame-drop
    /// warnings emit through: one limiter and one warn log per session
    /// gate, but not one bucket — the drops key their rate limit by rule
    /// alone, this gate's refusals by rule and name
    /// ([`PolicyWarnLimiter::warn_dns_refusal`]). The refusal warning for an
    /// unmatched name does not use it: see [`Self::refused`].
=======
    /// The box's switch IP: the `switch_addr` and `box_id` of log lines and the limiter's key.
    label: String,
    /// The box's limiter, shared with the frame-drop warnings. Drops key their rate limit by rule alone, this
    /// gate's refusals by rule and name ([`PolicyWarnLimiter::warn_dns_refusal`]). The refusal warning for an
    /// unmatched name does not use it.
>>>>>>> c21394f (refactor(minimald,minimal,mfile): admit a create from its spec, not from the creating verb (#4268))
    limiter: Arc<PolicyWarnLimiter>,
    /// The refusal warning's window (NET-141): each refused name is logged
    /// once a window, up to a bound of names per box.
    refused: Mutex<RefusedNames>,
    /// The box's record of the names it was refused (NET-172), which
    /// `min box show <box> --network` reads. `None` for a gate with no box
    /// id to keep it under (a task's relay, a test's gate). Set by
    /// [`Self::set_refused_name_log`].
    refused_log: Option<Arc<super::refused_names::RefusedNameLog>>,
    /// The names this box's queries are steered to the Box Egress Proxy for
    /// (BEP-062, BEP-078), or `None` when the box's steering is not `dns`
    /// or `both`. Set by [`Self::with_steering`].
    steering: Option<Steered>,
}

/// One box's DNS steering: the credentialed names, the proxy's address on
/// the box's switch, and the proxy's listener state.
struct Steered {
    /// The credentialed names, normalized as [`normalized`] writes them.
    names: HashSet<String>,
    /// The proxy's address, the one A answer a steered name gets.
    proxy: Ipv4Addr,
    /// Whether the proxy's listener is live: a steered A lookup while it is
    /// down is answered SERVFAIL, never forwarded (BEP-062).
    listener: super::dns::ProxyListenerState,
}

/// The TTL of the A answer a steered name gets. Short, so a box's resolver
/// stack asks again soon and a listener that went down fails closed at the
/// next lookup.
const STEERED_TTL: u32 = 30;

/// The rate-limit key prefix of the SERVFAIL warning for a steered name.
const STEERED_SERVFAIL_RULE: &str = "bep-steered-servfail";

/// The window over which the refusal warning logs each refused name once
/// (NET-141): the same minute the frame-drop warnings use.
const UNMATCHED_REFUSED_WINDOW: Duration = Duration::from_secs(60);

/// How many distinct refused names one box logs in one window. The box
/// chooses the names, so the set of names already logged is bounded: a name
/// past the bound is counted, and the count is one line when the window ends.
const UNMATCHED_REFUSED_NAMES: usize = 256;

/// What the refusal warning does for one refused name.
#[derive(Debug, PartialEq, Eq)]
enum RefusedLine {
    /// The first refusal of this name in the window: log the name.
    Log,
    /// The name was logged in this window already.
    Repeat,
    /// The window holds [`UNMATCHED_REFUSED_NAMES`] names already: the
    /// refusal is counted, not logged.
    PastBound,
}

/// One box's refusal-warning window: the names logged since `start`, and
/// how many refusals came for names past the bound.
#[derive(Debug)]
struct RefusedNames {
    /// The box's label, the `session_id` of the count line.
    label: String,
    start: Instant,
    logged: HashSet<String>,
    past_bound: u64,
}

impl RefusedNames {
    fn new(label: &str, now: Instant) -> Self {
        Self {
            label: label.to_string(),
            start: now,
            logged: HashSet::new(),
            past_bound: 0,
        }
    }

    /// Decides the line for a refusal of `name` at `now`. When `now` is past
    /// the window, the window starts again, and the count of the window that
    /// ended is returned beside the decision when it is not zero.
    fn refuse(&mut self, name: &str, now: Instant) -> (RefusedLine, Option<u64>) {
        let mut ended = None;
        if now.duration_since(self.start) >= UNMATCHED_REFUSED_WINDOW {
            ended = self.restart(now);
        }
        let line = if self.logged.contains(name) {
            RefusedLine::Repeat
        } else if self.logged.len() < UNMATCHED_REFUSED_NAMES {
            self.logged.insert(name.to_string());
            RefusedLine::Log
        } else {
            self.past_bound += 1;
            RefusedLine::PastBound
        };
        (line, ended)
    }

    /// Starts a new window at `now`, and returns the count of refusals past
    /// the bound in the window that ended, when it is not zero.
    fn restart(&mut self, now: Instant) -> Option<u64> {
        let ended = std::mem::take(&mut self.past_bound);
        self.logged.clear();
        self.start = now;
        (ended > 0).then_some(ended)
    }
}

impl Drop for RefusedNames {
    /// The count of the last window is logged when the box's gate goes, so
    /// a box that stops asking still has its count in the log.
    fn drop(&mut self) {
        if self.past_bound > 0 {
            warn_refused_past_bound(&self.label, self.past_bound);
        }
    }
}

/// The one line per window that counts the refusals for names past the
/// per-box bound (NET-141).
fn warn_refused_past_bound(label: &str, count: u64) {
    tracing::warn!(
        component = COMPONENT,
        session_id = %label,
        refused_not_logged = count,
        name_bound = UNMATCHED_REFUSED_NAMES,
        "answered NXDOMAIN for more names than the per-box log bound in one minute; \
         these refusals were counted, not logged by name"
    );
}

/// A DNS wire name in the form the allowlist matches: ASCII-lowercased,
/// with the root dot stripped — `github.com` for `GitHub.com.`.
fn normalized(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    lowered.strip_suffix('.').unwrap_or(&lowered).to_string()
}

/// Whether the `allow_dns_hosts` of a box that admits something lets it look
/// up `host` (NET-141): the answer [`DnsGate::refuses`] gives the box's own
/// query. A box that declared no names, or the empty list, is refused nothing.
pub(crate) fn admits_name(policy: Option<&boxes::EgressPolicy>, host: &str) -> bool {
    let Some(names) = policy
        .and_then(|policy| policy.allow_dns_hosts.as_ref())
        .filter(|names| !names.is_empty())
    else {
        return true;
    };
    let host = normalized(host);
    names.iter().any(|name| normalized(name) == host) || super::dns::is_zone_name(&host)
}

/// The SOA record an NXDOMAIN for a name off the box's allow list cites
/// (NET-141, NET-079): [`boxes::core::zone_answer::out_of_zone_soa`] on the
/// wire. Its owner is the root, so it covers the asked name, and its 15 s
/// minimum bounds how long the box's resolver caches the negative.
pub(crate) fn out_of_zone_soa_record() -> Record {
    let fields = boxes::core::zone_answer::out_of_zone_soa();
    let name = |n: &str| Name::from_utf8(n).expect("the out-of-zone SOA names parse");
    let timer = |secs: u32| i32::try_from(secs).expect("the SOA timers fit an i32");
    // `SOA` is `#[non_exhaustive]`, so the constructor is the only way in.
    let soa = SOA::new(
        name(fields.mname),
        name(fields.rname),
        fields.serial,
        timer(fields.refresh),
        timer(fields.retry),
        timer(fields.expire),
        fields.minimum,
    );
    Record::from_rdata(name(fields.owner), fields.ttl, RData::SOA(soa))
}

/// Whether a deny-all box's question names something the switch's resolver
/// answers itself rather than sending on to the host's resolvers: a name
/// strictly below the zone apex whose last labels are the zone's, byte for
/// byte. gvproxy matches the zone by a case-sensitive suffix on the name's
/// presentation form, so it forwards `x.MIN.INTERNAL` and the apex itself
/// upstream; both are refused here. The case of the labels below the zone
/// does not matter, and a label holding an escaped dot is one label.
pub(crate) fn answered_on_the_switch(name: &Name) -> bool {
    Name::from_ascii(super::dns::HOSTNAME_SUFFIX)
        .is_ok_and(|zone| zone.zone_of_case(name) && name.num_labels() > zone.num_labels())
}

/// Whether `question` names the box zone (NET-072) in any case, the apex
/// included: the gate's own, wider match, read beside
/// [`answered_on_the_switch`] to find the zone names the switch's resolver
/// would send on to the host's resolvers.
///
/// The match is on the parsed name's labels, as [`answered_on_the_switch`]'s
/// is, so the two agree on every name a box can send: a label below the
/// zone holding a non-ASCII byte is still the zone.
fn in_zone(question: &Query) -> bool {
    Name::from_ascii(super::dns::HOSTNAME_SUFFIX).is_ok_and(|zone| zone.zone_of(question.name()))
}

impl DnsGate {
    /// Builds one box's gate at attach: the names its policy declared
    /// (normalized), the compiled egress rules the intersection reads, the
    /// switch's infrastructure deny set, the subnet's host-alias address
    /// (the answer the zone's host row carries, NET-003 — the one address
    /// the deny set names that the gate passes through without a refusal),
    /// and the session's shared limiter.
    pub(crate) fn new(
        label: &str,
        policy: Option<&boxes::EgressPolicy>,
        rules: EgressRules,
        infrastructure: InfrastructureDenySet,
        host_alias: [u8; 4],
        limiter: Arc<PolicyWarnLimiter>,
    ) -> Self {
        Self {
            names: policy
                .and_then(|policy| policy.allow_dns_hosts.as_ref())
                .map(|hosts| hosts.iter().map(|host| normalized(host)).collect()),
            deny_all: policy.is_some_and(boxes::EgressPolicy::admits_nothing),
            rules,
            infrastructure,
            host_alias,
            admitted: Mutex::new(HashMap::new()),
            flows: Mutex::new(HashMap::new()),
            window: ADMISSION_WINDOW,
            flow_idle_cap: FLOW_IDLE_CAP,
            label: label.to_string(),
            limiter,
            refused: Mutex::new(RefusedNames::new(label, Instant::now())),
            refused_log: None,
            steering: None,
        }
    }

    /// Steers this box's lookups of the credentialed names to the Box Egress
    /// Proxy (BEP-062, BEP-078), when `policy` declares a credentialed
    /// upstream and its steering resolves to `dns` or `both`. Any other box
    /// is returned unchanged.
    ///
    /// `module_hosts` is the credential module's host set, `proxy` the
    /// proxy's address on the box's switch, and `listener` the proxy's
    /// listener state the switch shares. A steered name is answered here and
    /// never forwarded: an A lookup gets `proxy` while the listener is live
    /// and SERVFAIL while it is down, and every other record type gets
    /// NODATA.
    #[must_use]
    pub(crate) fn with_steering(
        mut self,
        policy: &boxes::BoxPolicy,
        module_hosts: &[&str],
        proxy: Ipv4Addr,
        listener: super::dns::ProxyListenerState,
    ) -> Self {
        let steered = policy
            .credentialed_upstream
            .as_ref()
            .is_some_and(|upstream| upstream.bep.resolved_steering().needs_resolver());
        self.steering = steered.then(|| Steered {
            names: module_hosts.iter().map(|host| normalized(host)).collect(),
            proxy,
            listener,
        });
        self
    }

    /// Keeps every name this gate refuses (NET-141) in `log`, the box's
    /// record that `min box show <box> --network` reads (NET-172).
    pub(crate) fn set_refused_name_log(&mut self, log: Arc<super::refused_names::RefusedNameLog>) {
        self.refused_log = Some(log);
    }

    /// Whether `question` asks for a name this box's lookups are steered for.
    fn steers(&self, question: &Query) -> bool {
        self.steering.as_ref().is_some_and(|steering| {
            steering
                .names
                .contains(&normalized(&question.name().to_lowercase().to_string()))
        })
    }

    /// Shrinks the admission window. A test hook for the one proof that
    /// needs it: the relay-level proof that an established flow outlives
    /// the window cannot be written against a five-minute window.
    #[cfg(test)]
    pub(crate) fn shrink_window(&mut self, window: Duration) {
        self.window = window;
    }

    /// Shrinks the flow idle cap — the window hook's twin, for the proofs
    /// that an established flow is *released* by idleness: a flow that
    /// went idle past the cap loses its pin, which cannot be written
    /// against a day-long one.
    #[cfg(test)]
    pub(crate) fn shrink_flow_idle_cap(&mut self, cap: Duration) {
        self.flow_idle_cap = cap;
    }

    /// Whether `name` is one whose replies this gate processes: a name the
    /// box's `allow_dns_hosts` declared, or a box-zone name (NET-072), where
    /// every attached box's name is registered by the daemon itself so a
    /// sibling resolves with no entry of the box's own. Processing is not
    /// pinning — a declared name's answers are pinned for their window
    /// (§5.3), while a zone answer is validated and never pinned (see the
    /// module doc).
    fn allows_name(&self, name: &str) -> bool {
        self.names
            .as_ref()
            .is_some_and(|names| names.contains(name))
            || super::dns::is_zone_name(name)
    }

    /// Whether `question` asks for a name NET-141 refuses: the box declared
    /// `allow_dns_hosts`, the list does not match the name (the matcher
    /// [`Self::allows_name`] admits answers by), and the name is outside the
    /// box zone. A deny-all box reads the zone as the switch's own, narrower
    /// match ([`answered_on_the_switch`]), so the apex and a zone suffix not
    /// in exact lowercase are refused too. Any other box reads the wider
    /// match ([`in_zone`]) and leaves those names to the NXDOMAIN rule. A box
    /// that declared no names, or declared the empty list without the
    /// deny-all shape, is refused nothing here.
    fn refuses(&self, question: &Query) -> bool {
        // An empty list refuses only in the deny-all shape. A box that
        // declared no names but admits subnets (`--allow-subnets 0.0.0.0/0`
        // alone) keeps its forwarding.
        let Some(names) = self
            .names
            .as_ref()
            .filter(|names| self.deny_all || !names.is_empty())
        else {
            return false;
        };
        if names.contains(&normalized(&question.name().to_lowercase().to_string())) {
            return false;
        }
        if self.deny_all {
            !answered_on_the_switch(question.name())
        } else {
            !in_zone(question)
        }
    }

    /// The egress leg, NET-141, NET-006 and NET-136: whether the datagram
    /// the box sent to `dst` is a query to this box's resolver that the
    /// relay answers itself, and if so the reply to write back toward the
    /// box instead of forwarding the query — `None` means "not mine;
    /// forward". Every rule reads every question, not only the first, so a
    /// name in front cannot carry a second one out.
    ///
    /// In order: a query from a box with an allow list is answered NXDOMAIN
    /// citing the root-owned SOA, whatever its record type, when any name it asks is one the list does
    /// not match and is outside the box zone ([`Self::refuses`]; NET-141).
    /// Each refusal writes one rate-limited warning that names the box and
    /// the name. Any box's query naming
    /// the zone in a form the switch would send upstream — the apex, or a
    /// zone suffix not in exact lowercase — is answered NXDOMAIN (NET-006).
    /// Then a query is answered NODATA when any question is an AAAA, HTTPS
    /// or SVCB (NET-136), or a zone name of any type but A (NET-006), since
    /// the switch answers only a zone A itself. A query that holds a steered
    /// A question skips that NODATA rule and goes to the steered rule
    /// (BEP-062), so its A question is never answered NODATA.
    ///
    /// `None` is also the answer for anything that does not parse as a
    /// standard query: forwarding stays the default on every failure, so a
    /// malformed or truncated datagram is decided by the resolver it was
    /// addressed to, not invented an answer for here.
    pub(crate) fn intercept_query(&self, dst: &SocketAddrV4, datagram: &[u8]) -> Option<Vec<u8>> {
        if dst.ip().octets() != self.rules.resolver() || dst.port() != DNS_PORT {
            return None;
        }
        if datagram.len() > MAX_DATAGRAM {
            tracing::debug!(
                component = COMPONENT,
                switch_addr = %self.label,
                n = datagram.len(),
                "ignoring an oversized DNS query at the relay"
            );
            return None;
        }
        let query = match Message::from_vec(datagram) {
            Ok(query) => query,
            Err(error) => {
                tracing::debug!(
                    component = COMPONENT,
                    switch_addr = %self.label,
                    %error,
                    "forwarding an unparseable DNS query"
                );
                return None;
            }
        };
        if query.metadata.message_type != MessageType::Query {
            return None;
        }
        if let Some((question, rcode)) = self.decide(&query) {
            // A steered A question outranks the NODATA rule (BEP-062): the
            // query goes to the steered rule, so the A fails closed while the
            // proxy is down. The allow-list and zone NXDOMAIN rules still come first.
            let steered_a = rcode == ResponseCode::NoError
                && query
                    .queries
                    .iter()
                    .any(|q| q.query_type() == RecordType::A && self.steers(q));
            if !steered_a {
                let name = normalized(&question.name().to_lowercase().to_string());
                let rtype = question.query_type();
                // The question NET-141 refuses is the one `decide` checks
                // first, so an NXDOMAIN whose question it refuses is the
                // refusal, never the zone's own NXDOMAIN.
                if rcode == ResponseCode::NXDomain && self.refuses(&question) {
                    self.warn_refused(&name, rtype);
                    return self.answer_cited(
                        query,
                        rcode,
                        &name,
                        rtype,
                        Some(out_of_zone_soa_record()),
                    );
                }
                return self.answer(query, rcode, &name, rtype);
            }
        }
        self.answer_steered(query)
    }

    /// The reply for a query that asks for a steered name (BEP-062), or
    /// `None` when no question in it does. Read after [`Self::decide`], so
    /// its allow-list and zone NXDOMAIN rules come first. Its NODATA rule also comes
    /// first, except for a query that holds a steered A question: a query of
    /// only AAAA, HTTPS or SVCB questions of steered names is answered
    /// NODATA there (BEP-078).
    ///
    /// A steered query is never forwarded. While the proxy's listener is
    /// down it is answered SERVFAIL, and a rate-limited warning names the
    /// name and the box. While the listener is live, each steered A question
    /// is answered with the proxy's address, and a steered question of any
    /// other type gets no answer. A query that mixes a steered question with
    /// an unsteered one is answered SERVFAIL: forwarding it would send the
    /// steered name to real DNS, and a partial answer would leave the other
    /// question unanswered with no error.
    fn answer_steered(&self, query: Message) -> Option<Vec<u8>> {
        let steering = self.steering.as_ref()?;
        let question = query.queries.iter().find(|q| self.steers(q))?.clone();
        let name = normalized(&question.name().to_lowercase().to_string());
        if query.queries.iter().any(|q| !self.steers(q)) {
            return self.answer(query, ResponseCode::ServFail, &name, question.query_type());
        }
        if !steering.listener.is_live() {
            let key = format!("{STEERED_SERVFAIL_RULE}:{name}");
            if self
                .limiter
                .should_warn_at(&self.label, &key, Instant::now())
            {
                tracing::warn!(
                    component = COMPONENT,
                    session_id = %self.label,
                    name = %name,
                    "answered SERVFAIL for a steered name: the Box Egress Proxy is not listening"
                );
            }
            return self.answer(query, ResponseCode::ServFail, &name, question.query_type());
        }
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.metadata = Metadata::response_from_request(&query.metadata);
        reply.metadata.response_code = ResponseCode::NoError;
        for q in query.queries.iter().filter(|q| self.steers(q)) {
            if q.query_type() == RecordType::A {
                reply.add_answer(hickory_proto::rr::Record::from_rdata(
                    q.name().clone(),
                    STEERED_TTL,
                    RData::A(hickory_proto::rr::rdata::A(steering.proxy)),
                ));
            }
        }
        reply.add_queries(query.queries);
        tracing::debug!(
            component = COMPONENT,
            switch_addr = %self.label,
            name,
            query_type = ?question.query_type(),
            proxy = %steering.proxy,
            "answered a steered lookup with the Box Egress Proxy's address"
        );
        reply.to_vec().ok()
    }

    /// The answer the relay writes itself for `query`, with the question
    /// that decided it — the one the log line names — or `None` to forward
    /// it. Every question is read, not only the first: the switch's resolver
    /// walks them all, so a name behind the first would otherwise ride a
    /// query the first one let through.
    fn decide(&self, query: &Message) -> Option<(Query, ResponseCode)> {
        let questions = || query.queries.iter();
        // NXDOMAIN citing the root SOA (NET-141): answered here, so no
        // resolver beyond this one ever sees the name. Not REFUSED: glibc
        // reads REFUSED as a temporary failure (EAI_AGAIN), and clients
        // retry it. The SOA's 15 s minimum bounds the negative cache.
        if let Some(q) = questions().find(|q| self.refuses(q)) {
            return Some((q.clone(), ResponseCode::NXDomain));
        }
        // NXDOMAIN (NET-006): a zone name the switch's resolver would send
        // on to the host's resolvers — the apex, or a zone suffix not in
        // exact lowercase — is answered here, so no zone name is ever
        // answered from off the machine.
        if let Some(q) = questions().find(|q| in_zone(q) && !answered_on_the_switch(q.name())) {
            return Some((q.clone(), ResponseCode::NXDomain));
        }
        // NODATA (NET-136, NET-006): an AAAA, HTTPS or SVCB question, or a
        // zone name's question of any type but A — the switch's resolver
        // answers a zone A itself and sends every other type on to the
        // host's resolvers. Every name a deny-all box has left here is in
        // the zone, so its query is forwarded only when every question is A.
        questions()
            .find(|q| {
                let rtype = q.query_type();
                matches!(
                    rtype,
                    RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB
                ) || (rtype != RecordType::A && in_zone(q))
            })
            .map(|q| (q.clone(), ResponseCode::NoError))
    }

    /// The refusal's one rate-limited line (NET-141): the box and the name it
    /// asked for that its allow list does not match. Each name is logged
    /// once a window ([`RefusedNames`]), so a burst for one name does not
    /// silence any other name, and the names held stay bounded per box.
    ///
    /// Every refusal is also counted in the box's record (NET-172), and the
    /// refusal the line names is reported to the VM host daemon's audit
    /// log, under the line's own rate limit, as a refused flow's is.
    fn warn_refused(&self, name: &str, rtype: RecordType) {
        if let Some(log) = &self.refused_log {
            log.record(name, &rtype.to_string(), super::refused_names::unix_now());
        }
        let (line, ended) = self
            .refused
            .lock()
            .expect("refused-names mutex poisoned")
            .refuse(name, Instant::now());
        if let Some(count) = ended {
            warn_refused_past_bound(&self.label, count);
        }
        if line == RefusedLine::Log {
            tracing::warn!(
                component = COMPONENT,
                session_id = %self.label,
                name = %name,
                query_type = ?rtype,
                answer = "NXDOMAIN",
                "answered NXDOMAIN for a name the box's allow_dns_hosts does not match; \
                 the query was not forwarded"
            );
            crate::net::listeners::report_refused_name(
                Ipv4Addr::from(self.rules.lease()),
                name,
                &rtype.to_string(),
            );
        }
    }

    /// The reply the relay writes back for `query` instead of forwarding it:
    /// `rcode`, every question echoed back, no answers, and the query's id,
    /// so the box's resolver stack matches the reply to its own query. The
    /// log line names `name` and `rtype`, the question that decided `rcode`.
    fn answer(
        &self,
        query: Message,
        rcode: ResponseCode,
        name: &str,
        rtype: RecordType,
    ) -> Option<Vec<u8>> {
        self.answer_cited(query, rcode, name, rtype, None)
    }

    /// [`Self::answer`], with `soa` in the reply's authority section when
    /// there is one: the record a negative answer cites (RFC 2308).
    fn answer_cited(
        &self,
        query: Message,
        rcode: ResponseCode,
        name: &str,
        rtype: RecordType,
        soa: Option<Record>,
    ) -> Option<Vec<u8>> {
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.metadata = Metadata::response_from_request(&query.metadata);
        reply.metadata.response_code = rcode;
        reply.add_queries(query.queries);
        if let Some(soa) = soa {
            reply.add_authority(soa);
        }
        tracing::debug!(
            component = COMPONENT,
            switch_addr = %self.label,
            name,
            query_type = ?rtype,
            answer = ?rcode,
            "answered a lookup at the relay instead of forwarding it"
        );
        reply.to_vec().ok()
    }

    /// The ingress leg, NET-066 and NET-067: observes a datagram from `src`,
    /// and when it is a reply from this box's own resolver answering a query
    /// for a name the box allowed, splits its A answers by the rebinding
    /// intersection — the survivors of an ordinary name are admitted for the
    /// window, each refusal logs the name and the answer through the limiter,
    /// and a box-zone answer is validated by that same intersection and pins
    /// nothing (NET-072: the carve-out is the resolution's alone; see the
    /// module doc).
    ///
    /// Every failure mode is quiet by design: a datagram that is not from
    /// the resolver, not a reply, not parseable, or carrying no question
    /// (there is no name to match) pins nothing, and the reply itself is
    /// never kept from the box.
    pub(crate) fn observe_response(&self, src: &SocketAddrV4, datagram: &[u8], now: Instant) {
        if src.ip().octets() != self.rules.resolver() || src.port() != DNS_PORT {
            return;
        }
        if datagram.len() > MAX_DATAGRAM {
            tracing::debug!(
                component = COMPONENT,
                switch_addr = %self.label,
                n = datagram.len(),
                "ignoring an oversized DNS reply at the relay"
            );
            return;
        }
        let message = match Message::from_vec(datagram) {
            Ok(message) => message,
            Err(error) => {
                tracing::debug!(
                    component = COMPONENT,
                    switch_addr = %self.label,
                    %error,
                    "passing an unparseable DNS reply through unpinned"
                );
                return;
            }
        };
        if message.metadata.message_type != MessageType::Response {
            return;
        }
        // The question is the name the box asked for — the one thing a
        // reply can be matched to its policy by. A reply with no question
        // (some resolvers elide it, RFC 7858) fails closed: no name, no
        // pin. Matching the question rather than the answer records' own
        // names is also what makes a CNAME chain work (its A records carry
        // the chain target's name) while a forged record *owner* admits
        // nothing.
        let Some(question) = message.queries.first() else {
            return;
        };
        let asked = normalized(&question.name().to_lowercase().to_string());
        if !self.allows_name(&asked) {
            return;
        }
        // The addresses the name resolved to: every A record in the answer
        // section, whatever record owns them.
        let answers: Vec<[u8; 4]> = message
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(address) => Some(address.0.octets()),
                _ => None,
            })
            .collect();
        // The zone's host row (NET-003) is the one zone answer that names an
        // infrastructure address by design: inside a box, `host.min.internal`
        // answers with the switch's NAT'd host alias, which the deny set's
        // fixed range names — so the intersection would refuse the mandated
        // answer and the limiter would write a false infrastructure refusal
        // for every box that resolves the host. The row's reply skips the
        // pass entirely: it passes through (as every reply does), pins
        // nothing, warns nothing — the reach it grants was never the
        // intersection's to give (see the module doc). A reply to the row's
        // name that carries any other address is not the row, and the
        // intersection refuses it below like any other subverted zone answer.
        if asked == super::switch::HOST_MIN_INTERNAL
            && answers.iter().all(|answer| *answer == self.host_alias)
        {
            return;
        }
        let zone = super::dns::is_zone_name(&asked);
        let split = egress::rebinding_intersection(
            &answers,
            zone,
            self.rules.allow_subnets(),
            self.rules.deny_subnets(),
            &self.infrastructure,
        );
        // A zone answer is validated by the intersection above — each
        // refusal below is logged like any other — and never pinned: the
        // carve-out is the resolution's alone (NET-072), and reach to a
        // sibling is the connect-time conjunction's to give (NET-073),
        // decided by the box's declared subnets, never by a name's answer.
        // An ordinary name's survivors keep their §5.3 window.
        if zone {
            if !split.admitted.is_empty() {
                let addresses: Vec<Ipv4Addr> =
                    split.admitted.iter().copied().map(Ipv4Addr::from).collect();
                tracing::debug!(
                    component = COMPONENT,
                    switch_addr = %self.label,
                    name = %asked,
                    ?addresses,
                    "validated a box-zone answer; it pins nothing, reach is decided at connect"
                );
            }
        } else {
            self.admit(&asked, &split.admitted, now);
        }
        for (address, refusal) in split.refused {
            self.limiter.warn_dns_refusal(
                &self.label,
                &asked,
                Ipv4Addr::from(address),
                refusal.rule(),
            );
        }
    }

    /// Admits `addresses` — one name's surviving answers — until
    /// `now` + the admission window, with the window's one debug line: the
    /// name, the addresses, and how long they hold (the bundle's daemon log
    /// tail carries every admission this way).
    ///
    /// §5.3's cap is enforced here: a name holds at most
    /// [`MAX_ADDRESSES_PER_NAME`] addresses at once, counted over the *live*
    /// admissions it owns — the ones whose window has passed are released
    /// below, before the cap is spent — so answers past the cap are refused
    /// (fail closed), a name whose resolved address set rotates keeps its
    /// grant, and the table stays proportionate to the box's declared names
    /// rather than to what its resolver chose to say. An address a *different*
    /// allowed name already admitted keeps its first owner: it is one address
    /// either way, and re-owning it would let a second name's burst evict the
    /// first's.
    fn admit(&self, name: &str, addresses: &[[u8; 4]], now: Instant) {
        if addresses.is_empty() {
            return;
        }
        let expires = now + self.window;
        let mut admitted = self
            .admitted
            .lock()
            .expect("DNS admission table mutex poisoned");
        // Release this name's expired admissions before its cap is spent: an
        // expired window admits nothing — `admits_destination` has already
        // stopped answering for it — so it must not hold the cap's room
        // either. Without this, a name whose resolved address set rotates
        // fills its cap with addresses it can no longer reach and every
        // later disjoint answer is refused as over-cap, on a table a
        // one-name box never crosses [`ADMISSION_SWEEP_AT`] on and so never
        // sweeps. The sweep stays the *table's* bound; this is the *name's*.
        admitted.retain(|_, admission| &*admission.name != name || now < admission.expires);
        // How many addresses this name still holds — §5.3's per-name cap,
        // counted where it is spent. One walk per observed reply, on a
        // table the cap keeps proportionate to the box's declared names.
        let mut held = admitted
            .values()
            .filter(|admission| &*admission.name == name)
            .count();
        let mut admitted_now = Vec::new();
        let mut over_cap = Vec::new();
        for address in addresses {
            if let Some(existing) = admitted.get_mut(address) {
                // The name answered again: refresh the window it holds for,
                // under whichever owner first admitted the address.
                existing.expires = expires;
                admitted_now.push(*address);
                continue;
            }
            if held >= MAX_ADDRESSES_PER_NAME {
                over_cap.push(Ipv4Addr::from(*address));
                continue;
            }
            held += 1;
            admitted.insert(
                *address,
                Admission {
                    name: Arc::from(name),
                    expires,
                },
            );
            admitted_now.push(*address);
        }
        if admitted.len() > ADMISSION_SWEEP_AT {
            admitted.retain(|_, admission| now < admission.expires);
        }
        if !over_cap.is_empty() {
            tracing::debug!(
                component = COMPONENT,
                switch_addr = %self.label,
                name,
                ?over_cap,
                cap = MAX_ADDRESSES_PER_NAME,
                "refused a resolved name's answers past the per-name cap"
            );
        }
        let addresses: Vec<Ipv4Addr> = admitted_now.iter().copied().map(Ipv4Addr::from).collect();
        tracing::debug!(
            component = COMPONENT,
            switch_addr = %self.label,
            name,
            ?addresses,
            window_secs = self.window.as_secs(),
            "admitted a resolved name's addresses for the window"
        );
    }

    /// Whether `dst` is an address this box resolved from an allowed name
    /// and whose window still holds at `now` — the relay's one reason to
    /// lift an undeclared-destination drop for a *new* flow (NET-066).
    pub(crate) fn admits_destination(&self, dst: [u8; 4], now: Instant) -> bool {
        let admitted = self
            .admitted
            .lock()
            .expect("DNS admission table mutex poisoned");
        admitted
            .get(&dst)
            .is_some_and(|admission| now < admission.expires)
    }

    /// Whether the egress leg may lift an undeclared-destination drop for
    /// the frame whose L4 addressing was `pkt` and whose destination is
    /// `dst` (NET-066): the destination is inside its admission window, or
    /// the frame belongs to a flow a pin already established — design §5.3's
    /// conntrack-aware retention, which is what keeps an established flow's
    /// admitted destination past window expiry until the flow ends, so a
    /// `git clone` or a long keep-alive to an allowed name is not severed at
    /// the window's edge while a *new* connection to the same address is.
    ///
    /// The first frame a pin admits establishes its flow — the window's work
    /// is done at the first segment and the flow carries itself from there —
    /// and every later frame refreshes it. The flow ends when the box sends
    /// a FIN or RST on it, whose own segment is admitted as the flow's last
    /// frame, or when [`FLOW_IDLE_CAP`] reclaims it at the lookup of the
    /// first frame to ride it after a day idle — the conntrack's pattern, so
    /// the bound holds however small the table is, and the only release a
    /// UDP flow, which carries no close signal to read, ever gets. `pkt` is
    /// `None` for a frame with no L4 header to read: no ports, no flow
    /// identity, so only the window can admit it.
    pub(crate) fn admits_flow(&self, dst: [u8; 4], pkt: Option<&L4Packet>, now: Instant) -> bool {
        let Some(pkt) = pkt else {
            return self.admits_destination(dst, now);
        };
        let key = FlowKey {
            proto: pkt.proto,
            src_port: pkt.src.port(),
            dst,
            dst_port: pkt.dst.port(),
        };
        // The flags byte is TCP's only (`parse_ipv4_l4` zeroes it for every
        // other transport), so a FIN or RST is a close exactly where one can
        // be signalled.
        let ends = pkt.tcp_flags & (TCP_FIN | TCP_RST) != 0;
        {
            let mut flows = self.flows.lock().expect("DNS flow table mutex poisoned");
            match flows.get(&key).copied() {
                // A live flow: the retention carries this frame, and the
                // frame refreshes the clock the idle bound reads.
                Some(seen) if now.duration_since(seen) < self.flow_idle_cap => {
                    if ends {
                        flows.remove(&key);
                    } else {
                        flows.insert(key, now);
                    }
                    return true;
                }
                // Idle past the cap: the flow is reclaimed here, at the
                // lookup of the frame that would have ridden it — not by the
                // sweep alone, which never runs under 4096 entries — and the
                // frame falls through to the window, which is what decides
                // whether the box may open this flow again.
                Some(_) => {
                    flows.remove(&key);
                }
                None => {}
            }
        }
        if !self.admits_destination(dst, now) {
            return false;
        }
        if ends {
            // A closing segment with no flow to end: nothing to retain, and
            // the window admits the frame itself.
            return true;
        }
        let mut flows = self.flows.lock().expect("DNS flow table mutex poisoned");
        flows.insert(key, now);
        if flows.len() > FLOW_SWEEP_AT {
            flows.retain(|_, seen| now.duration_since(*seen) < self.flow_idle_cap);
        }
        true
    }
}

#[cfg(test)]
pub(crate) mod tests {
    // `pub(crate)`: the switch's tests drive the box-zone connect proof
    // (NET-073) through the same DNS builders this module's proofs use — a
    // sibling's name has to be resolved before the conjunction it rides on
    // can be observed — so the builders are shared rather than copied, the
    // same arrangement the switch's relay harness already runs in the other
    // direction.
    use super::*;
    use crate::net::switch::tests::{
        ACK, LEASE, RelayHarness, SYN, arp_frame, egress_tcp_frame, egress_tcp_segment,
        read_framed, spawn_native_relay_with, spawn_test_relay, spawn_test_relay_with,
    };
    use crate::net::switch::udp_datagram;
    use crate::test_harness::captured_log;

    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record};
    use std::io;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use tokio::io::AsyncWriteExt;

    /// The default switch subnet's gateway: the resolver every rule set and
    /// frame below is keyed to, the one the carve-out admits and this gate
    /// watches (100.64.0.1). `pub(crate)`: the connect proof's sibling
    /// resolution is keyed to the same resolver.
    pub(crate) const RESOLVER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);

    /// The default switch subnet's host alias (its `broadcast - 1`): the
    /// address `host.min.internal` answers a box with (NET-003), the one the
    /// infrastructure deny set names in its fixed range and the host-row
    /// carve-out is keyed to — the same derivation the relay harness's gates
    /// are built with, so these fixtures and the relay-level proofs agree on
    /// what the row's answer is.
    const HOST_ALIAS: Ipv4Addr = Ipv4Addr::new(100, 64, 255, 254);

    /// The box that allows `github.com` and, by address, nothing else: TCP
    /// declared, no subnets, the one name — the proof sentence's box.
    fn github_only_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: Some(vec!["github.com".to_string()]),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// The box that allows the toolchain's remote hosts and, by address,
    /// nothing else: TCP declared, no subnets, only `egress.allow_dns_hosts`
    /// (NET-068's hostname-only allowlist).
    ///
    /// The TCP-only protocol rule does not block DNS resolution: the relay's
    /// verdict carves out UDP/53 to the resolver before it checks protocol
    /// rules (NET-079), so `allow_protocols: Some([Tcp])` still lets the box
    /// resolve every allowed name.
    fn toolchain_hosts_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: Some(
                    boxes::NET068_TOOLCHAIN_EGRESS_HOSTS
                        .iter()
                        .map(|h| (*h).to_string())
                        .collect(),
                ),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// The box that allows `github.com` over UDP: the same name-only grant as
    /// [`github_only_egress`], with the one protocol a UDP flow needs declared
    /// — the idle-bound proofs' box, since a UDP flow is the one that carries
    /// no close signal for the gate to read and so can only ever be released
    /// by idleness.
    fn github_udp_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Udp]),
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: Some(vec!["github.com".to_string()]),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// The box that allows two names and denies `10.9.9.0/24`: the
    /// denied-range refusal's box (NET-067). Two names, because the refusal
    /// log's requirement is the *name* and the answer — the log proof
    /// refuses each of them inside the limiter's interval and must hear both.
    fn denied_range_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: Some(vec!["example.com".to_string(), "other.example".to_string()]),
                deny_subnets: Some(vec!["10.9.9.0/24".to_string()]),
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// An Ethernet II + IPv4 + UDP frame carrying `payload` from
    /// `src`:`src_port` to `dst`:`dst_port`, with honest total lengths — the
    /// shape [`udp_datagram`] reads.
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
        f.push(crate::net::switch::IPPROTO_UDP);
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

    /// The Ethernet header prefix the frames above share (the verdict reads
    /// only the EtherType and the IPv4 region).
    const ETH_FRAME_PREFIX: &[u8] = &[
        0x52, 0x54, 0x00, 0x00, 0x00, 0x01, // dst MAC
        0x52, 0x54, 0x00, 0x00, 0x00, 0x02, // src MAC
        0x08, 0x00, // EtherType: IPv4
    ];

    /// A standard DNS query datagram for `name` of `rtype` (the answerer's
    /// encoder, so the gate reads exactly what a real resolver stack sends).
    pub(crate) fn dns_query(name: &str, rtype: RecordType) -> Vec<u8> {
        crate::net::answerer::encode_query(name, rtype)
    }

    /// A DNS reply datagram from the resolver: the id of a real exchange, the
    /// question echoed, and one A record per `answer`.
    pub(crate) fn dns_response(name: &str, answers: &[Ipv4Addr]) -> Vec<u8> {
        let qname = Name::from_utf8(name).expect("the query name parses");
        let mut response = Message::response(0x522a, OpCode::Query);
        response.metadata.message_type = MessageType::Response;
        response.add_query(Query::query(qname.clone(), RecordType::A));
        for address in answers {
            response.add_answer(Record::from_rdata(qname.clone(), 60, RData::A(A(*address))));
        }
        response.to_vec().expect("the reply encodes")
    }

    /// One frame as the switch side of the relay carries it: the 2-byte LE
    /// length prefix the ingress leg reads.
    pub(crate) fn wire_frame(frame: &[u8]) -> Vec<u8> {
        let mut wire = Vec::with_capacity(2 + frame.len());
        wire.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        wire.extend_from_slice(frame);
        wire
    }

    /// Reads one frame the relay wrote back toward the box, polling the
    /// nonblocking box end until it arrives: the test runtime is
    /// current-thread, so the box end is never blocked on, only polled
    /// between yields.
    pub(crate) async fn read_box_frame(harness: &RelayHarness) -> io::Result<Vec<u8>> {
        crate::net::switch::set_nonblocking(harness.box_end.as_raw_fd())?;
        let mut buf = vec![0u8; 1600];
        for _ in 0..500 {
            match (&harness.box_end).read(&mut buf) {
                Ok(n) if n > 0 => return Ok(buf[..n].to_vec()),
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no frame arrived from the relay",
        ))
    }

    /// A fresh gate over `policy`, on the default switch's resolver and
    /// infrastructure set and host alias, for the unit tests that drive the
    /// gate directly.
    fn gate_for(policy: &boxes::BoxPolicy) -> DnsGate {
        let label = LEASE.to_string();
        DnsGate::new(
            &label,
            policy.egress.as_ref(),
            boxes::core::egress::EgressRules::from_policy(
                policy.egress.as_ref(),
                RESOLVER.octets(),
                LEASE.octets(),
            ),
            InfrastructureDenySet::new(RESOLVER.octets(), HOST_ALIAS.octets()),
            HOST_ALIAS.octets(),
            Arc::new(PolicyWarnLimiter::new()),
        )
    }

    /// A fresh gate over the `github_only_egress` policy, for the unit tests
    /// that drive the gate directly.
    fn test_gate() -> DnsGate {
        gate_for(&github_only_egress())
    }

    /// Design §5.3's per-name cap: a name holds at most
    /// [`MAX_ADDRESSES_PER_NAME`] admitted addresses at once, so the tail of
    /// a reply past the cap is refused, fail closed — and a second name's
    /// addresses are admitted beside the first's, because the cap is per
    /// name, not per box. An address the table already holds is refreshed
    /// rather than counted again, so an ordinary re-resolution never pays
    /// the cap.
    #[test]
    fn admitted_addresses_are_capped_per_name() {
        let two_names = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: Some(vec!["github.com".to_string(), "second.example".to_string()]),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let gate = gate_for(&two_names);
        let now = Instant::now();

        // One reply carrying more answers than the cap.
        let burst: Vec<[u8; 4]> = (0..MAX_ADDRESSES_PER_NAME + 4)
            .map(|host| [198, 51, 100, host as u8])
            .collect();
        gate.admit("github.com", &burst, now);
        for (index, address) in burst.iter().enumerate() {
            assert_eq!(
                gate.admits_destination(*address, now),
                index < MAX_ADDRESSES_PER_NAME,
                "the cap decides answer {index}, not the window"
            );
        }

        // Re-resolving the same name refreshes what it holds — nothing is
        // counted twice — and its over-cap tail stays refused.
        let later = now + Duration::from_secs(1);
        gate.admit("github.com", &burst, later);
        assert!(
            gate.admits_destination(burst[0], later),
            "an address the table already holds is refreshed, not re-counted"
        );
        assert!(
            !gate.admits_destination(burst[MAX_ADDRESSES_PER_NAME], later),
            "the over-cap tail stays refused"
        );

        // The cap is per name: a second name's addresses are admitted
        // beside the first name's full set.
        let second: Vec<[u8; 4]> = (0u8..4).map(|host| [203, 0, 113, host]).collect();
        gate.admit("second.example", &second, later);
        for address in &second {
            assert!(
                gate.admits_destination(*address, later),
                "the cap bounds each name, not the box"
            );
        }
    }

    /// The cap is released when the window is: a name that once filled its
    /// [`MAX_ADDRESSES_PER_NAME`] and then resolves to a disjoint set after
    /// the window passes has every new address admitted, because `held`
    /// counts only what the name still holds and the expired entries are
    /// released before it is counted — not left to spend the cap until the
    /// [`ADMISSION_SWEEP_AT`] sweep, which a box with one or two names never
    /// crosses. This is the cap's "at once": a name whose resolved address
    /// set rotates — a CDN, a host that moves providers — keeps its grant,
    /// instead of becoming reachable only while its first ever-resolved
    /// addresses happen to be re-answered.
    #[test]
    fn expired_admissions_release_the_per_name_cap() {
        let gate = test_gate();
        let now = Instant::now();

        // A name resolves to a full cap's worth of addresses.
        let first: Vec<[u8; 4]> = (0u8..MAX_ADDRESSES_PER_NAME as u8)
            .map(|host| [140, 82, 121, host])
            .collect();
        gate.admit("github.com", &first, now);
        for address in &first {
            assert!(
                gate.admits_destination(*address, now),
                "a name's first full answer is admitted"
            );
        }

        // The window passes: nothing the first answer admitted is still
        // reachable.
        let later = now + ADMISSION_WINDOW + Duration::from_secs(1);
        for address in &first {
            assert!(
                !gate.admits_destination(*address, later),
                "the first answer's window has passed"
            );
        }

        // The same name resolves to a disjoint set of the same size. Every
        // one of them is admitted — the dead set spent no cap — while the
        // addresses it replaced stay refused.
        let second: Vec<[u8; 4]> = (0u8..MAX_ADDRESSES_PER_NAME as u8)
            .map(|host| [192, 30, 252, host])
            .collect();
        gate.admit("github.com", &second, later);
        for address in &second {
            assert!(
                gate.admits_destination(*address, later),
                "an expired admission spends no cap, so the rotated set is admitted"
            );
        }
        for address in &first {
            assert!(
                !gate.admits_destination(*address, later),
                "the expired set stays refused"
            );
        }
    }

    /// The resolver's reply to a resolved name pins its addresses, so the
    /// box reaches them for the admission window and nothing else (NET-066,
    /// the proof sentence): forwarded verbatim when pinned, dropped when not,
    /// and the pin expires with the window.
    #[tokio::test]
    async fn dns_pinned_admission_window() {
        let mut harness = spawn_test_relay(&github_only_egress());

        // The box resolves github.com: the query rides the resolver
        // carve-out and reaches the switch verbatim.
        let query = udp_payload_frame(
            LEASE,
            40000,
            RESOLVER,
            53,
            &dns_query("github.com.", RecordType::A),
        );
        harness.box_end.write_all(&query).unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the query is forwarded")
                .expect("the switch side stays open");
        assert_eq!(
            forwarded, query,
            "a query to the resolver is forwarded verbatim"
        );

        // The resolver answers with two addresses. The reply passes through
        // to the box, and the relay pins both.
        let response = dns_response(
            "github.com.",
            &[
                Ipv4Addr::new(140, 82, 121, 3),
                Ipv4Addr::new(140, 82, 121, 4),
            ],
        );
        let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40000, &response);
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let passed = read_box_frame(&harness)
            .await
            .expect("the reply itself passes through to the box");
        assert_eq!(passed, response_frame, "a reply is never kept from the box");

        // Both pinned addresses are reachable, although the box declared no
        // subnet for either — the pin is the only thing that lifts the drop.
        for pinned in [
            Ipv4Addr::new(140, 82, 121, 3),
            Ipv4Addr::new(140, 82, 121, 4),
        ] {
            let connect = egress_tcp_frame(LEASE, pinned, 443);
            harness.box_end.write_all(&connect).unwrap();
            let out =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("a pinned address is reachable for the window")
                    .expect("the switch side stays open");
            assert_eq!(out, connect, "{pinned} is a pinned address");
        }

        // Nothing else is: an address the name never resolved to stays
        // dropped, the sentinel standing in for everything decided before
        // it.
        let other = egress_tcp_frame(LEASE, Ipv4Addr::new(198, 51, 100, 7), 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&other).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "an unpinned address is refused");

        // The window is bounded: an admission holds exactly
        // [`ADMISSION_WINDOW`], checked against the injected clock the relay
        // does not share (the relay pins with `Instant::now()`).
        let gate = test_gate();
        let t0 = Instant::now();
        gate.admit("github.com", &[[140, 82, 121, 3]], t0);
        assert!(
            gate.admits_destination(
                [140, 82, 121, 3],
                t0 + ADMISSION_WINDOW.saturating_sub(Duration::from_nanos(1))
            ),
            "the admission holds through the window"
        );
        assert!(
            !gate.admits_destination([140, 82, 121, 3], t0 + ADMISSION_WINDOW),
            "the admission expires with the window"
        );
        assert!(
            !gate.admits_destination([198, 51, 100, 7], t0),
            "an address the box never resolved is not admitted"
        );
    }

    /// NET-068: a hostname-only allowlist naming the toolchain's remote hosts
    /// admits every resolved address for those names and for nothing else.
    /// Each allowed name's reply is forwarded to the box, its answers are
    /// pinned, and TCP flows to those addresses complete; an equally resolved
    /// address for a name outside the allowlist is refused.
    #[tokio::test]
    async fn toolchain_hosts_admitted_by_gate() {
        let mut harness = spawn_test_relay(&toolchain_hosts_egress());

        // Every allowed toolchain host resolves, gets its reply forwarded, and
        // has its addresses pinned. We use one representative address per name
        // — the gate treats each name independently (per-name cap and matching),
        // so the shape is the same for every host.
        let toolchain = [
            ("github.com.", Ipv4Addr::new(140, 82, 121, 3)),
            ("codeload.github.com.", Ipv4Addr::new(140, 82, 113, 10)),
            (
                "raw.githubusercontent.com.",
                Ipv4Addr::new(185, 199, 108, 133),
            ),
            ("registry.npmjs.org.", Ipv4Addr::new(104, 16, 26, 34)),
            ("pypi.org.", Ipv4Addr::new(151, 101, 128, 223)),
            ("files.pythonhosted.org.", Ipv4Addr::new(146, 75, 38, 223)),
            ("registry-1.docker.io.", Ipv4Addr::new(44, 205, 64, 79)),
            ("auth.docker.io.", Ipv4Addr::new(3, 94, 213, 199)),
            (
                "production.cloudflare.docker.com.",
                Ipv4Addr::new(104, 16, 124, 175),
            ),
            (
                "production.cloudfront.docker.com.",
                Ipv4Addr::new(18, 238, 238, 89),
            ),
            (
                "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com.",
                Ipv4Addr::new(52, 216, 8, 147),
            ),
        ];
        // The names here pair each host with a representative address, so
        // they cannot be read off the shared constant; they are held to it
        // instead, so a host added there fails here until it is exercised.
        let exercised: Vec<&str> = toolchain
            .iter()
            .map(|(name, _)| name.trim_end_matches('.'))
            .collect();
        assert_eq!(
            exercised,
            boxes::NET068_TOOLCHAIN_EGRESS_HOSTS,
            "every NET-068 toolchain host is exercised, in the constant's order"
        );
        for (index, (name, address)) in toolchain.iter().enumerate() {
            // A unique source port per name so the DNS conntrack windows do not collide.
            let src_port = 40000 + u16::try_from(index).unwrap();

            let query = udp_payload_frame(
                LEASE,
                src_port,
                RESOLVER,
                53,
                &dns_query(name, RecordType::A),
            );
            harness.box_end.write_all(&query).unwrap();
            let forwarded =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("the query is forwarded")
                    .expect("the switch side stays open");
            assert_eq!(
                forwarded, query,
                "query for {name} reaches the resolver verbatim"
            );

            let response = dns_response(name, &[*address]);
            let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, src_port, &response);
            harness
                .switch
                .write_all(&wire_frame(&response_frame))
                .await
                .unwrap();
            let passed = read_box_frame(&harness)
                .await
                .expect("the reply itself passes through to the box");
            assert_eq!(
                passed, response_frame,
                "reply for {name} is never kept from the box"
            );

            // The pinned address completes a TCP flow — the only thing the
            // toolchain needs from each allowed name. Use a distinct, bounded
            // ephemeral source port so each flow is separate in the conntrack.
            let tcp_src_port = 50000 + u16::try_from(index).unwrap();
            let connect = egress_tcp_segment(LEASE, tcp_src_port, *address, 443, SYN);
            harness.box_end.write_all(&connect).unwrap();
            let out =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("a toolchain address is reachable for the window")
                    .expect("the switch side stays open");
            assert_eq!(out, connect, "{address} resolved from {name} is admitted");
        }

        // A name the box did not declare is refused at the relay (NET-141):
        // the query never reaches the switch, and nothing is admitted.
        let undeclared_query = udp_payload_frame(
            LEASE,
            41000,
            RESOLVER,
            53,
            &dns_query("not-in-allowlist.example.", RecordType::A),
        );
        harness.box_end.write_all(&undeclared_query).unwrap();
        let reply_frame = read_box_frame(&harness)
            .await
            .expect("the relay answers the undeclared name itself");
        let (_, payload) = udp_datagram(&reply_frame).expect("the reply is a UDP frame");
        assert_eq!(
            Message::from_vec(payload).unwrap().metadata.response_code,
            ResponseCode::NXDomain,
            "an undeclared name is refused, not resolved"
        );

        let undeclared_connect = egress_tcp_frame(LEASE, Ipv4Addr::new(198, 51, 100, 7), 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&undeclared_connect).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "an undeclared name's address is refused");
    }

    /// Design §5.3's conntrack-aware retention, with NET-066's window as its
    /// bound: a flow the box opened through a pin while the window held
    /// keeps passing frames after the window has passed, until the box ends
    /// it — a `git clone` or a long keep-alive to an allowed name is not
    /// severed at the window's edge — while a *new* flow to the same
    /// destination after the window is refused until the box re-resolves,
    /// and the retained flow's end releases the destination.
    ///
    /// The window is the gate's own production constant, so the relay is
    /// spawned with a window short enough for its expiry to happen inside
    /// the test; the retention being proved is the part that does not
    /// depend on the window's length. The *idle* cap is left at its
    /// production length here — the flow this test leaves idle for two
    /// seconds is a ridden flow inside it — and the two tests below prove
    /// that cap itself.
    #[tokio::test]
    async fn established_flow_keeps_its_pin_past_the_window() {
        const PINNED: Ipv4Addr = Ipv4Addr::new(140, 82, 121, 3);
        let mut harness = spawn_test_relay_with(&github_only_egress(), |gate| {
            gate.shrink_admission_window(Duration::from_secs(1));
        });

        // The box resolves github.com and the reply admits its address.
        let query = udp_payload_frame(
            LEASE,
            40000,
            RESOLVER,
            53,
            &dns_query("github.com.", RecordType::A),
        );
        harness.box_end.write_all(&query).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the query is forwarded")
            .expect("the switch side stays open");
        let response = dns_response("github.com.", &[PINNED]);
        let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40000, &response);
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the reply itself passes through");

        // The connection opens inside the window: the SYN is admitted by
        // the pin, and the flow it opens is established.
        let syn = egress_tcp_segment(LEASE, 40000, PINNED, 443, SYN);
        harness.box_end.write_all(&syn).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the pinned connection opens")
            .expect("the switch side stays open");
        assert_eq!(out, syn, "the SYN is admitted inside the window");

        // The window passes, and with it the address it admitted.
        tokio::time::sleep(Duration::from_secs(2)).await;

        // The established flow still passes its frames: the retention
        // belongs to the flow, and the flow has not ended.
        let data = egress_tcp_segment(LEASE, 40000, PINNED, 443, ACK);
        harness.box_end.write_all(&data).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("an established flow keeps its destination")
            .expect("the switch side stays open");
        assert_eq!(
            out, data,
            "an established flow passes frames past the window"
        );

        // A new flow to the same destination is not retained: only the flow
        // the pin established holds, so a fresh connection — from another
        // source port — is refused until the box re-resolves the name.
        let fresh = egress_tcp_segment(LEASE, 40001, PINNED, 443, SYN);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&fresh).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "a new flow after the window is refused");

        // The box ends the retained flow: the RST is the flow's own last
        // frame, so it is admitted with it.
        let rst = egress_tcp_segment(LEASE, 40000, PINNED, 443, TCP_RST);
        harness.box_end.write_all(&rst).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the flow's closing segment is admitted")
            .expect("the switch side stays open");
        assert_eq!(out, rst, "the RST that ends the flow rides it out");

        // And with the flow ended, the destination is not retained any
        // further: the same flow's next frame is refused as any other
        // undeclared destination.
        let after = egress_tcp_segment(LEASE, 40000, PINNED, 443, ACK);
        harness.box_end.write_all(&after).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let last = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(last, sentinel, "an ended flow releases its destination");

        // The window's expiry did not end the *pin's* honesty: re-resolving
        // the name admits the address again, and a new flow opens.
        let requery = udp_payload_frame(
            LEASE,
            40002,
            RESOLVER,
            53,
            &dns_query("github.com.", RecordType::A),
        );
        harness.box_end.write_all(&requery).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the re-query is forwarded")
            .expect("the switch side stays open");
        harness
            .switch
            .write_all(&wire_frame(&udp_payload_frame(
                RESOLVER,
                53,
                LEASE,
                40002,
                &dns_response("github.com.", &[PINNED]),
            )))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the re-resolution reaches the box");
        let reopen = egress_tcp_segment(LEASE, 40003, PINNED, 443, SYN);
        harness.box_end.write_all(&reopen).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("a re-resolved name opens a new flow")
            .expect("the switch side stays open");
        assert_eq!(out, reopen, "re-resolution admits the address again");
    }

    /// [`FLOW_IDLE_CAP`]'s edge, against a fresh gate's own clock and the
    /// production constants, where no sleep is needed to reach it: a flow the
    /// box *rides* keeps its pin past the window and up to the cap, and the
    /// same flow left *idle* past the cap is released — the distinction the
    /// relay-level drops below rest on. `pkt` is the transport the caller is
    /// proving, because the bound is the flow's, not the transport's.
    fn assert_released_at_the_idle_cap(gate: &DnsGate, pkt: &L4Packet, pinned: [u8; 4]) {
        let t0 = Instant::now();
        gate.admit("github.com", &[pinned], t0);
        assert!(
            gate.admits_flow(pinned, Some(pkt), t0),
            "the pin admits the flow's first frame"
        );
        let ridden = t0 + ADMISSION_WINDOW + Duration::from_secs(1);
        assert!(
            gate.admits_flow(pinned, Some(pkt), ridden),
            "a flow past the window is retained while it is ridden"
        );
        let idle_at = ridden + FLOW_IDLE_CAP.saturating_sub(Duration::from_secs(1));
        assert!(
            gate.admits_flow(pinned, Some(pkt), idle_at),
            "the flow holds up to the cap while it is ridden"
        );
        assert!(
            !gate.admits_flow(
                pinned,
                Some(pkt),
                idle_at + FLOW_IDLE_CAP + Duration::from_nanos(1)
            ),
            "an idle flow past the cap is released at the lookup of its next frame"
        );
        assert!(
            !gate.admits_flow(
                pinned,
                Some(pkt),
                idle_at + FLOW_IDLE_CAP + Duration::from_secs(1)
            ),
            "the release holds until the box re-resolves"
        );
    }

    /// [`FLOW_IDLE_CAP`] is read at the lookup of every frame, the conntrack's
    /// pattern, and not only by the sweep that runs once the table crosses
    /// [`FLOW_SWEEP_AT`] — which it never does for an ordinary box. So the one
    /// flow a UDP resolution opens is released by idleness alone: UDP carries
    /// no FIN or RST for the gate to read, so without this bound the box's
    /// first pinned datagram would hold its destination for the rest of the
    /// box's uptime.
    ///
    /// The relay is spawned with a window of a second and a cap of three, so
    /// both edges land inside the test: the flow is ridden past the window
    /// while it stays under the cap, goes idle past the cap, and the datagram
    /// that would have ridden it is dropped. The unit half pins the same
    /// boundary against the gate's own clock.
    #[tokio::test]
    async fn udp_flow_past_the_idle_cap_is_released() {
        const PINNED: Ipv4Addr = Ipv4Addr::new(140, 82, 121, 3);
        let mut harness = spawn_test_relay_with(&github_udp_egress(), |gate| {
            gate.shrink_admission_window(Duration::from_secs(1));
            gate.shrink_flow_idle_cap(Duration::from_secs(3));
        });

        // The box resolves github.com and the reply admits its address.
        let query = udp_payload_frame(
            LEASE,
            40000,
            RESOLVER,
            53,
            &dns_query("github.com.", RecordType::A),
        );
        harness.box_end.write_all(&query).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the query is forwarded")
            .expect("the switch side stays open");
        let response = dns_response("github.com.", &[PINNED]);
        let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40000, &response);
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the reply itself passes through to the box");

        // A datagram to the pinned address rides the pin and establishes the
        // flow — the only "connection" UDP ever opens.
        let datagram = udp_payload_frame(LEASE, 40000, PINNED, 443, b"egress");
        harness.box_end.write_all(&datagram).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the pinned datagram is admitted")
            .expect("the switch side stays open");
        assert_eq!(out, datagram, "the flow's first datagram is admitted");

        // The window passes while the flow is still ridden: the retention, not
        // the window, carries the next datagram.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        harness.box_end.write_all(&datagram).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("a ridden flow keeps its pin past the window")
            .expect("the switch side stays open");
        assert_eq!(
            out, datagram,
            "the flow is past the window and under the idle cap"
        );

        // Then it goes idle past the cap, and the datagram that would have
        // ridden it is dropped — the release happens at the lookup of the
        // frame itself, on a table of one flow.
        tokio::time::sleep(Duration::from_millis(4200)).await;
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&datagram).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "a UDP flow idle past the cap loses its pin at the next lookup"
        );

        // The release was the idle bound, not a refusal of the address: the
        // box re-resolves the name and the same flow opens again.
        let requery = udp_payload_frame(
            LEASE,
            40002,
            RESOLVER,
            53,
            &dns_query("github.com.", RecordType::A),
        );
        harness.box_end.write_all(&requery).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the re-query is forwarded")
            .expect("the switch side stays open");
        harness
            .switch
            .write_all(&wire_frame(&udp_payload_frame(
                RESOLVER,
                53,
                LEASE,
                40002,
                &dns_response("github.com.", &[PINNED]),
            )))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the re-resolution reaches the box");
        harness.box_end.write_all(&datagram).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("a re-resolved name opens the flow again")
            .expect("the switch side stays open");
        assert_eq!(out, datagram, "re-resolution admits the flow again");

        // The bound itself, at its edge, against the gate's own clock: a
        // ridden UDP flow is retained, an idle one released.
        let gate = gate_for(&github_udp_egress());
        assert_released_at_the_idle_cap(
            &gate,
            &L4Packet {
                src: SocketAddrV4::new(LEASE, 40000),
                dst: SocketAddrV4::new(PINNED, 443),
                proto: crate::net::switch::IPPROTO_UDP,
                tcp_flags: 0,
                seq: 0,
                ack: 0,
                payload_len: 0,
            },
            PINNED.octets(),
        );
    }

    /// The TCP half of the same bound: a flow that ends without a FIN or RST
    /// the relay ever sees — the box leaked it, or its close never made it
    /// back — is released by idleness rather than holding its pin for the
    /// rest of the box's uptime. A TCP flow that *is* ended is released by its
    /// own last segment, which [`established_flow_keeps_its_pin_past_the_window`]
    /// proves.
    #[tokio::test]
    async fn idle_tcp_flow_without_a_fin_is_released() {
        const PINNED: Ipv4Addr = Ipv4Addr::new(140, 82, 121, 3);
        let mut harness = spawn_test_relay_with(&github_only_egress(), |gate| {
            gate.shrink_admission_window(Duration::from_secs(1));
            gate.shrink_flow_idle_cap(Duration::from_secs(3));
        });

        // The box resolves github.com and the reply admits its address.
        let query = udp_payload_frame(
            LEASE,
            40000,
            RESOLVER,
            53,
            &dns_query("github.com.", RecordType::A),
        );
        harness.box_end.write_all(&query).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the query is forwarded")
            .expect("the switch side stays open");
        let response = dns_response("github.com.", &[PINNED]);
        let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40000, &response);
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the reply itself passes through to the box");

        // The connection opens inside the window and its flow is established.
        let syn = egress_tcp_segment(LEASE, 40000, PINNED, 443, SYN);
        harness.box_end.write_all(&syn).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the pinned connection opens")
            .expect("the switch side stays open");
        assert_eq!(out, syn, "the flow's SYN is admitted inside the window");

        // The window passes while the flow is ridden: an ordinary segment
        // still rides it.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let data = egress_tcp_segment(LEASE, 40000, PINNED, 443, ACK);
        harness.box_end.write_all(&data).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("a ridden flow keeps its pin past the window")
            .expect("the switch side stays open");
        assert_eq!(
            out, data,
            "the flow is past the window and under the idle cap"
        );

        // The box never closes the connection: no FIN, no RST, nothing rides
        // the flow for the cap's length. The segment that would have ridden
        // it next is dropped, released by idleness alone.
        tokio::time::sleep(Duration::from_millis(4200)).await;
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&data).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "an idle TCP flow with no FIN is released at the idle cap"
        );

        // And re-resolution opens the flow again: the release was the idle
        // bound, not a refusal of the address.
        let requery = udp_payload_frame(
            LEASE,
            40002,
            RESOLVER,
            53,
            &dns_query("github.com.", RecordType::A),
        );
        harness.box_end.write_all(&requery).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the re-query is forwarded")
            .expect("the switch side stays open");
        harness
            .switch
            .write_all(&wire_frame(&udp_payload_frame(
                RESOLVER,
                53,
                LEASE,
                40002,
                &dns_response("github.com.", &[PINNED]),
            )))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the re-resolution reaches the box");
        let reopen = egress_tcp_segment(LEASE, 40000, PINNED, 443, ACK);
        harness.box_end.write_all(&reopen).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("a re-resolved name opens the flow again")
            .expect("the switch side stays open");
        assert_eq!(out, reopen, "re-resolution admits the flow again");

        // The bound itself, at its edge, against the gate's own clock: an
        // idle TCP segment is released as a UDP datagram is.
        let gate = test_gate();
        assert_released_at_the_idle_cap(
            &gate,
            &L4Packet {
                src: SocketAddrV4::new(LEASE, 40000),
                dst: SocketAddrV4::new(PINNED, 443),
                proto: crate::net::switch::IPPROTO_TCP,
                tcp_flags: ACK,
                seq: 0,
                ack: 0,
                payload_len: 0,
            },
            PINNED.octets(),
        );
    }

    /// An allowed name that resolves into a denied range is refused: the
    /// answer is never pinned, so the connection to it is never admitted —
    /// whether the range is the box's own `deny_subnets` or the
    /// infrastructure deny set — while the clean answers of the same reply
    /// are pinned and reachable (NET-067).
    ///
    /// Of the two denied halves, only the infrastructure one is proved by
    /// the frame drops here, and that is inherent rather than an accident of
    /// the fixtures: the box's own `deny_subnets` is compiled into the frame
    /// verdict as well, so a frame to `10.9.9.9` would be dropped as a
    /// `DeniedSubnet` even had the intersection admitted it, while
    /// `169.254.169.254` is decided by no rule the verdict reads and is
    /// refused *only* because the pin was never granted. The intersection's
    /// refusal of the box's own deny range is proved where its effect lives,
    /// by the log line `denied_range_resolution_logged` asserts carries
    /// `dns-rebinding-denied-subnet`, and by the pure intersection's own
    /// proofs in `boxes::core::egress`.
    #[tokio::test]
    async fn denied_range_resolution_refused() {
        let mut harness = spawn_test_relay(&denied_range_egress());

        let query = udp_payload_frame(
            LEASE,
            40000,
            RESOLVER,
            53,
            &dns_query("example.com.", RecordType::A),
        );
        harness.box_end.write_all(&query).unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the query is forwarded")
                .expect("the switch side stays open");
        assert_eq!(forwarded, query);

        // One reply carrying three answers: the box's denied range, the
        // infrastructure's link-local metadata address, and a clean public
        // address.
        let response = dns_response(
            "example.com.",
            &[
                Ipv4Addr::new(140, 82, 121, 3),    // clean: pinned
                Ipv4Addr::new(10, 9, 9, 9),        // the box's deny_subnets: refused
                Ipv4Addr::new(169, 254, 169, 254), // infrastructure: refused
            ],
        );
        let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40000, &response);
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let passed = read_box_frame(&harness)
            .await
            .expect("the reply itself passes through");
        assert_eq!(passed, response_frame);

        // The clean answer is pinned and reachable.
        let clean = egress_tcp_frame(LEASE, Ipv4Addr::new(140, 82, 121, 3), 443);
        harness.box_end.write_all(&clean).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the clean answer is reachable")
            .expect("the switch side stays open");
        assert_eq!(out, clean);

        // The denied answer is refused: the connection never reaches the
        // switch (the sentinel stands in for it).
        let denied = egress_tcp_frame(LEASE, Ipv4Addr::new(10, 9, 9, 9), 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&denied).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "a denied range is refused, name or no name");

        // And so is the infrastructure answer: had the intersection not
        // refused it, the pin would have lifted the undeclared-destination
        // drop and put the metadata address within reach.
        let metadata = egress_tcp_frame(LEASE, Ipv4Addr::new(169, 254, 169, 254), 443);
        harness.box_end.write_all(&metadata).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let last = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(last, sentinel, "the infrastructure deny set is refused");
    }

    /// The completed infrastructure deny set, on this leg too (the
    /// architecture review's condition, beside NET-067): an allowed name that
    /// answers this host's own address — `0.0.0.0` names the host itself, so
    /// the range it heads is loopback's neighbour — or a multicast group is
    /// refused before its answer can become a pin, and each refusal is logged
    /// in the shared format under its own key: the name, the answer and the
    /// rule. Neither the refusal nor the frame verdict a connection to those
    /// addresses meets is decided by any rule the box's declaration names —
    /// had the intersection admitted them, the pin would have lifted the
    /// undeclared-destination drop — so the sentinel after each connection is
    /// the pin's own absence made visible.
    #[tokio::test]
    async fn this_host_and_multicast_answers_are_refused_and_logged() {
        let capture = captured_log();
        let mut harness = spawn_test_relay(&denied_range_egress());

        // Two names, because a refusal's key is the name: this host's own
        // address and a multicast group, each heard on its own line.
        for (name, refused) in [
            ("example.com.", Ipv4Addr::UNSPECIFIED),
            ("other.example.", Ipv4Addr::new(224, 0, 0, 1)),
        ] {
            let query =
                udp_payload_frame(LEASE, 40000, RESOLVER, 53, &dns_query(name, RecordType::A));
            harness.box_end.write_all(&query).unwrap();
            let forwarded =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("the query is forwarded")
                    .expect("the switch side stays open");
            assert_eq!(forwarded, query);
            let reply =
                udp_payload_frame(RESOLVER, 53, LEASE, 40000, &dns_response(name, &[refused]));
            harness.switch.write_all(&wire_frame(&reply)).await.unwrap();
            let passed = read_box_frame(&harness)
                .await
                .expect("the reply itself passes through: resolution is honest");
            assert_eq!(passed, reply);
        }

        let logged = capture.contents();
        for expected in [
            "an allowed name resolved into a refused range",
            "rule_matched=\"dns-rebinding-infrastructure\"",
            "name=\"example.com\"",
            "answer=0.0.0.0",
            "name=\"other.example\"",
            "answer=224.0.0.1",
        ] {
            assert!(
                logged.contains(expected),
                "the refusal line must carry {expected:?}: {logged}"
            );
        }

        // And neither answer bought reach: the connection to each is the
        // relay's drop, whatever a pin would have lifted for it.
        for refused in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(224, 0, 0, 1)] {
            let frame = egress_tcp_frame(LEASE, refused, 443);
            let sentinel = arp_frame(LEASE);
            harness.box_end.write_all(&frame).unwrap();
            harness.box_end.write_all(&sentinel).unwrap();
            let next =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("the relay keeps deciding")
                    .expect("the switch side stays open");
            assert_eq!(
                next, sentinel,
                "an answer inside the completed infrastructure set never became a pin"
            );
        }
    }

    /// NET-072: a box-zone name resolves with no `egress.allow_dns_hosts`
    /// entry for it — every attached box's name is registered in the zone by
    /// the daemon itself, so the grant is the daemon's and not the resolving
    /// box's policy's — and the answer is *validated*, never pinned: the
    /// fabric plane, which the infrastructure deny set refuses for every
    /// name outside the zone, is carved out for the zone and is the whole of
    /// its answer's reach, while the reach to the lease it named stays the
    /// connecting box's declared subnets' to give, never a name's — so the
    /// connection to it is refused as any undeclared destination, and the
    /// pin table holds no entry for it. The zone's host row is the one zone
    /// answer that never meets the intersection (NET-003):
    /// `host.min.internal` answers with the switch's NAT'd host alias, an
    /// infrastructure address by design, so its reply passes through with no
    /// refusal line and nothing admitted. The carve-out is the zone's alone:
    /// an ordinary name still needs its own entry, and a lookalike that
    /// merely ends in the zone's words pins nothing. Resolution itself
    /// stays honest in every case — each reply passes through to the box.
    #[tokio::test]
    async fn box_zone_resolution_needs_no_allow_entry() {
        // The box that allows `github.com` and, by address, nothing else: no
        // entry anywhere names the sibling, and no subnet declares its lease.
        let mut harness = spawn_test_relay(&github_only_egress());
        // A sibling's lease — an address in the switch's plane, refused for
        // every answer to a name outside the box zone.
        let sibling = Ipv4Addr::new(100, 64, 0, 11);

        // The box resolves the sibling by name: the query rides the resolver
        // carve-out and reaches the switch verbatim.
        let query = udp_payload_frame(
            LEASE,
            40000,
            RESOLVER,
            53,
            &dns_query("box-b.min.internal.", RecordType::A),
        );
        harness.box_end.write_all(&query).unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the query is forwarded")
                .expect("the switch side stays open");
        assert_eq!(forwarded, query);

        // The resolver answers with the sibling's lease. The reply passes
        // through to the box — resolution is honest, and it is the connection
        // that is governed — while the zone's carve-out validates the answer:
        // in the plane, so nothing about it is refused, and pinned nowhere.
        let response = dns_response("box-b.min.internal.", &[sibling]);
        let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40000, &response);
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let passed = read_box_frame(&harness)
            .await
            .expect("the reply itself passes through");
        assert_eq!(passed, response_frame, "a reply is never kept from the box");

        // The answer created no pin, so the connection to the lease it named
        // is refused exactly as any undeclared destination — the sentinel
        // stands in for it. The carve-out is the resolution's alone: what the
        // zone's answer granted is the name's resolution, and the reach to
        // the sibling is the box's declared subnets' to give at connection
        // time, never a pin's (NET-073).
        let connect = egress_tcp_frame(LEASE, sibling, 8080);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&connect).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "a zone answer is never admitted as reach: it pinned nothing"
        );

        // And the pin table says so outright: the same reply observed on a
        // gate of the same policy enters no admission window for the lease —
        // the negative the relay-level refusal above stands on.
        let gate = gate_for(&github_only_egress());
        let now = Instant::now();
        gate.observe_response(
            &SocketAddrV4::new(RESOLVER, 53),
            &dns_response("box-b.min.internal.", &[sibling]),
            now,
        );
        assert!(
            !gate.admits_flow(sibling.octets(), None, now),
            "a zone answer enters the pin table for no window"
        );

        // The contrast that names whose entries the box *did* declare: the
        // same gate pins github.com's answer for its window, so the zone
        // answer's refusal above is the carve-out's, not the gate's.
        let pinned = Ipv4Addr::new(140, 82, 121, 3);
        gate.observe_response(
            &SocketAddrV4::new(RESOLVER, 53),
            &dns_response("github.com.", &[pinned]),
            now,
        );
        assert!(
            gate.admits_flow(pinned.octets(), None, now),
            "a declared name's answer keeps its window"
        );

        // The zone's host row (NET-003) is the one zone answer the
        // intersection never sees: inside a box, `host.min.internal` answers
        // with the switch's NAT'd host alias — an infrastructure address by
        // design, named in the deny set's fixed range — so the mandated reply
        // passes through, emits no refusal line, and admits nothing. Reach
        // over the name is local reach under the box's own egress rules,
        // decided at connect by the frame verdict, never by a pin.
        let capture = captured_log();
        let refusal_lines = || {
            capture
                .contents()
                .matches("an allowed name resolved into a refused range")
                .count()
        };
        let before = refusal_lines();
        let host_query = udp_payload_frame(
            LEASE,
            40002,
            RESOLVER,
            53,
            &dns_query("host.min.internal.", RecordType::A),
        );
        harness.box_end.write_all(&host_query).unwrap();
        let host_forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the host row's query is forwarded")
                .expect("the switch side stays open");
        assert_eq!(
            host_forwarded, host_query,
            "the host row's lookup rides the resolver carve-out like any other"
        );
        // The row's answer is the attached switch's host alias — the same
        // derivation the gate was built with, never a second spelling of it.
        let alias = crate::net::SwitchSubnet::default().host_alias();
        assert_eq!(alias, HOST_ALIAS, "the default subnet's host alias");
        let host_reply = udp_payload_frame(
            RESOLVER,
            53,
            LEASE,
            40002,
            &dns_response("host.min.internal.", &[alias]),
        );
        harness
            .switch
            .write_all(&wire_frame(&host_reply))
            .await
            .unwrap();
        let host_passed = read_box_frame(&harness)
            .await
            .expect("the host row's reply passes through");
        assert_eq!(
            host_passed, host_reply,
            "a reply is never kept from the box, the host row's included"
        );
        assert_eq!(
            refusal_lines(),
            before,
            "the mandated host lookup is not logged as a refusal: {}",
            capture.contents()
        );

        // And nothing was admitted: the connection to the alias is refused
        // exactly as any undeclared destination — the carve-out never made
        // the host a pin — the sentinel standing in for it.
        let to_host = egress_tcp_frame(LEASE, alias, 8080);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&to_host).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "the host row's answer is never admitted as reach"
        );

        // The carve-out is the zone's alone. An ordinary name with no entry
        // is refused at the relay (NET-141) and admits nothing; and a
        // lookalike that merely *ends in* the zone's words is no more a zone
        // name than any other, so it is refused too. In both cases the
        // connection is refused, the sentinel standing in for everything
        // the relay decided before it.
        for (name, answer) in [
            ("example.com.", Ipv4Addr::new(203, 0, 113, 9)),
            (
                "box-b.min.internal.example.com.",
                Ipv4Addr::new(100, 64, 0, 12),
            ),
        ] {
            let query =
                udp_payload_frame(LEASE, 40001, RESOLVER, 53, &dns_query(name, RecordType::A));
            harness.box_end.write_all(&query).unwrap();
            let reply_frame = read_box_frame(&harness)
                .await
                .expect("the relay answers the unlisted name itself");
            let (_, payload) = udp_datagram(&reply_frame).expect("the reply is a UDP frame");
            assert_eq!(
                Message::from_vec(payload).unwrap().metadata.response_code,
                ResponseCode::NXDomain,
                "{name} is not in the allow list, so it is refused"
            );
            let denied = egress_tcp_frame(LEASE, answer, 443);
            let sentinel = arp_frame(LEASE);
            harness.box_end.write_all(&denied).unwrap();
            harness.box_end.write_all(&sentinel).unwrap();
            let next =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("the relay keeps deciding")
                    .expect("the switch side stays open");
            assert_eq!(
                next, sentinel,
                "{name} pinned nothing: its answer stays refused"
            );
        }
    }

    /// D3001: an own-address box on a native host, with the shape the
    /// session e2e activates (`--allow-subnets 100.64.0.0/10
    /// --allow-protocols tcp`), resolves a sibling's `<box>.min.internal`
    /// name. A native daemon runs its own switch on a per-daemon /24 whose
    /// third octet is never 0 (`server.rs`, `switch_subnet_for_octet`), so
    /// the box, its sibling and its resolver all sit off the default
    /// switch's `100.64.0.x`. The UDP query to that /24's gateway port 53
    /// goes on to the switch unchanged, though the box declared TCP only.
    /// The switch resolver's zone reply then reaches the box unchanged.
    #[tokio::test]
    async fn a_sibling_box_name_resolves_through_the_relay() {
        let tcp_subnets = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(vec!["100.64.0.0/10".to_string()]),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        // The native attach's shape: a per-daemon /24 off the default
        // switch's first /24, the box's own name on its gate, and the
        // host-exposures table only a native relay reads.
        let subnet = crate::net::SwitchSubnet::new(Ipv4Addr::new(100, 64, 37, 0), 24)
            .expect("a /24 inside the switch /16");
        let resolver = subnet.dns_server();
        assert_eq!(resolver, Ipv4Addr::new(100, 64, 37, 1));
        let lease = Ipv4Addr::new(100, 64, 37, 9);
        let sibling = Ipv4Addr::new(100, 64, 37, 10);
        let config = tempfile::tempdir().expect("a config dir");
        let table = Arc::new(client_config::host_exposures::HostExposuresFile::new(
            config.path().join("config.toml"),
        ));
        let mut harness =
            spawn_native_relay_with(lease, "e2e-nnat-a", &tcp_subnets, subnet, |gate| {
                gate.use_host_exposures(table);
            });
        for (port, name) in [
            (40100, "e2e-nnat-b.min.internal."),
            (40101, "e2e-nnat-b.local.min.internal."),
        ] {
            let query =
                udp_payload_frame(lease, port, resolver, 53, &dns_query(name, RecordType::A));
            harness.box_end.write_all(&query).unwrap();
            let forwarded =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("the sibling's A query is forwarded to the switch resolver")
                    .expect("the switch side stays open");
            assert_eq!(
                forwarded, query,
                "{name}: the query reaches the switch unchanged"
            );

            let reply =
                udp_payload_frame(resolver, 53, lease, port, &dns_response(name, &[sibling]));
            harness.switch.write_all(&wire_frame(&reply)).await.unwrap();
            let passed = read_box_frame(&harness)
                .await
                .expect("the resolver's zone reply reaches the box");
            assert_eq!(passed, reply, "{name}: the reply reaches the box unchanged");
            let (_, payload) = udp_datagram(&passed).expect("the reply is a UDP frame");
            let message = Message::from_vec(payload).expect("the reply parses");
            assert_eq!(message.metadata.response_code, ResponseCode::NoError);
            let answered: Vec<Ipv4Addr> = message
                .answers
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(a) => Some(a.0),
                    _ => None,
                })
                .collect();
            assert_eq!(
                answered,
                vec![sibling],
                "{name}: the box reads the sibling's address"
            );
        }
    }

    /// NET-067's log: each refused answer says the name and the address, in
    /// one rate-limited warn line per name per rule per minute through the
    /// same limiter the frame drops use — a burst of the same name's
    /// refusals is one line per rule, not one per answer, while a *second*
    /// refused name inside the interval is heard on its own line, because
    /// the requirement is the name and the answer per refusal.
    #[tokio::test]
    async fn denied_range_resolution_logged() {
        let capture = captured_log();
        let mut harness = spawn_test_relay(&denied_range_egress());

        let query = udp_payload_frame(
            LEASE,
            40000,
            RESOLVER,
            53,
            &dns_query("example.com.", RecordType::A),
        );
        harness.box_end.write_all(&query).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the query is forwarded")
            .expect("the switch side stays open");

        let response = dns_response(
            "example.com.",
            &[
                Ipv4Addr::new(10, 9, 9, 9),
                Ipv4Addr::new(169, 254, 169, 254),
            ],
        );
        let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40000, &response);
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the reply itself passes through");

        let logged = capture.contents();
        for expected in [
            "an allowed name resolved into a refused range",
            "name=\"example.com\"",
            "answer=10.9.9.9",
            "rule_matched=\"dns-rebinding-denied-subnet\"",
            "answer=169.254.169.254",
            "rule_matched=\"dns-rebinding-infrastructure\"",
            "session_id=\"100.64.0.9\"",
        ] {
            assert!(
                logged.contains(expected),
                "the refusal line must carry {expected:?}: {logged}"
            );
        }

        // The same refusals again, inside the minute: suppressed, one line
        // per rule stands.
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the second reply passes through too");
        assert_eq!(
            capture
                .contents()
                .matches("an allowed name resolved into a refused range")
                .count(),
            2,
            "one rate-limited line per name and rule, not one per answer: {}",
            capture.contents()
        );

        // A second refused *name*, inside the same interval and under the
        // same rule, is its own line: the rate limit keys on the name, so
        // the first name's burst cannot silence it (the requirement is the
        // name and the answer per refusal).
        let second = udp_payload_frame(
            RESOLVER,
            53,
            LEASE,
            40000,
            &dns_response("other.example.", &[Ipv4Addr::new(10, 9, 9, 10)]),
        );
        harness
            .switch
            .write_all(&wire_frame(&second))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the second name's reply passes through too");
        let logged = capture.contents();
        assert_eq!(
            logged
                .matches("an allowed name resolved into a refused range")
                .count(),
            3,
            "a second refused name is heard inside the interval: {logged}"
        );
        assert!(
            logged.contains("name=\"other.example\"") && logged.contains("answer=10.9.9.10"),
            "the second name's line carries its own name and answer: {logged}"
        );
    }

    /// NET-136: AAAA, HTTPS (65) and SVCB (64) queries toward this box's
    /// resolver are answered NODATA by the relay itself — a DNS reply with
    /// no answers — and never reach the switch, while an A query is
    /// forwarded, so the box can resolve at all. The intercepted query opens
    /// no conntrack window (nothing was sent, so no reply is solicited); the
    /// forwarded one opens the window its reply returns through.
    #[tokio::test]
    async fn aaaa_https_and_svcb_queries_are_nodata() {
        let mut harness = spawn_test_relay(&github_only_egress());

        for rtype in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
            let query =
                udp_payload_frame(LEASE, 40000, RESOLVER, 53, &dns_query("github.com.", rtype));
            harness.box_end.write_all(&query).unwrap();

            // The box gets its answer from the relay, not the resolver: the
            // reply comes from the resolver's address, to the query's source
            // port, and parses as a NODATA response to the same question.
            let reply_frame = read_box_frame(&harness)
                .await
                .expect("the relay answers the empty-records lookup");
            let (pkt, payload) = udp_datagram(&reply_frame)
                .unwrap_or_else(|| panic!("the reply is a UDP frame: {rtype:?}"));
            assert_eq!(
                pkt.src,
                SocketAddrV4::new(RESOLVER, 53),
                "from the resolver"
            );
            assert_eq!(
                pkt.dst,
                SocketAddrV4::new(LEASE, 40000),
                "to the query's source"
            );
            let reply = Message::from_vec(payload).expect("the reply is a DNS message");
            assert_eq!(
                reply.metadata.message_type,
                MessageType::Response,
                "the reply is a response"
            );
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "NODATA is NOERROR, not an error"
            );
            assert!(reply.answers.is_empty(), "NODATA answers nothing");
            assert_eq!(
                reply
                    .queries
                    .first()
                    .map(|q| (q.name().to_string(), q.query_type())),
                Some(("github.com.".to_string(), rtype)),
                "the question is echoed back"
            );

            // And the query never reached the switch: the sentinel written
            // after it is the next thing the switch sees.
            let sentinel = arp_frame(LEASE);
            harness.box_end.write_all(&sentinel).unwrap();
            let next =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("the relay keeps forwarding")
                    .expect("the switch side stays open");
            assert_eq!(
                next, sentinel,
                "the {rtype:?} query never reached the switch"
            );

            // The interception opened no conntrack window either: the query
            // never reached the resolver, so a datagram from the resolver back
            // to the query's own source port is unsolicited — the ingress gate
            // drops it, and the ARP sentinel behind it is all the box sees.
            let bogus = udp_payload_frame(
                RESOLVER,
                53,
                LEASE,
                40000,
                &dns_response("github.com.", &[Ipv4Addr::new(140, 82, 121, 3)]),
            );
            harness.switch.write_all(&wire_frame(&bogus)).await.unwrap();
            let passer = arp_frame(LEASE);
            harness
                .switch
                .write_all(&wire_frame(&passer))
                .await
                .unwrap();
            let next = read_box_frame(&harness)
                .await
                .expect("the ingress gate keeps deciding");
            assert_eq!(
                next, passer,
                "an intercepted {rtype:?} query opened no conntrack window"
            );
        }

        // An A query is forwarded, not intercepted — resolution is the one
        // path no box can be denied (NET-079).
        let a_query = udp_payload_frame(
            LEASE,
            40001,
            RESOLVER,
            53,
            &dns_query("github.com.", RecordType::A),
        );
        harness.box_end.write_all(&a_query).unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("an A query is forwarded")
                .expect("the switch side stays open");
        assert_eq!(
            forwarded, a_query,
            "only the empty-records types are intercepted"
        );

        // And the query the leg *did* forward opens the window its reply
        // needs: keeping the intercepted queries out of the conntrack must not
        // take the forwarded query's reply with them.
        let reply = dns_response("github.com.", &[Ipv4Addr::new(140, 82, 121, 3)]);
        let reply_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40001, &reply);
        harness
            .switch
            .write_all(&wire_frame(&reply_frame))
            .await
            .unwrap();
        let passed = read_box_frame(&harness)
            .await
            .expect("a forwarded query's reply returns to the box");
        assert_eq!(passed, reply_frame, "a forwarded query opens a window");
    }

    /// The NODATA reply carries the question's own id, so the box's resolver
    /// stack matches it to its query — and a datagram to anywhere else, or
    /// of any other type, is left for the resolver to answer.
    #[test]
    fn nodata_reply_keeps_the_id_and_leaves_the_rest_alone() {
        let gate = test_gate();

        let query = dns_query("github.com.", RecordType::HTTPS);
        let id = Message::from_vec(&query).unwrap().metadata.id;
        let reply = gate
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query)
            .expect("an HTTPS query to the resolver is intercepted");
        let message = Message::from_vec(&reply).expect("the synthesized reply parses");
        assert_eq!(message.metadata.id, id, "the reply echoes the query's id");
        assert_eq!(message.metadata.message_type, MessageType::Response);
        assert_eq!(
            message.metadata.response_code,
            ResponseCode::NoError,
            "NODATA is NOERROR, not NXDOMAIN"
        );
        assert!(message.answers.is_empty());
        assert_eq!(
            message.queries.first().unwrap().query_type(),
            RecordType::HTTPS
        );

        // Not the resolver's address: not this gate's traffic.
        assert!(
            gate.intercept_query(&SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53), &query)
                .is_none(),
            "a query to another resolver is forwarded"
        );
        // Not port 53: not DNS.
        assert!(
            gate.intercept_query(&SocketAddrV4::new(RESOLVER, 5353), &query)
                .is_none(),
            "a query to another port is forwarded"
        );
        // An A query: forwarded, so resolution works.
        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 53),
                &dns_query("github.com.", RecordType::A)
            )
            .is_none(),
            "an A query is forwarded"
        );
        // A response datagram to the gate's leg: nothing to intercept.
        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 53),
                &dns_response("github.com.", &[Ipv4Addr::new(140, 82, 121, 3)])
            )
            .is_none(),
            "a response is never intercepted as a query"
        );
    }

    /// The deny-all box: every `allow_*` dimension present and empty, the
    /// section `boxes::EgressPolicy::deny_all` materializes for
    /// `EffectiveEgress::DenyAll` (NET-141's deny-all case).
    fn deny_all_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// Asserts that `reply` cites the root-owned SOA in its authority
    /// section, and nothing else: owner `.`, a 15 s minimum and a 15 s
    /// record TTL, so the box caches the negative no longer than a positive
    /// zone answer (NET-141). `pub(crate)`: the guest listener's tests share it.
    #[track_caller]
    pub(crate) fn assert_cites_root_soa(reply: &Message) {
        assert_eq!(
            reply.authorities.len(),
            1,
            "one SOA in the authority section"
        );
        let soa = &reply.authorities[0];
        assert_eq!(soa.name, Name::root(), "the SOA is owned by the root");
        assert_eq!(soa.ttl, 15, "the SOA record's TTL is 15 s");
        let RData::SOA(rdata) = &soa.data else {
            panic!("the authority record is an SOA: {soa:?}");
        };
        assert_eq!(rdata.minimum, 15, "the SOA minimum is 15 s");
    }

    /// The reply the gate wrote for `query`, asserted to be a response to it:
    /// the same id, and the question echoed back.
    fn reply_to(gate: &DnsGate, name: &str, rtype: RecordType) -> Message {
        let query = dns_query(name, rtype);
        let id = Message::from_vec(&query).unwrap().metadata.id;
        let reply = gate
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query)
            .unwrap_or_else(|| panic!("the gate answers {name} {rtype:?} itself"));
        let reply = Message::from_vec(&reply).expect("the gate's reply parses");
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(reply.metadata.id, id, "the reply echoes the query's id");
        assert!(reply.answers.is_empty(), "the gate's reply answers nothing");
        assert_eq!(
            reply.queries.first().map(Query::query_type),
            Some(rtype),
            "the question is echoed back"
        );
        reply
    }

    /// NET-141's deny-all case, at the relay: a deny-all box's query for a
    /// name outside the box zone is answered NXDOMAIN by the relay itself,
    /// whatever its record type, citing the root-owned SOA whose 15 s
    /// minimum and TTL bound the negative cache, and never reaches the switch — so no
    /// resolver beyond the one Minimal owns for the box sees the name — and
    /// opens no conntrack window. A zone name, `host.min.internal` among
    /// them, is forwarded for A (NET-072); any other type for a zone name is
    /// answered NODATA and never reaches the switch either.
    #[tokio::test]
    async fn unmatched_name_nxdomain_with_zone_negative_ttl() {
        let mut harness = spawn_test_relay(&deny_all_egress());

        for rtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
            let query = udp_payload_frame(
                LEASE,
                40000,
                RESOLVER,
                53,
                &dns_query("example.com.", rtype),
            );
            harness.box_end.write_all(&query).unwrap();

            let reply_frame = read_box_frame(&harness)
                .await
                .expect("the relay answers the deny-all box's lookup");
            let (pkt, payload) = udp_datagram(&reply_frame)
                .unwrap_or_else(|| panic!("the reply is a UDP frame: {rtype:?}"));
            assert_eq!(
                pkt.src,
                SocketAddrV4::new(RESOLVER, 53),
                "from the resolver"
            );
            assert_eq!(
                pkt.dst,
                SocketAddrV4::new(LEASE, 40000),
                "to the query's source"
            );
            let reply = Message::from_vec(payload).expect("the reply is a DNS message");
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NXDomain,
                "a deny-all box's {rtype:?} lookup outside the zone is NXDOMAIN"
            );
            assert!(reply.answers.is_empty(), "NXDOMAIN answers nothing");
            assert_cites_root_soa(&reply);

            // The query never reached the switch: the sentinel written after
            // it is the next thing the switch sees.
            let sentinel = arp_frame(LEASE);
            harness.box_end.write_all(&sentinel).unwrap();
            let next =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("the relay keeps forwarding")
                    .expect("the switch side stays open");
            assert_eq!(
                next, sentinel,
                "the refused {rtype:?} query never reached the switch"
            );

            // And it opened no conntrack window: a datagram from the resolver
            // back to the query's source port is unsolicited, so the ingress
            // gate drops it and the ARP passer behind it is all the box sees.
            let bogus = udp_payload_frame(
                RESOLVER,
                53,
                LEASE,
                40000,
                &dns_response("example.com.", &[Ipv4Addr::new(93, 184, 215, 14)]),
            );
            harness.switch.write_all(&wire_frame(&bogus)).await.unwrap();
            let passer = arp_frame(LEASE);
            harness
                .switch
                .write_all(&wire_frame(&passer))
                .await
                .unwrap();
            let next = read_box_frame(&harness)
                .await
                .expect("the ingress gate keeps deciding");
            assert_eq!(
                next, passer,
                "a refused {rtype:?} query opened no conntrack window"
            );
        }

        // A zone name of any type but A is answered NODATA at the relay: the
        // zone's resolver would send it on to the host's resolvers.
        let mut port = 41000;
        for name in ["x.min.internal.", "host.min.internal."] {
            for rtype in [
                RecordType::TXT,
                RecordType::MX,
                RecordType::CNAME,
                RecordType::SRV,
            ] {
                port += 1;
                let query = udp_payload_frame(LEASE, port, RESOLVER, 53, &dns_query(name, rtype));
                harness.box_end.write_all(&query).unwrap();
                let reply_frame = read_box_frame(&harness)
                    .await
                    .expect("the relay answers the deny-all box's zone lookup");
                let (pkt, payload) = udp_datagram(&reply_frame)
                    .unwrap_or_else(|| panic!("the reply is a UDP frame: {name} {rtype:?}"));
                assert_eq!(
                    pkt.dst,
                    SocketAddrV4::new(LEASE, port),
                    "to the query's source"
                );
                let reply = Message::from_vec(payload).expect("the reply is a DNS message");
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::NoError,
                    "{name} {rtype:?} is NODATA"
                );
                assert!(reply.answers.is_empty(), "NODATA answers nothing");

                let sentinel = arp_frame(LEASE);
                harness.box_end.write_all(&sentinel).unwrap();
                let next =
                    tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                        .await
                        .expect("the relay keeps forwarding")
                        .expect("the switch side stays open");
                assert_eq!(
                    next, sentinel,
                    "the {name} {rtype:?} query never reached the switch"
                );
            }
        }

        // Zone names pass for A: a sibling's name and the host row are
        // forwarded to the resolver that answers the zone.
        for (port, name) in [
            (40001, "web.min.internal."),
            (40002, "host.min.internal."),
            (40003, "x.min.internal."),
        ] {
            let query =
                udp_payload_frame(LEASE, port, RESOLVER, 53, &dns_query(name, RecordType::A));
            harness.box_end.write_all(&query).unwrap();
            let forwarded =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("a zone query is forwarded")
                    .expect("the switch side stays open");
            assert_eq!(forwarded, query, "{name} passes to the resolver");
        }

        // The partial allow list: a box allowed only github.com is refused
        // example.com at once, in every record type, and the query never
        // reaches the switch. github.com and the zone keep forwarding.
        let mut harness = spawn_test_relay(&github_only_egress());
        let mut port = 42000;
        for name in ["example.com.", "api.github.com.", "github.com.evil."] {
            for rtype in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
                port += 1;
                let query = udp_payload_frame(LEASE, port, RESOLVER, 53, &dns_query(name, rtype));
                harness.box_end.write_all(&query).unwrap();
                let reply_frame = read_box_frame(&harness)
                    .await
                    .expect("the relay answers the allow-list box's lookup");
                let (pkt, payload) = udp_datagram(&reply_frame)
                    .unwrap_or_else(|| panic!("the reply is a UDP frame: {name} {rtype:?}"));
                assert_eq!(pkt.src, SocketAddrV4::new(RESOLVER, 53));
                assert_eq!(pkt.dst, SocketAddrV4::new(LEASE, port));
                let reply = Message::from_vec(payload).expect("the reply is a DNS message");
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::NXDomain,
                    "{name} {rtype:?} is REFUSED for a box allowed only github.com"
                );
                assert!(reply.answers.is_empty(), "NXDOMAIN answers nothing");

                let sentinel = arp_frame(LEASE);
                harness.box_end.write_all(&sentinel).unwrap();
                let next =
                    tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                        .await
                        .expect("the relay keeps forwarding")
                        .expect("the switch side stays open");
                assert_eq!(
                    next, sentinel,
                    "the refused {name} {rtype:?} query never reached the switch"
                );
            }
        }
        for name in [
            "github.com.",
            "GitHub.COM.",
            "web.min.internal.",
            "host.min.internal.",
        ] {
            port += 1;
            let query =
                udp_payload_frame(LEASE, port, RESOLVER, 53, &dns_query(name, RecordType::A));
            harness.box_end.write_all(&query).unwrap();
            let forwarded =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("an allowed or zone query is forwarded")
                    .expect("the switch side stays open");
            assert_eq!(forwarded, query, "{name} passes to the resolver");
        }
    }

    /// The refusal's diagnostics (NET-141): one warning names the box and
    /// the refused name, and a burst of lookups for the same name writes it
    /// once.
    #[test]
    fn unmatched_name_refusal_is_logged_once_per_name() {
        let capture = captured_log();
        let gate = gate_for(&github_only_egress());
        let lines = |name: &str| {
            capture
                .contents()
                .lines()
                .filter(|line| {
                    line.contains("answered NXDOMAIN for a name the box's allow_dns_hosts")
                        && line.contains(&format!("name={name}"))
                        && line.contains(&format!("session_id={LEASE}"))
                })
                .count()
        };
        for rtype in [RecordType::A, RecordType::AAAA, RecordType::A] {
            let reply = reply_to(&gate, "refused-once.example.", rtype);
            assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        }
        assert_eq!(lines("refused-once.example"), 1, "one line for the burst");
        let other = "refused-other.example";
        let reply = reply_to(&gate, &format!("{other}."), RecordType::A);
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(
            lines(other),
            1,
            "a second name is not silenced by the first"
        );
    }

    proptest::proptest! {
        /// NET-141's property: for every allow list, every name and every
        /// record type, a query for a name the list does not match and that
        /// is outside the box zone is answered REFUSED at the relay and never
        /// forwarded. A name the list matches, in any case and with or
        /// without the root dot, is never refused. The empty list is the
        /// deny-all box's.
        #[test]
        fn unmatched_name_never_forwarded_for_any_allow_set(
            patterns in proptest::collection::vec(r"[a-z0-9]{1,6}(\.[a-z0-9]{1,6}){0,2}\.(com|org|dev)", 0..4),
            asked in r"[a-zA-Z0-9]{1,6}(\.[a-zA-Z0-9]{1,6}){0,2}\.(com|org|dev|min\.internal|MIN\.INTERNAL)",
            pick in proptest::option::of(proptest::prelude::any::<proptest::sample::Index>()),
            upper in proptest::prelude::any::<bool>(),
            dot in proptest::prelude::any::<bool>(),
            rtype in proptest::sample::select(vec![
                RecordType::A, RecordType::AAAA, RecordType::TXT, RecordType::MX,
                RecordType::HTTPS, RecordType::CNAME,
            ]),
        ) {
            // The list as the box wrote it: with or without the root dot.
            let written: Vec<String> = patterns
                .iter()
                .map(|pattern| if dot { format!("{pattern}.") } else { pattern.clone() })
                .collect();
            let policy = boxes::BoxPolicy {
                egress: Some(boxes::EgressPolicy {
                    allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                    allow_subnets: Some(Vec::new()),
                    allow_dns_hosts: Some(written),
                    deny_subnets: None,
                }),
                ingress: None,
                credentialed_upstream: None,
                quic443: None,
            };
            let gate = gate_for(&policy);
            // Half the time the name asked is one of the patterns, in a case
            // the matcher must see through. A name on the wire is always
            // fully qualified.
            let mut name = match (pick, patterns.is_empty()) {
                (Some(index), false) => index.get(&patterns).clone(),
                _ => asked,
            };
            if upper {
                name = name.to_ascii_uppercase();
            }
            name.push('.');
            let matched = patterns.contains(&normalized(&name));
            // The zone a refusal spares: the switch's own, narrower match for
            // the deny-all box, the zone in any case for a partial list.
            let parsed = Name::from_ascii(&name).unwrap();
            let zone = if patterns.is_empty() {
                answered_on_the_switch(&parsed)
            } else {
                in_zone(&Query::query(parsed, rtype))
            };
            let rcode = rcode_of(&gate, &multi_query(&[(name.as_str(), rtype)]));
            if !matched && !zone {
                proptest::prop_assert_eq!(
                    rcode,
                    Some(ResponseCode::NXDomain),
                    "{} {:?} under {:?} is refused, never forwarded", name, rtype, patterns
                );
                proptest::prop_assert!(
                    cites_root_soa(&gate, &multi_query(&[(name.as_str(), rtype)])),
                    "{} {:?} under {:?}: the refusal cites the root SOA", name, rtype, patterns
                );
            } else {
                // A zone name can still be NXDOMAIN (NET-006), but never the
                // refusal's: that one alone cites the root-owned SOA.
                proptest::prop_assert!(
                    !cites_root_soa(&gate, &multi_query(&[(name.as_str(), rtype)])),
                    "{} {:?} under {:?} is not refused", name, rtype, patterns
                );
            }
            // Behind a name the list matches, an unmatched name still cannot
            // ride the query out.
            if let (Some(first), false, false) = (patterns.first(), matched, zone) {
                let rcode = rcode_of(
                    &gate,
                    &multi_query(&[(format!("{first}.").as_str(), RecordType::A), (name.as_str(), rtype)]),
                );
                proptest::prop_assert_eq!(rcode, Some(ResponseCode::NXDomain));
            }
        }
    }

    /// An empty name list that is not the deny-all shape refuses nothing: a
    /// box created with only `--allow-subnets 0.0.0.0/0` gets
    /// `allow_dns_hosts = Some([])`, and its query for an outside name is
    /// forwarded, not answered by the gate (NET-141).
    #[test]
    fn empty_name_list_with_subnets_forwards_outside_names() {
        let policy = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(vec!["0.0.0.0/0".into()]),
                allow_dns_hosts: Some(Vec::new()),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let gate = gate_for(&policy);
        let query = dns_query("example.com.", RecordType::A);
        assert!(
            gate.intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query)
                .is_none(),
            "the A query for example.com is forwarded"
        );
    }

    /// The deny-all refusal at the gate itself: REFUSED for a name outside
    /// the zone in every record type, with the id and question kept; a zone
    /// name's A query is forwarded and every other type answered NODATA; and
    /// a zone name in front cannot carry a second, outside name or a second,
    /// non-A type past the gate.
    #[test]
    fn deny_all_box_refuses_names_outside_the_zone() {
        let gate = gate_for(&deny_all_egress());

        for rtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::TXT,
            RecordType::MX,
            RecordType::HTTPS,
        ] {
            let reply = reply_to(&gate, "example.com.", rtype);
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NXDomain,
                "{rtype:?} outside the zone is REFUSED"
            );
        }
        // Case and the root dot do not move a name into or out of the zone,
        // and a lookalike of the zone is outside it.
        for name in ["Example.COM", "web.min.internal.example.com."] {
            let reply = reply_to(&gate, name, RecordType::A);
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NXDomain,
                "{name} is outside the zone"
            );
        }

        // Built with `Name::from_ascii`, which keeps the case and the escapes
        // as given (`dns_query` goes through IDNA, which lowercases).
        let ascii_query = |name: &str, rtype: RecordType| {
            let mut query = Message::query();
            query.add_query(Query::query(Name::from_ascii(name).unwrap(), rtype));
            query.to_vec().unwrap()
        };
        let rcode_for = |name: &str, rtype: RecordType| {
            gate.intercept_query(&SocketAddrV4::new(RESOLVER, 53), &ascii_query(name, rtype))
                .map(|reply| Message::from_vec(&reply).unwrap().metadata.response_code)
        };

        for name in [
            "web.min.internal.",
            "host.min.internal.",
            "HOST.min.internal",
            "X.min.internal.",
        ] {
            assert_eq!(
                rcode_for(name, RecordType::A),
                None,
                "the zone name {name} is forwarded"
            );
            assert_eq!(
                rcode_for(name, RecordType::AAAA),
                Some(ResponseCode::NoError),
                "the zone name {name}'s AAAA is NODATA"
            );
        }

        // The switch's resolver matches the zone by a case-sensitive suffix
        // and forwards the apex itself, so neither passes as the zone here;
        // and one label holding an escaped dot sits under `internal`, not
        // under the zone.
        for name in [
            "x.MIN.INTERNAL.",
            "x.Min.Internal.",
            "x.min.INTERNAL.",
            "min.internal.",
            "evil\\.min.internal.",
        ] {
            for rtype in [RecordType::A, RecordType::TXT] {
                assert_eq!(
                    rcode_for(name, rtype),
                    Some(ResponseCode::NXDomain),
                    "{name} {rtype:?} is REFUSED"
                );
            }
        }

        // Two questions, the zone's first: the second is outside the zone,
        // so the whole query is refused rather than forwarded.
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_utf8("host.min.internal.").unwrap(),
            RecordType::A,
        ));
        query.add_query(Query::query(
            Name::from_utf8("example.com.").unwrap(),
            RecordType::A,
        ));
        let reply = gate
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query.to_vec().unwrap())
            .expect("a query carrying an outside name is answered at the gate");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);

        // A zone name of any type but A is NODATA: the zone's resolver
        // answers only A itself and sends the rest to the host's resolvers.
        for name in ["x.min.internal.", "host.min.internal."] {
            for rtype in [
                RecordType::TXT,
                RecordType::MX,
                RecordType::CNAME,
                RecordType::SRV,
                RecordType::NS,
            ] {
                let reply = reply_to(&gate, name, rtype);
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::NoError,
                    "the zone name {name}'s {rtype:?} is NODATA"
                );
            }
        }

        // Two zone questions, an A and a TXT: the TXT keeps the whole query
        // at the gate, NODATA with both questions echoed.
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_utf8("host.min.internal.").unwrap(),
            RecordType::A,
        ));
        query.add_query(Query::query(
            Name::from_utf8("x.min.internal.").unwrap(),
            RecordType::TXT,
        ));
        let id = query.metadata.id;
        let reply = gate
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query.to_vec().unwrap())
            .expect("a zone query carrying a non-A question is answered at the gate");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.metadata.id, id);
        assert!(reply.answers.is_empty());
        assert_eq!(reply.queries, query.queries, "both questions are echoed");

        // A non-zone name beside a zone non-A: REFUSED wins.
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_utf8("x.min.internal.").unwrap(),
            RecordType::TXT,
        ));
        query.add_query(Query::query(
            Name::from_utf8("example.com.").unwrap(),
            RecordType::A,
        ));
        let reply = gate
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query.to_vec().unwrap())
            .expect("a query carrying an outside name is answered at the gate");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);

        // Still only this box's resolver at DNS's port.
        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 5353),
                &dns_query("example.com.", RecordType::A)
            )
            .is_none(),
            "a datagram to another port is not this gate's"
        );
    }

    /// An allow-list box keeps forwarding a name its list matches, and an
    /// allow-all box keeps forwarding every name outside the zone, in every
    /// type but NET-136's, which they keep answering NODATA.
    #[test]
    fn allow_list_and_allow_all_boxes_keep_forwarding() {
        let allow_all = boxes::BoxPolicy {
            egress: None,
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        for (policy, names) in [
            (github_only_egress(), &["github.com."][..]),
            (allow_all, &["example.com.", "github.com."][..]),
        ] {
            let gate = gate_for(&policy);
            for &name in names {
                for rtype in [RecordType::A, RecordType::TXT] {
                    assert!(
                        gate.intercept_query(
                            &SocketAddrV4::new(RESOLVER, 53),
                            &dns_query(name, rtype)
                        )
                        .is_none(),
                        "{name} {rtype:?} is forwarded for {:?}",
                        policy.egress
                    );
                }
                let reply = reply_to(&gate, name, RecordType::AAAA);
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::NoError,
                    "{name} AAAA stays NODATA"
                );
            }
        }
    }

    /// NET-006: a non-A query (TXT, MX, CNAME, SRV, NS, AAAA, ANY) for a box-zone
    /// (`*.min.internal`) name is answered NODATA by the relay itself and
    /// never reaches the host's upstream resolvers, while an A query for the
    /// same zone name is forwarded so resolution works, and a non-A query
    /// for a name outside the zone is forwarded too.
    #[test]
    fn non_a_zone_queries_are_nodata() {
        let gate = test_gate();

        for rtype in [
            RecordType::TXT,
            RecordType::MX,
            RecordType::CNAME,
            RecordType::SRV,
            RecordType::NS,
            RecordType::AAAA,
            RecordType::ANY,
        ] {
            for name in ["x.min.internal.", "host.min.internal."] {
                let query = dns_query(name, rtype);
                let id = Message::from_vec(&query).unwrap().metadata.id;
                let reply = gate
                    .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query)
                    .unwrap_or_else(|| panic!("a {rtype:?} query for {name} is intercepted"));
                let message = Message::from_vec(&reply).expect("the synthesized reply parses");
                assert_eq!(message.metadata.id, id, "the reply echoes the query's id");
                assert_eq!(message.metadata.message_type, MessageType::Response);
                assert_eq!(
                    message.metadata.response_code,
                    ResponseCode::NoError,
                    "NODATA is NOERROR, not NXDOMAIN"
                );
                assert!(message.answers.is_empty(), "NODATA answers nothing");
                assert_eq!(
                    message.queries.first().unwrap().query_type(),
                    rtype,
                    "the question is echoed back"
                );
            }
        }

        // An A query for a zone name is forwarded, so resolution works.
        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 53),
                &dns_query("x.min.internal.", RecordType::A)
            )
            .is_none(),
            "an A query for a zone name is forwarded"
        );

        // A TXT query for a name outside the zone is forwarded.
        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 53),
                &dns_query("github.com.", RecordType::TXT)
            )
            .is_none(),
            "a non-A query for a non-zone name is forwarded"
        );
    }

    /// A query of `questions` built with `Name::from_ascii`, which keeps the
    /// case as given (`dns_query` goes through IDNA, which lowercases).
    fn multi_query(questions: &[(&str, RecordType)]) -> Message {
        let mut query = Message::query();
        for (name, rtype) in questions {
            query.add_query(Query::query(Name::from_ascii(name).unwrap(), *rtype));
        }
        query
    }

    /// The gate's reply to `query`, or `None` when it forwards it; a reply
    /// is asserted to echo the id and every question and to answer nothing.
    fn rcode_of(gate: &DnsGate, query: &Message) -> Option<ResponseCode> {
        let reply =
            gate.intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query.to_vec().unwrap())?;
        let reply = Message::from_vec(&reply).expect("the gate's reply parses");
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(reply.metadata.id, query.metadata.id, "the id is echoed");
        assert_eq!(reply.queries, query.queries, "every question is echoed");
        assert!(reply.answers.is_empty(), "the gate's reply answers nothing");
        Some(reply.metadata.response_code)
    }

    /// Whether the gate's own reply to `query` cites the root-owned SOA: the
    /// mark of the allow-list refusal (NET-141), which the zone's own
    /// NXDOMAIN (NET-006) never carries.
    fn cites_root_soa(gate: &DnsGate, query: &Message) -> bool {
        gate.intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query.to_vec().unwrap())
            .map(|reply| Message::from_vec(&reply).expect("the gate's reply parses"))
            .is_some_and(|reply| {
                reply
                    .authorities
                    .iter()
                    .any(|r| r.name == Name::root() && r.record_type() == RecordType::SOA)
            })
    }

    /// The allow-list box and the allow-all box: the boxes the zone and
    /// NET-136 rules decide, as opposed to the deny-all box's refusal.
    fn forwarding_gates() -> [DnsGate; 2] {
        [
            test_gate(),
            gate_for(&boxes::BoxPolicy {
                egress: None,
                ingress: None,
                credentialed_upstream: None,
                quic443: None,
            }),
        ]
    }

    /// NET-006 and NET-136 read every question, not only the first: the
    /// switch's resolver walks them all, so a zone name or an AAAA behind an
    /// ordinary A would otherwise ride the forwarded query upstream.
    #[test]
    fn every_question_is_read_for_nodata() {
        for gate in forwarding_gates() {
            for questions in [
                [
                    ("github.com.", RecordType::A),
                    ("x.min.internal.", RecordType::TXT),
                ],
                [
                    ("github.com.", RecordType::A),
                    ("github.com.", RecordType::AAAA),
                ],
                [
                    ("github.com.", RecordType::A),
                    ("github.com.", RecordType::HTTPS),
                ],
            ] {
                assert_eq!(
                    rcode_of(&gate, &multi_query(&questions)),
                    Some(ResponseCode::NoError),
                    "{questions:?} is NODATA"
                );
            }
            // Every question an A, the zone's in the switch's own form:
            // forwarded, so resolution works.
            assert_eq!(
                rcode_of(
                    &gate,
                    &multi_query(&[
                        ("github.com.", RecordType::A),
                        ("x.min.internal.", RecordType::A),
                    ])
                ),
                None,
            );
        }
    }

    /// NET-006: a zone name the switch's resolver would send upstream — the
    /// apex, or a zone suffix not in exact lowercase, which its
    /// case-sensitive suffix match misses — is answered NXDOMAIN at the
    /// relay, in any record type and in any question; the case of the labels
    /// below the zone does not matter to that match, so those still forward.
    #[test]
    fn zone_names_the_switch_would_forward_are_nxdomain() {
        for gate in forwarding_gates() {
            for name in [
                "x.MIN.INTERNAL.",
                "x.Min.Internal.",
                "x.min.INTERNAL.",
                "min.internal.",
                "MIN.INTERNAL.",
            ] {
                for rtype in [RecordType::A, RecordType::TXT, RecordType::AAAA] {
                    assert_eq!(
                        rcode_of(&gate, &multi_query(&[(name, rtype)])),
                        Some(ResponseCode::NXDomain),
                        "{name} {rtype:?} is NXDOMAIN"
                    );
                }
            }
            // Behind an ordinary first question, too.
            assert_eq!(
                rcode_of(
                    &gate,
                    &multi_query(&[
                        ("github.com.", RecordType::A),
                        ("x.MIN.INTERNAL.", RecordType::A),
                    ])
                ),
                Some(ResponseCode::NXDomain),
            );
            for name in ["X.min.internal.", "host.min.internal."] {
                assert_eq!(
                    rcode_of(&gate, &multi_query(&[(name, RecordType::A)])),
                    None,
                    "{name} is answered on the switch, so forwarded"
                );
            }
        }

        // The deny-all box keeps its own, stronger answer for the same names.
        let gate = gate_for(&deny_all_egress());
        for name in ["x.MIN.INTERNAL.", "min.internal."] {
            assert_eq!(
                rcode_of(&gate, &multi_query(&[(name, RecordType::A)])),
                Some(ResponseCode::NXDomain),
                "{name} stays REFUSED for a deny-all box"
            );
        }
    }

    /// The question the relay names in its log line is the one that decided
    /// its answer, not the first: a zone name in front of an outside name is
    /// not what a deny-all box's refusal is for, and an ordinary A in front
    /// of a forwarded zone name or an AAAA is not what NXDOMAIN or NODATA
    /// answered.
    #[test]
    fn the_deciding_question_is_the_one_named() {
        let decided = |gate: &DnsGate, questions: &[(&str, RecordType)]| {
            gate.decide(&multi_query(questions)).map(|(q, rcode)| {
                (
                    normalized(&q.name().to_lowercase().to_string()),
                    q.query_type(),
                    rcode,
                )
            })
        };

        let deny_all = gate_for(&deny_all_egress());
        assert_eq!(
            decided(
                &deny_all,
                &[
                    ("host.min.internal.", RecordType::A),
                    ("example.com.", RecordType::A),
                ]
            ),
            Some(("example.com".into(), RecordType::A, ResponseCode::NXDomain)),
        );

        for gate in forwarding_gates() {
            assert_eq!(
                decided(
                    &gate,
                    &[
                        ("github.com.", RecordType::A),
                        ("x.MIN.INTERNAL.", RecordType::TXT),
                    ]
                ),
                Some((
                    "x.min.internal".into(),
                    RecordType::TXT,
                    ResponseCode::NXDomain
                )),
            );
            assert_eq!(
                decided(
                    &gate,
                    &[
                        ("github.com.", RecordType::A),
                        ("github.com.", RecordType::AAAA),
                    ]
                ),
                Some(("github.com".into(), RecordType::AAAA, ResponseCode::NoError)),
            );
        }
    }

    /// A zone name whose label below the zone holds a non-ASCII byte is
    /// still the zone to the NODATA rule, as it is to the switch: its non-A
    /// query is answered NODATA at the relay, never forwarded upstream, and
    /// its A query is forwarded like any zone A.
    #[test]
    fn a_non_ascii_label_below_the_zone_is_the_zone() {
        let name = Name::from_labels(["h\u{e9}llo".as_bytes(), b"min", b"internal"]).unwrap();
        let query = |rtype: RecordType| {
            let mut query = Message::query();
            query.add_query(Query::query(name.clone(), rtype));
            query
        };
        let [allow_list, allow_all] = forwarding_gates();
        for gate in [allow_list, allow_all, gate_for(&deny_all_egress())] {
            for rtype in [RecordType::TXT, RecordType::MX] {
                assert_eq!(
                    rcode_of(&gate, &query(rtype)),
                    Some(ResponseCode::NoError),
                    "{rtype:?} for a non-ASCII zone name is NODATA"
                );
            }
            assert_eq!(rcode_of(&gate, &query(RecordType::A)), None);
        }
    }

    /// An undeclared `allow_dns_hosts` pins nothing — the deny-all-by-subnet
    /// box that declared no names gains no addresses by resolving — and a
    /// name outside the declared set pins nothing either.
    #[tokio::test]
    async fn undeclared_names_and_hosts_pin_nothing() {
        // The address-deny-all declaration of the existing egress proofs,
        // with no name list: resolving must not open it.
        let policy = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: None,
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: None,
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let mut harness = spawn_test_relay(&policy);

        let query = udp_payload_frame(
            LEASE,
            40000,
            RESOLVER,
            53,
            &dns_query("anything.example.", RecordType::A),
        );
        harness.box_end.write_all(&query).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the query is forwarded")
            .expect("the switch side stays open");
        let response = dns_response("anything.example.", &[Ipv4Addr::new(203, 0, 113, 20)]);
        let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40000, &response);
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the reply passes through");

        let connect = egress_tcp_frame(LEASE, Ipv4Addr::new(203, 0, 113, 20), 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&connect).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(
            next, sentinel,
            "a box that declared no names gains no addresses by resolving"
        );

        // And the named box pins nothing for a name it did not declare:
        // the intersection trigger is the declared name, not any name.
        let gate = test_gate();
        let now = Instant::now();
        gate.observe_response(
            &SocketAddrV4::new(RESOLVER, 53),
            &dns_response("not-declared.example.", &[Ipv4Addr::new(198, 51, 100, 9)]),
            now,
        );
        assert!(
            !gate.admits_destination([198, 51, 100, 9], now),
            "a name outside the declared set pins nothing"
        );
    }

    /// The reply from anywhere but the resolver is not observed, and a reply
    /// with no question section to match pins nothing (fail closed).
    #[test]
    fn only_the_resolver_and_only_named_replies_pin() {
        let gate = test_gate();
        let now = Instant::now();

        // A reply from another source: not this gate's business.
        let response = dns_response("github.com.", &[Ipv4Addr::new(198, 51, 100, 9)]);
        gate.observe_response(
            &SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
            &response,
            now,
        );
        assert!(
            !gate.admits_destination([198, 51, 100, 9], now),
            "a reply from a foreign source pins nothing"
        );

        // A reply with no question: no name to match, so nothing is pinned.
        let mut questionless = Message::response(0x522b, OpCode::Query);
        questionless.metadata.message_type = MessageType::Response;
        questionless.add_answer(Record::from_rdata(
            Name::from_utf8("github.com.").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 9))),
        ));
        let bytes = questionless.to_vec().expect("the reply encodes");
        gate.observe_response(&SocketAddrV4::new(RESOLVER, 53), &bytes, now);
        assert!(
            !gate.admits_destination([198, 51, 100, 9], now),
            "a reply with no question to match pins nothing"
        );
    }

    /// A name the steered boxes allow that is not credentialed: it is not
    /// steered, and the allow list matches it, so it is forwarded.
    const UNSTEERED_HOST: &str = "example.org";

    /// The GitHub module's host set, as the caller hands it to
    /// [`DnsGate::with_steering`].
    const STEERED_HOSTS: &[&str] = &[
        "github.com",
        "api.github.com",
        "uploads.github.com",
        "codeload.github.com",
    ];

    /// The Box Egress Proxy's address on the default switch.
    fn proxy_address() -> Ipv4Addr {
        ::switch::SwitchSubnet::default().box_egress_proxy_address()
    }

    /// A box that allows the GitHub hosts and declares a credentialed
    /// upstream with `steering`, or with no steering (which resolves to
    /// `dns`) when it is `None`.
    fn steered_policy(steering: Option<boxes::core::bep::Steering>) -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: Some(
                    STEERED_HOSTS
                        .iter()
                        .chain(&[UNSTEERED_HOST])
                        .map(|h| (*h).to_string())
                        .collect(),
                ),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: Some(boxes::CredentialedUpstream {
                bep: boxes::core::bep::BepSettings {
                    steering,
                    ..Default::default()
                },
                secrets: Default::default(),
                store_upstreams: Vec::new(),
            }),
            quic443: None,
        }
    }

    /// A gate over `policy`, steered with `listener`.
    fn steered_gate(
        policy: &boxes::BoxPolicy,
        listener: &crate::net::dns::ProxyListenerState,
    ) -> DnsGate {
        gate_for(policy).with_steering(policy, STEERED_HOSTS, proxy_address(), listener.clone())
    }

    /// The gate's reply to a `name` query of `rtype`, parsed, or `None` when
    /// the gate forwards it.
    fn steered_reply(gate: &DnsGate, name: &str, rtype: RecordType) -> Option<Message> {
        let query = dns_query(name, rtype);
        let id = Message::from_vec(&query).unwrap().metadata.id;
        let reply = gate.intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query)?;
        let reply = Message::from_vec(&reply).expect("the gate's reply parses");
        assert_eq!(reply.metadata.id, id, "the reply echoes the query's id");
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(reply.queries.first().unwrap().query_type(), rtype);
        Some(reply)
    }

    /// BEP-062: while the proxy's listener is down, a `dns` or `both` box's
    /// A lookup of a credentialed name is answered SERVFAIL by the relay and
    /// never forwarded to real DNS. The warning names the name and the box,
    /// once per name per minute. Once the listener is live, the same lookup
    /// gets the proxy's address. A `proxy_env` or `off` box is not steered.
    #[test]
    fn steered_name_servfail_while_proxy_down() {
        let capture = captured_log();
        let listener = crate::net::dns::ProxyListenerState::down();
        for steering in [
            None,
            Some(boxes::core::bep::Steering::Dns),
            Some(boxes::core::bep::Steering::Both),
        ] {
            let gate = steered_gate(&steered_policy(steering), &listener);
            for name in ["github.com.", "API.GitHub.com.", "codeload.github.com"] {
                let reply = steered_reply(&gate, name, RecordType::A)
                    .unwrap_or_else(|| panic!("{steering:?}: {name} is answered, not forwarded"));
                assert_eq!(
                    reply.metadata.response_code,
                    ResponseCode::ServFail,
                    "{steering:?}: {name} fails closed while the proxy is down"
                );
                assert!(reply.answers.is_empty(), "SERVFAIL carries no address");
            }
            // An allowed name outside the credentialed set still forwards.
            assert!(steered_reply(&gate, "example.org.", RecordType::A).is_none());
            // A name the allow list does not match is refused (NET-141),
            // never forwarded.
            assert_eq!(
                steered_reply(&gate, "example.com.", RecordType::A)
                    .map(|reply| reply.metadata.response_code),
                Some(ResponseCode::NXDomain)
            );
        }
        let logged = capture.contents();
        for expected in [
            "answered SERVFAIL for a steered name",
            "name=github.com",
            "name=api.github.com",
            &format!("session_id={LEASE}"),
        ] {
            assert!(
                logged.contains(expected),
                "the warning carries {expected:?}: {logged}"
            );
        }
        // The warning is rate-limited per name: one more lookup adds no line.
        let before = logged
            .matches("answered SERVFAIL for a steered name")
            .count();
        let gate = steered_gate(&steered_policy(None), &listener);
        steered_reply(&gate, "github.com.", RecordType::A);
        steered_reply(&gate, "github.com.", RecordType::A);
        let after = capture
            .contents()
            .matches("answered SERVFAIL for a steered name")
            .count();
        assert_eq!(after, before + 1, "one warning per name per minute per box");

        // Live: the steered A lookup answers the proxy's address.
        assert!(listener.set_live(true), "down to live is a change");
        assert!(
            capture
                .contents()
                .contains("the Box Egress Proxy's listener is live"),
            "the listener's return writes one info line"
        );
        let reply = steered_reply(&gate, "github.com.", RecordType::A).expect("answered here");
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        let addresses: Vec<_> = reply
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(address) => Some(address.0),
                _ => None,
            })
            .collect();
        assert_eq!(addresses, vec![proxy_address()]);

        // A query mixing a steered and an unsteered question is SERVFAIL,
        // neither forwarded nor half answered.
        let mut query = Message::query();
        query.add_query(Query::query(
            Name::from_utf8("github.com.").unwrap(),
            RecordType::A,
        ));
        query.add_query(Query::query(
            Name::from_utf8("example.org.").unwrap(),
            RecordType::A,
        ));
        let reply = gate
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &query.to_vec().unwrap())
            .expect("a mixed query is answered at the gate");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(reply.answers.is_empty(), "a mixed query gets no address");

        // Down again: SERVFAIL again, never the real address.
        assert!(listener.set_live(false));
        let reply = steered_reply(&gate, "github.com.", RecordType::A).expect("answered here");
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);

        // A steered A question beside an AAAA, HTTPS or SVCB question is
        // SERVFAIL while the proxy is down, never NODATA. While the proxy is
        // live, the A question gets the proxy's address.
        for other in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
            let mut query = Message::query();
            query.add_query(Query::query(
                Name::from_utf8("github.com.").unwrap(),
                RecordType::A,
            ));
            query.add_query(Query::query(Name::from_utf8("github.com.").unwrap(), other));
            let bytes = query.to_vec().unwrap();
            for live in [false, true] {
                listener.set_live(live);
                let reply = gate
                    .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &bytes)
                    .expect("a mixed-type steered query is answered at the gate");
                let reply = Message::from_vec(&reply).unwrap();
                if live {
                    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
                    assert_eq!(reply.answers.len(), 1, "{other:?}: only the A is answered");
                } else {
                    assert_eq!(
                        reply.metadata.response_code,
                        ResponseCode::ServFail,
                        "{other:?}: the steered A fails closed"
                    );
                    assert!(reply.answers.is_empty());
                }
            }
        }
        listener.set_live(false);

        // A box whose steering does not use DNS is not steered here.
        for steering in [
            boxes::core::bep::Steering::ProxyEnv,
            boxes::core::bep::Steering::Off,
        ] {
            let gate = steered_gate(&steered_policy(Some(steering)), &listener);
            assert!(
                steered_reply(&gate, "github.com.", RecordType::A).is_none(),
                "{steering:?}: the lookup is forwarded"
            );
        }
    }

    /// BEP-078: a `dns` or `both` box's AAAA, HTTPS and SVCB lookups of a
    /// steered name are answered NODATA, whether the proxy's listener is
    /// live or down, and never forwarded.
    #[test]
    fn steered_name_aaaa_https_svcb_are_nodata() {
        let listener = crate::net::dns::ProxyListenerState::down();
        for live in [false, true] {
            listener.set_live(live);
            for steering in [None, Some(boxes::core::bep::Steering::Both)] {
                let gate = steered_gate(&steered_policy(steering), &listener);
                for name in STEERED_HOSTS {
                    for rtype in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
                        let reply = steered_reply(&gate, name, rtype).unwrap_or_else(|| {
                            panic!("live={live} {steering:?}: {rtype:?} {name} is answered here")
                        });
                        assert_eq!(
                            reply.metadata.response_code,
                            ResponseCode::NoError,
                            "NODATA is NOERROR"
                        );
                        assert!(reply.answers.is_empty(), "NODATA answers nothing");
                    }
                }
            }
        }
    }

    #[test]
    fn admits_name_answers_as_the_gate_does() {
        let policy = |hosts: Option<&[&str]>| boxes::EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: hosts.map(|hosts| hosts.iter().map(ToString::to_string).collect()),
            allow_protocols: None,
            deny_subnets: None,
        };
        let listed = policy(Some(&["storage.googleapis.com."]));
        assert!(admits_name(Some(&listed), "Storage.GoogleApis.com"));
        assert!(!admits_name(Some(&listed), "example.com"));
        assert!(admits_name(Some(&listed), "web.min.internal"));
        assert!(admits_name(None, "example.com"));
        assert!(admits_name(Some(&policy(None)), "example.com"));
        assert!(admits_name(Some(&policy(Some(&[]))), "example.com"));
    }

    /// NET-172: every name the gate refuses is kept in the box's record,
    /// once a name, with each repeat counted; a name the list allows and a
    /// zone name are not kept.
    #[test]
    fn refused_name_recorded_for_box() {
        let mut gate = gate_for(&github_only_egress());
        let log = Arc::new(super::super::refused_names::RefusedNameLog::default());
        gate.set_refused_name_log(Arc::clone(&log));
        for _ in 0..3 {
            let reply = reply_to(&gate, "Telemetry.Example.com.", RecordType::A);
            assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        }
        let reply = reply_to(&gate, "telemetry.example.com.", RecordType::AAAA);
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        // Neither a declared name nor a zone name is a refusal.
        let _ = gate.intercept_query(
            &SocketAddrV4::new(RESOLVER, 53),
            &dns_query("github.com.", RecordType::A),
        );
        let _ = gate.intercept_query(
            &SocketAddrV4::new(RESOLVER, 53),
            &dns_query("web.min.internal.", RecordType::A),
        );
        let (rows, not_kept) = log.snapshot();
        assert_eq!(not_kept, 0);
        assert_eq!(rows.len(), 1, "one row a name: {rows:?}");
        assert_eq!(rows[0].name, "telemetry.example.com");
        assert_eq!(rows[0].count, 4);
        assert_eq!(rows[0].query_type, "AAAA");
        assert!(rows[0].last_refused >= rows[0].first_refused);
        assert!(rows[0].first_refused > 0);
    }

    /// Every refused name is logged, however many names a box asks for
    /// up to the bound: names that a hash of 256 buckets put together no
    /// longer share one line a minute (NET-141).
    #[test]
    fn refused_names_sharing_a_bucket_each_logged() {
        let capture = captured_log();
        let gate = gate_for(&github_only_egress());
        // More names than the old 256 buckets, so some names share a bucket
        // on every run, and within the per-box bound of names.
        let names: Vec<String> = (0..UNMATCHED_REFUSED_NAMES)
            .map(|n| format!("refused-many{n}.example"))
            .collect();
        for name in &names {
            let reply = reply_to(&gate, &format!("{name}."), RecordType::A);
            assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        }
        let log = capture.contents();
        for name in &names {
            let count = log
                .lines()
                .filter(|line| {
                    line.contains("answered NXDOMAIN for a name the box's allow_dns_hosts")
                        && line.contains(&format!("name={name} "))
                })
                .count();
            assert_eq!(count, 1, "{name} is logged once");
        }
    }

    /// The window holds at most the bound of names: a name past it is
    /// counted, not logged, and the count is one line when the window ends.
    /// A name already logged stays a repeat, and a new window logs again.
    #[test]
    fn refused_names_past_the_bound_are_counted_once_a_window() {
        let t0 = Instant::now();
        let mut window = RefusedNames::new("box", t0);
        for n in 0..UNMATCHED_REFUSED_NAMES {
            assert_eq!(
                window.refuse(&format!("n{n}"), t0),
                (RefusedLine::Log, None)
            );
        }
        assert_eq!(window.refuse("n0", t0), (RefusedLine::Repeat, None));
        for n in 0..10 {
            assert_eq!(
                window.refuse(&format!("past{n}"), t0),
                (RefusedLine::PastBound, None)
            );
        }
        assert!(window.logged.len() <= UNMATCHED_REFUSED_NAMES);
        let later = t0 + UNMATCHED_REFUSED_WINDOW;
        assert_eq!(window.refuse("n0", later), (RefusedLine::Log, Some(10)));
        assert_eq!(window.refuse("n1", later), (RefusedLine::Log, None));
        assert_eq!(
            window.refuse("n0", later + UNMATCHED_REFUSED_WINDOW),
            (RefusedLine::Log, None),
            "a window with no refusal past the bound writes no count"
        );
    }
}
