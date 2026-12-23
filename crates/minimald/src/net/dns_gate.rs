//! DNS-pinned egress admission at the relay.
//!
//! Pins the addresses that replies to a box's declared `egress.allow_dns_hosts` names resolve to, and answers some
//! queries at the relay without forwarding them. Every reply, including one whose answers were all refused, still
//! passes through to the box. A pin lifts only the undeclared-destination drop, and a denied range stays refused.
//! A box-zone answer is validated by the rebinding intersection and never pinned.
//!
//! A reply admits addresses only when it carries the name, the id and the port of a question the box sent that has
//! had no answer. The relay records each question as it leaves ([`DnsGate::record_question`]).
//!
//! A box that declared no `allow_dns_hosts` (`None`) pins nothing: a name grant can lift another dimension's declared
//! deny, so only an entry earns it.
//!
//! DNS over TCP is not carried, so a deny-all box cannot retry a `TC=1` answer over TCP and that resolution fails.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, Metadata, Query, ResponseCode};
use hickory_proto::rr::rdata::SOA;
use hickory_proto::rr::{Name, RData, Record, RecordType};

use super::policy::PolicyWarnLimiter;
use super::switch::L4Packet;
use boxes::core::dns_name;
use boxes::core::egress::{self, EgressRules, InfrastructureDenySet, RebindingRefusal};

use netcore::pins::{Asked, Egress, Transport};

use super::shared_decision::{BoxPins, SharedRules};

const DNS_PORT: u16 = 53;

const COMPONENT: &str = "dns-gate";

/// The destination port a refused answer's address is asked about, as a TCP connection. It is not the
/// DNS port, which the shared decision opens at the box's resolver.
const REFUSAL_PROBE_PORT: u16 = 443;

/// A fixed window, because the upstream zone controls an answer's TTL. It bounds staleness only. The rebinding
/// intersection is the defense. The box's libc holds no DNS cache, so every `getaddrinfo` re-admits. An established
/// flow outlives the window ([`admits_flow`]).
///
/// Read from [`boxes::core::egress::DNS_ADMISSION_WINDOW`], which the host-side admission table shares.
pub(crate) const ADMISSION_WINDOW: Duration = boxes::core::egress::DNS_ADMISSION_WINDOW;

/// The most addresses one name holds at once. Answers past it are refused. Only IPv4 is admitted, since AAAA is
/// answered NODATA.
///
/// Read from [`boxes::core::egress::DNS_MAX_ADDRESSES_PER_NAME`], which the host-side admission table shares.
const MAX_ADDRESSES_PER_NAME: usize = boxes::core::egress::DNS_MAX_ADDRESSES_PER_NAME;

/// How long an established flow keeps its pin with no frame riding it, checked at every lookup. It is the only
/// release a UDP flow gets, since UDP has no close signal.
///
/// Read from [`boxes::core::egress::DNS_FLOW_IDLE_CAP`], which the host-side admission table shares.
const FLOW_IDLE_CAP: Duration = boxes::core::egress::DNS_FLOW_IDLE_CAP;

/// Larger datagrams are ignored rather than buffered.
const MAX_DATAGRAM: usize = 4096;

pub(crate) struct DnsGate {
    /// Normalized declared names. `None` when the box declared none, which pins nothing.
    names: Option<HashSet<String>>,
    /// A deny-all box reads the box zone as the switch's own, narrower match, so the apex and a zone suffix not in
    /// exact lowercase are refused too.
    deny_all: bool,
    rules: EgressRules,
    infrastructure: InfrastructureDenySet,
    /// The subnet's host-alias address, the answer of `host.min.internal`. The deny set names it, so a reply carrying
    /// only it skips the intersection ([`Self::observe_response`]).
    host_alias: [u8; 4],
    /// The questions the box sent, the addresses the answers to them admitted, and the flows
    /// opened through those admissions.
    pins: Mutex<BoxPins>,
    /// [`ADMISSION_WINDOW`] in production, shrinkable in tests.
    window: Duration,
    /// [`FLOW_IDLE_CAP`], shrinkable in tests. The tables hold the cap in use.
    #[cfg(test)]
    flow_idle_cap: Duration,
    /// The box's switch IP: the `switch_addr` and `box_id` of log lines and the limiter's key.
    label: String,
    /// The box's limiter, shared with the frame-drop warnings. Drops key their rate limit by rule alone, this
    /// gate's refusals by rule and name ([`PolicyWarnLimiter::warn_dns_refusal`]). The refusal warning for an
    /// unmatched name does not use it.
    limiter: Arc<PolicyWarnLimiter>,
    /// Each refused name is logged once a window, up to a bound of names per box.
    refused: Mutex<RefusedNames>,
    /// The record `min box show <box> --network` reads. `None` when there is no box id to keep it under.
    refused_log: Option<Arc<super::refused_names::RefusedNameLog>>,
    steering: Option<Steered>,
    /// The box's rules in the shared decision's terms. A refused answer is logged with the reason
    /// the shared decision gives a connection to the same address. `None` logs the rebinding
    /// intersection's own reason.
    shared: Option<SharedRules>,
}

struct Steered {
    names: HashSet<String>,
    proxy: Ipv4Addr,
    /// A steered A lookup while the listener is down is answered SERVFAIL, never forwarded.
    listener: super::dns::ProxyListenerState,
}

/// Short, so a listener that went down fails closed at the next lookup.
const STEERED_TTL: u32 = 30;

const STEERED_SERVFAIL_RULE: &str = "bep-steered-servfail";

/// The reason a query whose question uses a compression pointer is refused under.
const COMPRESSED_QUESTION_RULE: &str = "dns-compressed-question";

/// The DNS header's length, before the question section.
const DNS_HEADER_LEN: usize = 12;

/// A question whose name reaches a compression pointer: the labels before the pointer and the query type after it,
/// when the datagram holds one.
#[derive(Debug, PartialEq, Eq)]
struct CompressedQuestion {
    labels: String,
    query_type: Option<u16>,
}

/// The first question of a query datagram whose name uses a compression pointer, or `None` when no question does.
/// It walks the raw labels and never follows a pointer, so the name a pointer leads to is never read. A response,
/// a truncated question section or a label of a reserved type gives `None`, and the parser decides those.
fn compressed_question(datagram: &[u8]) -> Option<CompressedQuestion> {
    let header = datagram.get(..DNS_HEADER_LEN)?;
    if header[2] & 0x80 != 0 {
        return None;
    }
    let count = u16::from_be_bytes([header[4], header[5]]);
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..count {
        let mut labels: Vec<String> = Vec::new();
        loop {
            let len = *datagram.get(pos)?;
            match len & 0xC0 {
                0xC0 => {
                    let query_type = datagram
                        .get(pos + 2..pos + 4)
                        .map(|t| u16::from_be_bytes([t[0], t[1]]));
                    return Some(CompressedQuestion {
                        labels: labels.join("."),
                        query_type,
                    });
                }
                0 => {}
                _ => return None,
            }
            pos += 1;
            if len == 0 {
                break;
            }
            let label = datagram.get(pos..pos + usize::from(len))?;
            labels.push(label.escape_ascii().to_string());
            pos += usize::from(len);
        }
        // The question's type and class.
        pos += 4;
    }
    None
}

/// A FORMERR reply to the query whose header is `query`, with no question echoed. It keeps the id, the opcode and
/// the RD bit.
fn format_error_reply(query: &[u8]) -> Vec<u8> {
    let mut reply = vec![0u8; DNS_HEADER_LEN];
    reply[..2].copy_from_slice(&query[..2]);
    // QR set, the opcode and RD kept.
    reply[2] = 0x80 | (query[2] & 0x79);
    // RA set, and rcode 1, FORMERR.
    reply[3] = 0x81;
    reply
}

const UNMATCHED_REFUSED_WINDOW: Duration = Duration::from_secs(60);

/// The box chooses the names, so the logged set is bounded. A name past the bound is counted, and the count is
/// logged once when the window ends.
const UNMATCHED_REFUSED_NAMES: usize = 256;

#[derive(Debug, PartialEq, Eq)]
enum RefusedLine {
    Log,
    Repeat,
    PastBound,
}

#[derive(Debug)]
struct RefusedNames {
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

    fn restart(&mut self, now: Instant) -> Option<u64> {
        let ended = std::mem::take(&mut self.past_bound);
        self.logged.clear();
        self.start = now;
        (ended > 0).then_some(ended)
    }
}

impl Drop for RefusedNames {
    /// Logs the last window's count, so a box that stops asking still has it in the log.
    fn drop(&mut self) {
        if self.past_bound > 0 {
            warn_refused_past_bound(&self.label, self.past_bound);
        }
    }
}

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

/// The name a question asks for, in the ASCII form the allow list is compared in: `xn--bcher-kva.example` for
/// `Xn--Bcher-kva.example.`. `Name`'s `Display` decodes an `xn--` label to Unicode, so it is never read here.
fn asked_name(name: &Name) -> String {
    dns_name::ascii_form(name.iter())
}

/// Whether a box that admits something may look up `host`. A box with no names, or the empty list, is refused
/// nothing.
pub(crate) fn admits_name(policy: Option<&boxes::EgressPolicy>, host: &str) -> bool {
    let Some(names) = policy
        .and_then(|policy| policy.allow_dns_hosts.as_ref())
        .filter(|names| !names.is_empty())
    else {
        return true;
    };
    let host = dns_name::ascii_form_of(host);
    dns_name::list_holds(names, &host) || super::dns::is_zone_name(&host)
}

/// The SOA an NXDOMAIN for a name off the allow list cites. Its owner is the root and its 15 s minimum bounds the
/// negative cache.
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

/// Whether the switch's resolver answers `name` itself rather than sending it upstream: strictly below the zone
/// apex, with the zone suffix matched case-sensitively. gvproxy forwards `x.MIN.INTERNAL` and the apex upstream.
/// The case of labels below the zone does not matter.
pub(crate) fn answered_on_the_switch(name: &Name) -> bool {
    Name::from_ascii(super::dns::HOSTNAME_SUFFIX)
        .is_ok_and(|zone| zone.zone_of_case(name) && name.num_labels() > zone.num_labels())
}

/// Empty admission tables for a box at `lease` that declared `names`. Zone names are never pinned,
/// so they get no row.
fn pins_for(
    names: Option<&HashSet<String>>,
    lease: [u8; 4],
    window: Duration,
    idle: Duration,
) -> BoxPins {
    BoxPins::new(
        Ipv4Addr::from(lease),
        names
            .into_iter()
            .flatten()
            .filter(|name| !super::dns::is_zone_name(name))
            .map(String::as_str),
        MAX_ADDRESSES_PER_NAME,
        window,
        idle,
    )
}

/// Whether `question` names the box zone in any case, the apex included. The match is on parsed labels, as
/// [`answered_on_the_switch`]'s is.
fn in_zone(question: &Query) -> bool {
    Name::from_ascii(super::dns::HOSTNAME_SUFFIX).is_ok_and(|zone| zone.zone_of(question.name()))
}

impl DnsGate {
    pub(crate) fn new(
        label: &str,
        policy: Option<&boxes::EgressPolicy>,
        rules: EgressRules,
        infrastructure: InfrastructureDenySet,
        host_alias: [u8; 4],
        limiter: Arc<PolicyWarnLimiter>,
    ) -> Self {
        let names: Option<HashSet<String>> = policy
            .and_then(|policy| policy.allow_dns_hosts.as_ref())
            .map(|hosts| {
                hosts
                    .iter()
                    .map(|host| dns_name::ascii_form_of(host))
                    .collect()
            });
        let pins = Mutex::new(pins_for(
            names.as_ref(),
            rules.lease(),
            ADMISSION_WINDOW,
            FLOW_IDLE_CAP,
        ));
        Self {
            names,
            deny_all: policy.is_some_and(boxes::EgressPolicy::admits_nothing),
            rules,
            infrastructure,
            host_alias,
            pins,
            window: ADMISSION_WINDOW,
            #[cfg(test)]
            flow_idle_cap: FLOW_IDLE_CAP,
            label: label.to_string(),
            limiter,
            refused: Mutex::new(RefusedNames::new(label, Instant::now())),
            refused_log: None,
            steering: None,
            shared: None,
        }
    }

    /// Names each refused answer with the reason `rules` gives a direct connection to its address,
    /// so a box that connects by name and a box that connects by address log one reason.
    #[must_use]
    pub(crate) fn with_shared_rules(mut self, rules: SharedRules) -> Self {
        self.shared = Some(rules);
        self
    }

    /// The reason a refused answer is logged under: the shared decision's reason for a TCP
    /// connection to `address` at [`REFUSAL_PROBE_PORT`], or the rebinding intersection's reason
    /// when there are no shared rules or they admit the address.
    fn refusal_rule(&self, address: [u8; 4], refusal: RebindingRefusal) -> &'static str {
        self.shared
            .as_ref()
            .and_then(|rules| {
                super::switch::direct_connection_refusal(
                    rules,
                    Ipv4Addr::from(address),
                    REFUSAL_PROBE_PORT,
                )
            })
            .map_or_else(|| refusal.rule(), |shared| shared.rule)
    }

    /// Steers lookups of the credentialed names to the Box Egress Proxy when the policy's steering is `dns` or `both`.
    /// A steered name is answered here and never forwarded: A gets `proxy` while the listener is live and SERVFAIL
    /// while it is down, and every other type gets NODATA.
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
            names: module_hosts
                .iter()
                .map(|host| dns_name::ascii_form_of(host))
                .collect(),
            proxy,
            listener,
        });
        self
    }

    pub(crate) fn set_refused_name_log(&mut self, log: Arc<super::refused_names::RefusedNameLog>) {
        self.refused_log = Some(log);
    }

    fn steers(&self, question: &Query) -> bool {
        self.steering
            .as_ref()
            .is_some_and(|steering| steering.names.contains(&asked_name(question.name())))
    }

    #[cfg(test)]
    pub(crate) fn shrink_window(&mut self, window: Duration) {
        self.window = window;
        self.renew_pins();
    }

    #[cfg(test)]
    pub(crate) fn shrink_flow_idle_cap(&mut self, cap: Duration) {
        self.flow_idle_cap = cap;
        self.renew_pins();
    }

    #[cfg(test)]
    fn renew_pins(&mut self) {
        self.pins = Mutex::new(pins_for(
            self.names.as_ref(),
            self.rules.lease(),
            self.window,
            self.flow_idle_cap,
        ));
    }

    /// Whether replies for `name` are processed: a declared name or a box-zone name. Zone answers are validated but
    /// never pinned.
    fn allows_name(&self, name: &str) -> bool {
        self.names
            .as_ref()
            .is_some_and(|names| names.contains(name))
            || super::dns::is_zone_name(name)
    }

    /// Whether `question` asks for a name the allow list does not match, outside the box zone. A deny-all box reads
    /// the zone as the switch's own narrower match ([`answered_on_the_switch`]), any other box as the wider
    /// [`in_zone`]. A box with no names, or an empty list without the deny-all shape, is refused nothing.
    fn refuses(&self, question: &Query) -> bool {
        // An empty list refuses only in the deny-all shape, so a box that admits subnets keeps forwarding.
        let Some(names) = self
            .names
            .as_ref()
            .filter(|names| self.deny_all || !names.is_empty())
        else {
            return false;
        };
        if names.contains(&asked_name(question.name())) {
            return false;
        }
        if self.deny_all {
            !answered_on_the_switch(question.name())
        } else {
            !in_zone(question)
        }
    }

    /// The reply the relay writes itself for a query the box sent to `dst`, or `None` to forward it. Every rule reads
    /// every question, so a name in front cannot carry a second one out. `None` is also the answer for anything that
    /// does not parse as a standard query, which the resolver it was addressed to decides.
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
        if let Some(question) = compressed_question(datagram) {
            self.warn_compressed(&question);
            return Some(format_error_reply(datagram));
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
            // A steered A question outranks the NODATA rule, so the A fails closed while the proxy is down. The
            // NXDOMAIN rules still come first.
            let steered_a = rcode == ResponseCode::NoError
                && query
                    .queries
                    .iter()
                    .any(|q| q.query_type() == RecordType::A && self.steers(q));
            if !steered_a {
                let name = asked_name(question.name());
                let rtype = question.query_type();
                // `decide` checks the refused question first, so an NXDOMAIN for it is the refusal, never the
                // zone's own NXDOMAIN.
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

    /// The reply for a query asking for a steered name, or `None` when no question does. A steered query is never
    /// forwarded: SERVFAIL while the listener is down, otherwise the proxy's address for each steered A question and
    /// no answer for other types. A query that mixes steered and unsteered questions gets SERVFAIL, since forwarding
    /// it would send the steered name to real DNS.
    fn answer_steered(&self, query: Message) -> Option<Vec<u8>> {
        let steering = self.steering.as_ref()?;
        let question = query.queries.iter().find(|q| self.steers(q))?.clone();
        let name = asked_name(question.name());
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

    /// The rcode the relay answers `query` with and the question that decided it, or `None` to forward. Every
    /// question is read because the switch's resolver walks them all.
    fn decide(&self, query: &Message) -> Option<(Query, ResponseCode)> {
        let questions = || query.queries.iter();
        // Answered here because a forwarded query carries the name out. NXDOMAIN, not REFUSED: glibc reads REFUSED as
        // a temporary failure (EAI_AGAIN) and clients retry it. The SOA's 15 s minimum bounds the negative cache.
        if let Some(q) = questions().find(|q| self.refuses(q)) {
            return Some((q.clone(), ResponseCode::NXDomain));
        }
        // A zone name the switch's resolver would send upstream (the apex, or a zone suffix not in exact lowercase)
        // is answered here, so no zone name is answered from off the machine.
        if let Some(q) = questions().find(|q| in_zone(q) && !answered_on_the_switch(q.name())) {
            return Some((q.clone(), ResponseCode::NXDomain));
        }
        // NODATA for AAAA, HTTPS and SVCB, since only IPv4 answers can be pinned, and for a zone name of any type but
        // A, which the switch's resolver would send upstream. A deny-all box's remaining names are all in the zone, so
        // its query forwards only when every question is A.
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

    /// Logs one rate-limited line under [`COMPRESSED_QUESTION_RULE`] for a refused question that uses a compression
    /// pointer.
    fn warn_compressed(&self, question: &CompressedQuestion) {
        if !self
            .limiter
            .should_warn_at(&self.label, COMPRESSED_QUESTION_RULE, Instant::now())
        {
            return;
        }
        let query_type = question
            .query_type
            .map_or_else(|| "none".to_string(), |t| RecordType::from(t).to_string());
        tracing::warn!(
            component = COMPONENT,
            session_id = %self.label,
            labels_before_pointer = %question.labels,
            query_type = %query_type,
            answer = "FORMERR",
            rule_matched = COMPRESSED_QUESTION_RULE,
            "answered FORMERR for a DNS query whose question name uses compression; \
             the query was not forwarded"
        );
    }

    /// Logs one rate-limited line for a name the allow list does not match, once per name per window
    /// ([`RefusedNames`]). Every refusal is also counted in the box's record, and the logged one is reported to the
    /// VM host daemon's audit log.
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

    /// The reply written instead of forwarding: `rcode`, the questions echoed, no answers and the query's id. It
    /// carries no SOA, since the gate is authoritative for no forward zone.
    fn answer(
        &self,
        query: Message,
        rcode: ResponseCode,
        name: &str,
        rtype: RecordType,
    ) -> Option<Vec<u8>> {
        self.answer_cited(query, rcode, name, rtype, None)
    }

    /// [`Self::answer`] with `soa` in the authority section when given (RFC 2308).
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

    /// Records the question of a query the box sent from `port` to `dst` as it leaves for the resolver, so the
    /// answer to it can admit addresses ([`Self::observe_response`]). Only the first question of a query for a
    /// declared name is recorded. A query to another destination, or one that does not parse, records nothing.
    pub(crate) fn record_question(
        &self,
        dst: &SocketAddrV4,
        port: u16,
        datagram: &[u8],
        now: Instant,
    ) {
        if dst.ip().octets() != self.rules.resolver() || dst.port() != DNS_PORT {
            return;
        }
        if datagram.len() > MAX_DATAGRAM {
            return;
        }
        let Ok(query) = Message::from_vec(datagram) else {
            return;
        };
        if query.metadata.message_type != MessageType::Query {
            return;
        }
        let Some(question) = query.queries.first() else {
            return;
        };
        let name = asked_name(question.name());
        let asked = self
            .pins
            .lock()
            .expect("DNS admission table mutex poisoned")
            .ask(&name, query.metadata.id, port, now);
        if let Some(asked @ (Asked::NameAtQuota | Asked::Full)) = asked {
            tracing::debug!(
                component = COMPONENT,
                switch_addr = %self.label,
                name,
                ?asked,
                "did not record a DNS question, so its answer will admit nothing"
            );
        }
    }

    /// Observes a datagram from `src` to the box's `port`. A reply from this box's resolver for an allowed name has
    /// its A answers split by the rebinding intersection, and a box-zone answer is validated and pins nothing. An
    /// ordinary name's survivors are admitted for the window only when the reply carries the name, the id and the
    /// port of a question the box sent that has had no answer, and each refusal is then logged through the limiter.
    /// A datagram that is not from the resolver, not a reply, not parseable or without a question pins nothing.
    ///
    /// The question is the reply's first question. A second answer to one question, or an answer no question asked
    /// for, admits nothing and is logged at debug level with the reason.
    pub(crate) fn observe_response(
        &self,
        src: &SocketAddrV4,
        port: u16,
        datagram: &[u8],
        now: Instant,
    ) {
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
        // The question is the name the box asked for. A reply with no question pins nothing. Matching it rather than
        // the answer owners makes a CNAME chain work, and a forged record owner admits nothing.
        let Some(question) = message.queries.first() else {
            return;
        };
        let asked = asked_name(question.name());
        if !self.allows_name(&asked) {
            return;
        }
        let answers: Vec<[u8; 4]> = message
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(address) => Some(address.0.octets()),
                _ => None,
            })
            .collect();
        // The zone's host row answers with the switch's NAT'd host alias, which the deny set names, so the
        // intersection would refuse it and warn a false infrastructure refusal. Its reply skips the pass. A reply to
        // that name with any other address is not the row and is refused below.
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
        // A zone answer is validated and its refusals are logged, but it is never pinned. Reach to a sibling is
        // decided at connect by the box's declared subnets.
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
        } else if !self.admit(&asked, message.metadata.id, port, &split.admitted, now) {
            return;
        }
        for (address, refusal) in split.refused {
            self.limiter.warn_dns_refusal(
                &self.label,
                &asked,
                Ipv4Addr::from(address),
                self.refusal_rule(address, refusal),
            );
        }
    }

    /// Admits one name's surviving answers until `now` plus the window, when the answer's `name`, `txid` and
    /// `port` match a question the box sent that has had no answer. A name holds at most
    /// [`MAX_ADDRESSES_PER_NAME`] live addresses, and answers past the cap are refused. An address another allowed
    /// name already admitted keeps its first owner, so a second name's burst cannot evict the first's. Returns
    /// whether a question matched.
    fn admit(&self, name: &str, txid: u16, port: u16, addresses: &[[u8; 4]], now: Instant) -> bool {
        let resolved = self
            .pins
            .lock()
            .expect("DNS admission table mutex poisoned")
            .resolve(name, txid, port, addresses, now);
        let admits = match resolved {
            Ok(admits) => admits,
            Err(ignored) => {
                tracing::debug!(
                    component = COMPONENT,
                    switch_addr = %self.label,
                    name,
                    txid,
                    port,
                    reason = ignored.reason(),
                    "ignored a DNS answer; it admits no address"
                );
                return false;
            }
        };
        if addresses.is_empty() {
            return true;
        }
        if admits.refused > 0 {
            tracing::debug!(
                component = COMPONENT,
                switch_addr = %self.label,
                name,
                refused = admits.refused,
                cap = MAX_ADDRESSES_PER_NAME,
                "refused a resolved name's answers past the per-name cap"
            );
        }
        let answer: Vec<Ipv4Addr> = addresses.iter().copied().map(Ipv4Addr::from).collect();
        tracing::debug!(
            component = COMPONENT,
            switch_addr = %self.label,
            name,
            ?answer,
            admitted = admits.admitted,
            refused = admits.refused,
            window_secs = self.window.as_secs(),
            "admitted a resolved name's answer for the window"
        );
        true
    }

    /// Whether `dst` was resolved from an allowed name and its window holds at `now`.
    #[cfg(test)]
    pub(crate) fn admits_destination(&self, dst: [u8; 4], now: Instant) -> bool {
        self.pins
            .lock()
            .expect("DNS admission table mutex poisoned")
            .admits(dst, now)
    }

    /// Whether the egress leg may lift an undeclared-destination drop for a frame to `dst`: the destination is inside
    /// its window, or the frame belongs to a flow a pin already established. The first frame a pin admits
    /// establishes the flow and every later frame refreshes it. A FIN or RST ends it, and its own segment is
    /// admitted as the last frame. [`FLOW_IDLE_CAP`] reclaims a flow at the lookup of the first frame after a day
    /// idle. `pkt` is `None` for a frame with no L4 header, which only the window can admit.
    pub(crate) fn admits_flow(&self, dst: [u8; 4], pkt: Option<&L4Packet>, now: Instant) -> bool {
        // The flags byte is TCP's only, `parse_ipv4_l4` zeroes it for other transports.
        let transport = pkt.map(|pkt| Transport {
            proto: pkt.proto,
            sport: pkt.src.port(),
            dport: pkt.dst.port(),
            flags: pkt.tcp_flags,
        });
        let decided = self
            .pins
            .lock()
            .expect("DNS admission table mutex poisoned")
            .egress(dst, transport, now);
        decided != Egress::Refused
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::net::switch::tests::{
        ACK, LEASE, RelayHarness, SYN, arp_frame, egress_tcp_frame, egress_tcp_segment,
        read_framed, spawn_native_relay_with, spawn_test_relay, spawn_test_relay_with,
    };
    use crate::net::switch::udp_datagram;
    use crate::test_harness::captured_log;
    use boxes::core::egress::TCP_RST;

    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record};
    use hickory_proto::serialize::binary::{BinEncodable, BinEncoder, NameEncoding};
    use std::io;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use tokio::io::AsyncWriteExt;

    /// The default switch subnet's gateway, the resolver every rule set and frame below is keyed to.
    pub(crate) const RESOLVER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);

    /// The default switch subnet's host alias (its `broadcast - 1`), the answer of `host.min.internal`.
    const HOST_ALIAS: Ipv4Addr = Ipv4Addr::new(100, 64, 255, 254);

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

    /// The TCP-only protocol rule does not block DNS resolution, because the relay's verdict carves out UDP/53 to the
    /// resolver before it checks protocol rules.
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

    /// Two names, because the refusal log proof refuses each inside the limiter's interval and must hear both.
    fn denied_range_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: Some(vec!["example.com".to_string(), "other.example".to_string()]),
                deny_subnets: Some(vec![
                    "10.9.9.0/24".to_string(),
                    "203.0.113.0/24".to_string(),
                ]),
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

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

    const ETH_FRAME_PREFIX: &[u8] = &[
        0x52, 0x54, 0x00, 0x00, 0x00, 0x01, // dst MAC
        0x52, 0x54, 0x00, 0x00, 0x00, 0x02, // src MAC
        0x08, 0x00, // EtherType: IPv4
    ];

    /// The transaction id of every query [`dns_query`] encodes and every reply [`dns_response`] encodes.
    pub(crate) const QUERY_ID: u16 = 0x522a;

    /// The source port the unit tests below send their questions from.
    const QUERY_PORT: u16 = 40000;

    pub(crate) fn dns_query(name: &str, rtype: RecordType) -> Vec<u8> {
        let mut query = crate::net::answerer::encode_query(name, rtype);
        query[..2].copy_from_slice(&QUERY_ID.to_be_bytes());
        query
    }

    pub(crate) fn dns_response(name: &str, answers: &[Ipv4Addr]) -> Vec<u8> {
        dns_response_with_id(name, QUERY_ID, answers)
    }

    fn dns_response_with_id(name: &str, id: u16, answers: &[Ipv4Addr]) -> Vec<u8> {
        let qname = Name::from_utf8(name).expect("the query name parses");
        let mut response = Message::response(id, OpCode::Query);
        response.metadata.message_type = MessageType::Response;
        response.add_query(Query::query(qname.clone(), RecordType::A));
        for address in answers {
            response.add_answer(Record::from_rdata(qname.clone(), 60, RData::A(A(*address))));
        }
        response.to_vec().expect("the reply encodes")
    }

    /// Prefixes the 2-byte LE length the ingress leg reads.
    pub(crate) fn wire_frame(frame: &[u8]) -> Vec<u8> {
        let mut wire = Vec::with_capacity(2 + frame.len());
        wire.extend_from_slice(&(frame.len() as u16).to_le_bytes());
        wire.extend_from_slice(frame);
        wire
    }

    /// Polls the nonblocking box end, because the test runtime is current-thread and a blocking read would stall it.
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

    fn test_gate() -> DnsGate {
        gate_for(&github_only_egress())
    }

    /// Records the A question for `name` that the box sends from [`QUERY_PORT`].
    fn ask(gate: &DnsGate, name: &str, now: Instant) {
        gate.record_question(
            &SocketAddrV4::new(RESOLVER, 53),
            QUERY_PORT,
            &dns_query(name, RecordType::A),
            now,
        );
    }

    /// Asks for `name` and admits `addresses` as the answer to that question.
    fn pin(gate: &DnsGate, name: &str, addresses: &[[u8; 4]], now: Instant) {
        ask(gate, name, now);
        assert!(
            gate.admit(name, QUERY_ID, QUERY_PORT, addresses, now),
            "the answer matches the question just asked"
        );
    }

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

        let burst: Vec<[u8; 4]> = (0..MAX_ADDRESSES_PER_NAME + 4)
            .map(|host| [198, 51, 100, host as u8])
            .collect();
        pin(&gate, "github.com", &burst, now);
        for (index, address) in burst.iter().enumerate() {
            assert_eq!(
                gate.admits_destination(*address, now),
                index < MAX_ADDRESSES_PER_NAME,
                "the cap decides answer {index}, not the window"
            );
        }

        let later = now + Duration::from_secs(1);
        pin(&gate, "github.com", &burst, later);
        assert!(
            gate.admits_destination(burst[0], later),
            "an address the table already holds is refreshed, not re-counted"
        );
        assert!(
            !gate.admits_destination(burst[MAX_ADDRESSES_PER_NAME], later),
            "the over-cap tail stays refused"
        );

        let second: Vec<[u8; 4]> = (0u8..4).map(|host| [203, 0, 113, host]).collect();
        pin(&gate, "second.example", &second, later);
        for address in &second {
            assert!(
                gate.admits_destination(*address, later),
                "the cap bounds each name, not the box"
            );
        }
    }

    #[test]
    fn expired_admissions_release_the_per_name_cap() {
        let gate = test_gate();
        let now = Instant::now();

        let first: Vec<[u8; 4]> = (0u8..MAX_ADDRESSES_PER_NAME as u8)
            .map(|host| [140, 82, 121, host])
            .collect();
        pin(&gate, "github.com", &first, now);
        for address in &first {
            assert!(
                gate.admits_destination(*address, now),
                "a name's first full answer is admitted"
            );
        }

        let later = now + ADMISSION_WINDOW + Duration::from_secs(1);
        for address in &first {
            assert!(
                !gate.admits_destination(*address, later),
                "the first answer's window has passed"
            );
        }

        let second: Vec<[u8; 4]> = (0u8..MAX_ADDRESSES_PER_NAME as u8)
            .map(|host| [192, 30, 252, host])
            .collect();
        pin(&gate, "github.com", &second, later);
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

    #[test]
    fn answer_admits_only_for_its_own_question() {
        // Read at DEBUG: the harness's global capture reads at INFO and would not see the lines.
        let capture = crate::test_harness::CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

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
        let resolver = SocketAddrV4::new(RESOLVER, 53);
        let now = Instant::now();
        let forged = Ipv4Addr::new(198, 51, 100, 9);
        let refused = |reply: &[u8], port: u16| {
            gate.observe_response(&resolver, port, reply, now);
            !gate.admits_destination(forged.octets(), now)
        };

        assert!(
            refused(&dns_response("github.com.", &[forged]), QUERY_PORT),
            "an answer the box never asked for admits nothing"
        );

        ask(&gate, "github.com.", now);
        assert!(
            refused(
                &dns_response_with_id("github.com.", QUERY_ID ^ 1, &[forged]),
                QUERY_PORT
            ),
            "an answer with another id admits nothing"
        );
        assert!(
            refused(&dns_response("github.com.", &[forged]), QUERY_PORT + 1),
            "an answer to another port admits nothing"
        );
        assert!(
            refused(&dns_response("second.example.", &[forged]), QUERY_PORT),
            "an answer for another declared name admits nothing"
        );

        let answered = Ipv4Addr::new(140, 82, 121, 3);
        gate.observe_response(
            &resolver,
            QUERY_PORT,
            &dns_response("github.com.", &[answered]),
            now,
        );
        assert!(
            gate.admits_destination(answered.octets(), now),
            "the answer to the question admits its address"
        );
        assert!(
            refused(&dns_response("github.com.", &[forged]), QUERY_PORT),
            "a second answer to the same question admits nothing"
        );

        let ignored = |reason: &str| {
            capture
                .contents()
                .lines()
                .filter(|line| line.contains("ignored a DNS answer") && line.contains(reason))
                .count()
        };
        assert_eq!(
            ignored("no matching question"),
            4,
            "each answer no question asked for is logged with its reason"
        );
        assert_eq!(
            ignored("already answered"),
            1,
            "the second answer is logged as already answered"
        );
        assert!(
            capture
                .contents()
                .lines()
                .filter(|line| line.contains("ignored a DNS answer"))
                .all(|line| line.contains("github.com") || line.contains("second.example")),
            "each ignored answer is logged with its name"
        );
    }

    #[tokio::test]
    async fn answer_admits_only_for_its_own_question_at_the_relay() {
        const FORGED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
        const ANSWERED: Ipv4Addr = Ipv4Addr::new(140, 82, 121, 3);
        const SECOND: Ipv4Addr = Ipv4Addr::new(140, 82, 121, 4);
        let mut harness = spawn_test_relay(&github_only_egress());
        let sentinel = arp_frame(LEASE);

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

        let replies = [
            dns_response_with_id("github.com.", QUERY_ID ^ 1, &[FORGED]),
            dns_response("github.com.", &[ANSWERED]),
            dns_response("github.com.", &[SECOND]),
        ];
        for reply in &replies {
            let frame = udp_payload_frame(RESOLVER, 53, LEASE, 40000, reply);
            harness.switch.write_all(&wire_frame(&frame)).await.unwrap();
            let passed = read_box_frame(&harness)
                .await
                .expect("every reply passes through to the box");
            assert_eq!(passed, frame, "a reply is never kept from the box");
        }

        let opened = egress_tcp_frame(LEASE, ANSWERED, 443);
        harness.box_end.write_all(&opened).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(
            out, opened,
            "the answer to the box's question opens its address"
        );

        for refused in [FORGED, SECOND] {
            harness
                .box_end
                .write_all(&egress_tcp_frame(LEASE, refused, 443))
                .unwrap();
            harness.box_end.write_all(&sentinel).unwrap();
            let next =
                tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                    .await
                    .expect("the relay keeps deciding")
                    .expect("the switch side stays open");
            assert_eq!(
                next, sentinel,
                "{refused} came in a forged or second answer and is not opened"
            );
        }
    }

    #[tokio::test]
    async fn dns_pinned_admission_window() {
        let mut harness = spawn_test_relay(&github_only_egress());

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

        let other = egress_tcp_frame(LEASE, Ipv4Addr::new(198, 51, 100, 7), 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&other).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "an unpinned address is refused");

        let gate = test_gate();
        let t0 = Instant::now();
        pin(&gate, "github.com", &[[140, 82, 121, 3]], t0);
        assert!(
            gate.admits_destination(
                [140, 82, 121, 3],
                t0 + ADMISSION_WINDOW.saturating_sub(Duration::from_millis(1))
            ),
            "the admission holds through the window, counted in milliseconds"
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

    #[tokio::test]
    async fn toolchain_hosts_admitted_by_gate() {
        let mut harness = spawn_test_relay(&toolchain_hosts_egress());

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
        // Held to the shared constant, so a host added there fails here until it is exercised.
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

    #[tokio::test]
    async fn established_flow_keeps_its_pin_past_the_window() {
        const PINNED: Ipv4Addr = Ipv4Addr::new(140, 82, 121, 3);
        let mut harness = spawn_test_relay_with(&github_only_egress(), |gate| {
            gate.shrink_admission_window(Duration::from_secs(1));
        });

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

        let syn = egress_tcp_segment(LEASE, 40000, PINNED, 443, SYN);
        harness.box_end.write_all(&syn).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the pinned connection opens")
            .expect("the switch side stays open");
        assert_eq!(out, syn, "the SYN is admitted inside the window");

        tokio::time::sleep(Duration::from_secs(2)).await;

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

        let fresh = egress_tcp_segment(LEASE, 40001, PINNED, 443, SYN);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&fresh).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "a new flow after the window is refused");

        let rst = egress_tcp_segment(LEASE, 40000, PINNED, 443, TCP_RST);
        harness.box_end.write_all(&rst).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the flow's closing segment is admitted")
            .expect("the switch side stays open");
        assert_eq!(out, rst, "the RST that ends the flow rides it out");

        let after = egress_tcp_segment(LEASE, 40000, PINNED, 443, ACK);
        harness.box_end.write_all(&after).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let last = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(last, sentinel, "an ended flow releases its destination");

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

    /// `pkt` is the transport being proved, because the bound is the flow's, not the transport's.
    fn assert_released_at_the_idle_cap(gate: &DnsGate, pkt: &L4Packet, pinned: [u8; 4]) {
        let t0 = Instant::now();
        pin(gate, "github.com", &[pinned], t0);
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

    #[tokio::test]
    async fn udp_flow_past_the_idle_cap_is_released() {
        const PINNED: Ipv4Addr = Ipv4Addr::new(140, 82, 121, 3);
        let mut harness = spawn_test_relay_with(&github_udp_egress(), |gate| {
            gate.shrink_admission_window(Duration::from_secs(1));
            gate.shrink_flow_idle_cap(Duration::from_secs(3));
        });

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

        let datagram = udp_payload_frame(LEASE, 40000, PINNED, 443, b"egress");
        harness.box_end.write_all(&datagram).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the pinned datagram is admitted")
            .expect("the switch side stays open");
        assert_eq!(out, datagram, "the flow's first datagram is admitted");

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

    #[tokio::test]
    async fn idle_tcp_flow_without_a_fin_is_released() {
        const PINNED: Ipv4Addr = Ipv4Addr::new(140, 82, 121, 3);
        let mut harness = spawn_test_relay_with(&github_only_egress(), |gate| {
            gate.shrink_admission_window(Duration::from_secs(1));
            gate.shrink_flow_idle_cap(Duration::from_secs(3));
        });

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

        let syn = egress_tcp_segment(LEASE, 40000, PINNED, 443, SYN);
        harness.box_end.write_all(&syn).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the pinned connection opens")
            .expect("the switch side stays open");
        assert_eq!(out, syn, "the flow's SYN is admitted inside the window");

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

    /// Only the infrastructure half is proved by frame drops here: the box's own `deny_subnets` is in the frame verdict
    /// too, so a frame to `10.9.9.9` drops either way. The box's own range is proved by the log line
    /// `denied_range_resolution_logged` asserts and by the intersection's proofs in `boxes::core::egress`.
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

        let clean = egress_tcp_frame(LEASE, Ipv4Addr::new(140, 82, 121, 3), 443);
        harness.box_end.write_all(&clean).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the clean answer is reachable")
            .expect("the switch side stays open");
        assert_eq!(out, clean);

        let denied = egress_tcp_frame(LEASE, Ipv4Addr::new(10, 9, 9, 9), 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&denied).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "a denied range is refused, name or no name");

        let metadata = egress_tcp_frame(LEASE, Ipv4Addr::new(169, 254, 169, 254), 443);
        harness.box_end.write_all(&metadata).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let last = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(last, sentinel, "the infrastructure deny set is refused");
    }

    #[tokio::test]
    async fn this_host_and_multicast_answers_are_refused_and_logged() {
        let capture = captured_log();
        let mut harness = spawn_test_relay(&denied_range_egress());

        // Two names, because a refusal's key is the name: each is heard on its own line.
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
            "rule_matched=\"egress-undeclared-subnet\"",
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

    #[tokio::test]
    async fn box_zone_resolution_needs_no_allow_entry() {
        let mut harness = spawn_test_relay(&github_only_egress());
        let sibling = Ipv4Addr::new(100, 64, 0, 11);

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

        let gate = gate_for(&github_only_egress());
        let now = Instant::now();
        gate.observe_response(
            &SocketAddrV4::new(RESOLVER, 53),
            QUERY_PORT,
            &dns_response("box-b.min.internal.", &[sibling]),
            now,
        );
        assert!(
            !gate.admits_flow(sibling.octets(), None, now),
            "a zone answer enters the pin table for no window"
        );

        let pinned = Ipv4Addr::new(140, 82, 121, 3);
        ask(&gate, "github.com.", now);
        gate.observe_response(
            &SocketAddrV4::new(RESOLVER, 53),
            QUERY_PORT,
            &dns_response("github.com.", &[pinned]),
            now,
        );
        assert!(
            gate.admits_flow(pinned.octets(), None, now),
            "a declared name's answer keeps its window"
        );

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

    /// A native daemon runs its switch on a per-daemon /24 whose third octet is never 0, so the box, its sibling and
    /// its resolver sit off the default `100.64.0.x`. The query to that gateway still goes through though the box
    /// declared TCP only, and the zone reply reaches the box unchanged.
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
        // The native attach's shape: a per-daemon /24 off the default switch's first /24, the box's own name on its
        // gate, and the host-exposures table only a native relay reads.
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
                Ipv4Addr::new(203, 0, 113, 9),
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
            "answer=203.0.113.9",
            "rule_matched=\"egress-denied-subnet\"",
            "answer=169.254.169.254",
            "rule_matched=\"egress-infrastructure-destination\"",
            "session_id=\"100.64.0.9\"",
        ] {
            assert!(
                logged.contains(expected),
                "the refusal line must carry {expected:?}: {logged}"
            );
        }

        // A repeated reply admits and logs nothing, so each reply below answers its own question.
        harness.box_end.write_all(&query).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the query asked again is forwarded")
            .expect("the switch side stays open");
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

        let other = udp_payload_frame(
            LEASE,
            40000,
            RESOLVER,
            53,
            &dns_query("other.example.", RecordType::A),
        );
        harness.box_end.write_all(&other).unwrap();
        tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the second name's query is forwarded")
            .expect("the switch side stays open");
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

    /// The `rule_matched` value of the first captured line that contains `marker`.
    fn rule_on(logged: &str, marker: &str) -> String {
        let line = logged
            .lines()
            .find(|line| line.contains(marker))
            .unwrap_or_else(|| panic!("no line carries {marker:?}: {logged}"));
        let (_, rest) = line
            .split_once("rule_matched=\"")
            .unwrap_or_else(|| panic!("the line carries no rule_matched: {line}"));
        rest.split('"').next().unwrap_or_default().to_string()
    }

    #[tokio::test]
    async fn refused_by_name_and_by_address_share_a_reason() {
        let capture = captured_log();
        let mut harness = spawn_test_relay(&denied_range_egress());
        let loopback = Ipv4Addr::LOCALHOST;

        let by_address = egress_tcp_frame(LEASE, loopback, 443);
        let sentinel = arp_frame(LEASE);
        harness.box_end.write_all(&by_address).unwrap();
        harness.box_end.write_all(&sentinel).unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the relay keeps deciding")
            .expect("the switch side stays open");
        assert_eq!(next, sentinel, "the connection by address is refused");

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
        let reply = udp_payload_frame(
            RESOLVER,
            53,
            LEASE,
            40000,
            &dns_response("example.com.", &[loopback]),
        );
        harness.switch.write_all(&wire_frame(&reply)).await.unwrap();
        let _ = read_box_frame(&harness)
            .await
            .expect("the reply itself passes through");

        let logged = capture.contents();
        let by_address = rule_on(&logged, "remote_addr=127.0.0.1:443");
        let by_name = rule_on(&logged, "answer=127.0.0.1");
        assert_eq!(
            by_name, by_address,
            "a name that resolves to 127.0.0.1 is refused with the address's own reason: {logged}"
        );
    }

    #[tokio::test]
    async fn aaaa_https_and_svcb_queries_are_nodata() {
        let mut harness = spawn_test_relay(&github_only_egress());

        for rtype in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
            let query =
                udp_payload_frame(LEASE, 40000, RESOLVER, 53, &dns_query("github.com.", rtype));
            harness.box_end.write_all(&query).unwrap();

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

    /// A query with the id `0x4d21` and RD set whose questions are `github.com A` and `evil` followed by a pointer
    /// to the first question's name, as a box that writes its own datagram can send.
    fn compressed_query() -> Vec<u8> {
        let mut query = vec![0x4d, 0x21, 0x01, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x06github\x03com\x00\x00\x01\x00\x01");
        query.extend_from_slice(b"\x04evil\xc0\x0c\x00\x01\x00\x01");
        query
    }

    #[test]
    fn compressed_question_is_refused() {
        let capture = captured_log();
        let gate = test_gate();
        let resolver = SocketAddrV4::new(RESOLVER, 53);

        let reply = gate.intercept_query(&resolver, &compressed_query()).expect(
            "a query whose question uses compression is answered at the relay, not forwarded",
        );
        let message = Message::from_vec(&reply).expect("the refusal parses");
        assert_eq!(
            message.metadata.id, 0x4d21,
            "the refusal keeps the query's id"
        );
        assert_eq!(message.metadata.message_type, MessageType::Response);
        assert!(message.metadata.recursion_desired, "the refusal keeps RD");
        assert_eq!(message.metadata.response_code, ResponseCode::FormErr);
        assert!(
            message.queries.is_empty(),
            "the compressed name is not echoed"
        );
        assert!(message.answers.is_empty());

        // A pointer as the whole name, pointing at itself, is refused before anything follows it.
        let mut looped = vec![0x00, 0x07, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        looped.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01");
        let reply = gate
            .intercept_query(&resolver, &looped)
            .expect("a pointer that loops is refused");
        assert_eq!(
            Message::from_vec(&reply).unwrap().metadata.response_code,
            ResponseCode::FormErr
        );

        let logged = capture.contents();
        let line = logged
            .lines()
            .find(|line| line.contains("question name uses compression"))
            .unwrap_or_else(|| panic!("the refusal is logged: {logged}"));
        for expected in [
            "rule_matched=\"dns-compressed-question\"",
            "labels_before_pointer=evil",
            "query_type=A",
        ] {
            assert!(line.contains(expected), "{expected} in {line}");
        }

        // A zone query whose second name points at the first one's suffix uses compression too.
        let mut zone = Message::query();
        for name in ["host.min.internal.", "x.min.internal."] {
            zone.add_query(Query::query(Name::from_utf8(name).unwrap(), RecordType::A));
        }
        let compressed = zone.to_vec().unwrap();
        assert_ne!(
            compressed,
            uncompressed(&zone),
            "the encoder used a pointer"
        );
        let reply = gate
            .intercept_query(&resolver, &compressed)
            .expect("a compressed zone query is refused");
        assert_eq!(
            Message::from_vec(&reply).unwrap().metadata.response_code,
            ResponseCode::FormErr
        );
        assert!(
            gate.intercept_query(&resolver, &uncompressed(&zone))
                .is_none(),
            "the same questions without compression are decided as before"
        );

        // Ordinary lookups are decided as before.
        assert!(
            gate.intercept_query(&resolver, &dns_query("github.com.", RecordType::A))
                .is_none(),
            "an uncompressed A query for an allowed name is forwarded"
        );
        let nodata = gate
            .intercept_query(&resolver, &dns_query("github.com.", RecordType::HTTPS))
            .expect("an HTTPS query is answered at the relay");
        assert_eq!(
            Message::from_vec(&nodata).unwrap().metadata.response_code,
            ResponseCode::NoError
        );
        let refused = gate
            .intercept_query(&resolver, &dns_query("example.com.", RecordType::A))
            .expect("a name off the allow list is answered at the relay");
        assert_eq!(
            Message::from_vec(&refused).unwrap().metadata.response_code,
            ResponseCode::NXDomain
        );
        let mut response = compressed_query();
        response[2] |= 0x80;
        assert_eq!(
            compressed_question(&response),
            None,
            "a response is not read as a query"
        );
    }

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

        assert!(
            gate.intercept_query(&SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53), &query)
                .is_none(),
            "a query to another resolver is forwarded"
        );
        assert!(
            gate.intercept_query(&SocketAddrV4::new(RESOLVER, 5353), &query)
                .is_none(),
            "a query to another port is forwarded"
        );
        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 53),
                &dns_query("github.com.", RecordType::A)
            )
            .is_none(),
            "an A query is forwarded"
        );
        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 53),
                &dns_response("github.com.", &[Ipv4Addr::new(140, 82, 121, 3)])
            )
            .is_none(),
            "a response is never intercepted as a query"
        );
    }

    /// The deny-all box: every `allow_*` dimension present and empty, as `boxes::EgressPolicy::deny_all` materializes
    /// it.
    fn deny_all_egress() -> boxes::BoxPolicy {
        boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        }
    }

    /// Asserts `reply` cites the root-owned SOA in its authority section and nothing else: owner `.`, 15 s minimum and
    /// TTL. `pub(crate)`: the guest listener's tests share it.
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
            let mut name = match (pick, patterns.is_empty()) {
                (Some(index), false) => index.get(&patterns).clone(),
                _ => asked,
            };
            if upper {
                name = name.to_ascii_uppercase();
            }
            name.push('.');
            let matched = patterns.contains(&dns_name::ascii_form_of(&name));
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
                // A zone name can still be NXDOMAIN, but only the refusal's cites the root-owned SOA.
                proptest::prop_assert!(
                    !cites_root_soa(&gate, &multi_query(&[(name.as_str(), rtype)])),
                    "{} {:?} under {:?} is not refused", name, rtype, patterns
                );
            }
            if let (Some(first), false, false) = (patterns.first(), matched, zone) {
                let rcode = rcode_of(
                    &gate,
                    &multi_query(&[(format!("{first}.").as_str(), RecordType::A), (name.as_str(), rtype)]),
                );
                proptest::prop_assert_eq!(rcode, Some(ResponseCode::NXDomain));
            }
        }
    }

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
        for name in ["Example.COM", "web.min.internal.example.com."] {
            let reply = reply_to(&gate, name, RecordType::A);
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NXDomain,
                "{name} is outside the zone"
            );
        }

        // Built with `Name::from_ascii`, which keeps the case and escapes as given. `dns_query` goes through IDNA,
        // which lowercases.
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

        // The switch's resolver matches the zone by a case-sensitive suffix and forwards the apex, so neither passes
        // as the zone here. A label holding an escaped dot sits under `internal`, not under the zone.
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
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &uncompressed(&query))
            .expect("a query carrying an outside name is answered at the gate");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);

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
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &uncompressed(&query))
            .expect("a zone query carrying a non-A question is answered at the gate");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.metadata.id, id);
        assert!(reply.answers.is_empty());
        assert_eq!(reply.queries, query.queries, "both questions are echoed");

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
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &uncompressed(&query))
            .expect("a query carrying an outside name is answered at the gate");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);

        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 5353),
                &dns_query("example.com.", RecordType::A)
            )
            .is_none(),
            "a datagram to another port is not this gate's"
        );
    }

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

        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 53),
                &dns_query("x.min.internal.", RecordType::A)
            )
            .is_none(),
            "an A query for a zone name is forwarded"
        );

        assert!(
            gate.intercept_query(
                &SocketAddrV4::new(RESOLVER, 53),
                &dns_query("github.com.", RecordType::TXT)
            )
            .is_none(),
            "a non-A query for a non-zone name is forwarded"
        );
    }

    /// The query's wire form with no compression pointer. `Message::to_vec` points a later question's name at an
    /// earlier one's suffix, and the gate refuses that.
    fn uncompressed(query: &Message) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut encoder = BinEncoder::new(&mut bytes);
        encoder.set_name_encoding(NameEncoding::Uncompressed);
        query.emit(&mut encoder).unwrap();
        bytes
    }

    /// Built with `Name::from_ascii`, which keeps the case as given (`dns_query` goes through IDNA, which lowercases).
    fn multi_query(questions: &[(&str, RecordType)]) -> Message {
        let mut query = Message::query();
        for (name, rtype) in questions {
            query.add_query(Query::query(Name::from_ascii(name).unwrap(), *rtype));
        }
        query
    }

    fn rcode_of(gate: &DnsGate, query: &Message) -> Option<ResponseCode> {
        let reply = gate.intercept_query(&SocketAddrV4::new(RESOLVER, 53), &uncompressed(query))?;
        let reply = Message::from_vec(&reply).expect("the gate's reply parses");
        assert_eq!(reply.metadata.message_type, MessageType::Response);
        assert_eq!(reply.metadata.id, query.metadata.id, "the id is echoed");
        assert_eq!(reply.queries, query.queries, "every question is echoed");
        assert!(reply.answers.is_empty(), "the gate's reply answers nothing");
        Some(reply.metadata.response_code)
    }

    /// Whether the gate's reply cites the root-owned SOA, the mark of the allow-list refusal.
    fn cites_root_soa(gate: &DnsGate, query: &Message) -> bool {
        gate.intercept_query(&SocketAddrV4::new(RESOLVER, 53), &uncompressed(query))
            .map(|reply| Message::from_vec(&reply).expect("the gate's reply parses"))
            .is_some_and(|reply| {
                reply
                    .authorities
                    .iter()
                    .any(|r| r.name == Name::root() && r.record_type() == RecordType::SOA)
            })
    }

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

        let gate = gate_for(&deny_all_egress());
        for name in ["x.MIN.INTERNAL.", "min.internal."] {
            assert_eq!(
                rcode_of(&gate, &multi_query(&[(name, RecordType::A)])),
                Some(ResponseCode::NXDomain),
                "{name} stays REFUSED for a deny-all box"
            );
        }
    }

    #[test]
    fn the_deciding_question_is_the_one_named() {
        let decided = |gate: &DnsGate, questions: &[(&str, RecordType)]| {
            gate.decide(&multi_query(questions))
                .map(|(q, rcode)| (asked_name(q.name()), q.query_type(), rcode))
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

    #[tokio::test]
    async fn undeclared_names_and_hosts_pin_nothing() {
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

        let gate = test_gate();
        let now = Instant::now();
        gate.observe_response(
            &SocketAddrV4::new(RESOLVER, 53),
            QUERY_PORT,
            &dns_response("not-declared.example.", &[Ipv4Addr::new(198, 51, 100, 9)]),
            now,
        );
        assert!(
            !gate.admits_destination([198, 51, 100, 9], now),
            "a name outside the declared set pins nothing"
        );
    }

    #[tokio::test]
    async fn allowed_xn_name_resolves_and_connects() {
        let host = "xn--bcher-kva.example.";
        let address = Ipv4Addr::new(203, 0, 113, 44);
        let policy = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                allow_subnets: Some(Vec::new()),
                allow_dns_hosts: Some(vec!["xn--bcher-kva.example".to_string()]),
                deny_subnets: None,
            }),
            ingress: None,
            credentialed_upstream: None,
            quic443: None,
        };
        let mut harness = spawn_test_relay(&policy);

        let query = udp_payload_frame(LEASE, 40100, RESOLVER, 53, &dns_query(host, RecordType::A));
        harness.box_end.write_all(&query).unwrap();
        let forwarded =
            tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
                .await
                .expect("the query for the allowed xn-- name is forwarded")
                .expect("the switch side stays open");
        assert_eq!(forwarded, query, "the query reaches the resolver verbatim");

        let response = dns_response(host, &[address]);
        let response_frame = udp_payload_frame(RESOLVER, 53, LEASE, 40100, &response);
        harness
            .switch
            .write_all(&wire_frame(&response_frame))
            .await
            .unwrap();
        let passed = read_box_frame(&harness)
            .await
            .expect("the reply passes through to the box");
        assert_eq!(passed, response_frame);

        let connect = egress_tcp_segment(LEASE, 50100, address, 443, SYN);
        harness.box_end.write_all(&connect).unwrap();
        let out = tokio::time::timeout(Duration::from_secs(5), read_framed(&mut harness.switch))
            .await
            .expect("the answered address is reachable")
            .expect("the switch side stays open");
        assert_eq!(out, connect, "{address} answered for {host} is admitted");

        // The same name asked in another case and with Unicode letters in the allow list still matches.
        let unicode = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy {
                allow_dns_hosts: Some(vec!["B\u{fc}cher.example".to_string()]),
                ..policy.egress.clone().unwrap()
            }),
            ..policy.clone()
        };
        for gate in [gate_for(&policy), gate_for(&unicode)] {
            assert_eq!(
                rcode_of(
                    &gate,
                    &multi_query(&[("Xn--Bcher-KVA.example.", RecordType::A)])
                ),
                None,
                "the allowed xn-- name is forwarded"
            );
            let now = Instant::now();
            ask(&gate, host, now);
            gate.observe_response(
                &SocketAddrV4::new(RESOLVER, 53),
                QUERY_PORT,
                &dns_response(host, &[address]),
                now,
            );
            assert!(gate.admits_destination(address.octets(), now));
            assert!(admits_name(unicode.egress.as_ref(), host));
        }
    }

    #[test]
    fn refused_xn_name_is_logged_in_ascii() {
        let capture = captured_log();
        let gate = gate_for(&github_only_egress());
        let logged = |name: &str| {
            capture.contents().lines().any(|line| {
                line.contains("answered NXDOMAIN for a name the box's allow_dns_hosts")
                    && line.contains(&format!("name={name} "))
                    && line.contains(&format!("session_id={LEASE}"))
            })
        };

        let reply = reply_to(&gate, "b\u{fc}cher.example.", RecordType::A);
        assert_eq!(reply.metadata.response_code, ResponseCode::NXDomain);
        assert!(
            logged("xn--bcher-kva.example"),
            "a name the box sent in xn-- form is logged in that form"
        );

        let raw = Name::from_labels(["M\u{fc}nchen".as_bytes(), b"example"]).unwrap();
        let mut query = Message::query();
        query.add_query(Query::query(raw, RecordType::A));
        assert_eq!(rcode_of(&gate, &query), Some(ResponseCode::NXDomain));
        assert!(
            logged("xn--mnchen-3ya.example"),
            "a name sent with raw non-ASCII letters is logged in its xn-- form"
        );
        assert!(
            !capture.contents().contains("b\u{fc}cher.example")
                && !capture.contents().contains("m\u{fc}nchen.example"),
            "no refused name is logged with non-ASCII letters"
        );
    }

    #[test]
    fn only_the_resolver_and_only_named_replies_pin() {
        let gate = test_gate();
        let now = Instant::now();
        ask(&gate, "github.com.", now);

        let response = dns_response("github.com.", &[Ipv4Addr::new(198, 51, 100, 9)]);
        gate.observe_response(
            &SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
            QUERY_PORT,
            &response,
            now,
        );
        assert!(
            !gate.admits_destination([198, 51, 100, 9], now),
            "a reply from a foreign source pins nothing"
        );

        let mut questionless = Message::response(0x522b, OpCode::Query);
        questionless.metadata.message_type = MessageType::Response;
        questionless.add_answer(Record::from_rdata(
            Name::from_utf8("github.com.").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(198, 51, 100, 9))),
        ));
        let bytes = questionless.to_vec().expect("the reply encodes");
        gate.observe_response(&SocketAddrV4::new(RESOLVER, 53), QUERY_PORT, &bytes, now);
        assert!(
            !gate.admits_destination([198, 51, 100, 9], now),
            "a reply with no question to match pins nothing"
        );
    }

    /// The bytes of one question as a client's stub resolver writes it: no compression, `flags` as the header's
    /// second word, and an OPT record advertising `edns_udp` bytes when the resolver sends one.
    fn client_query(
        id: u16,
        flags: u16,
        name: &str,
        rtype: RecordType,
        edns_udp: Option<u16>,
    ) -> Vec<u8> {
        let mut wire = Vec::new();
        wire.extend_from_slice(&id.to_be_bytes());
        wire.extend_from_slice(&flags.to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&[0, 0, 0, 0]);
        wire.extend_from_slice(&u16::from(edns_udp.is_some()).to_be_bytes());
        for label in name.split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire.extend_from_slice(&u16::from(rtype).to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        if let Some(size) = edns_udp {
            wire.extend_from_slice(&[0x00, 0x00, 0x29]);
            wire.extend_from_slice(&size.to_be_bytes());
            wire.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
        wire
    }

    /// The lookup one client makes for one allowed host: the resolver library it reaches the network through, the
    /// source port its socket has, and each question that library sends, in order.
    struct ClientLookup {
        client: &'static str,
        resolver: &'static str,
        host: &'static str,
        port: u16,
        address: Ipv4Addr,
        questions: Vec<Vec<u8>>,
    }

    /// The questions `curl`, `git`, `npm` and `pip` send through the stub resolvers a box runs. glibc's
    /// `getaddrinfo` with `AF_UNSPEC` asks A then AAAA with RD set and no OPT record, and with `options edns0
    /// trust-ad` in `resolv.conf` it adds a 1200-byte OPT record and sets AD. musl asks A and AAAA with RD set and
    /// no OPT record. c-ares, which a curl built with `--enable-ares` uses, adds a 1232-byte OPT record and asks
    /// HTTPS beside A and AAAA. Each is one question per query, as every one of these libraries sends.
    fn recorded_client_lookups() -> Vec<ClientLookup> {
        const RD: u16 = 0x0100;
        const RD_AD: u16 = 0x0120;
        let plain = |id: u16, host: &str| {
            vec![
                client_query(id, RD, host, RecordType::A, None),
                client_query(id + 1, RD, host, RecordType::AAAA, None),
            ]
        };
        vec![
            ClientLookup {
                client: "curl",
                resolver: "glibc getaddrinfo",
                host: "raw.githubusercontent.com",
                port: 41001,
                address: Ipv4Addr::new(185, 199, 108, 133),
                questions: plain(0x3c10, "raw.githubusercontent.com"),
            },
            ClientLookup {
                client: "curl",
                resolver: "c-ares",
                host: "codeload.github.com",
                port: 41002,
                address: Ipv4Addr::new(140, 82, 112, 10),
                questions: vec![
                    client_query(0x9e01, RD, "codeload.github.com", RecordType::A, Some(1232)),
                    client_query(
                        0x9e02,
                        RD,
                        "codeload.github.com",
                        RecordType::AAAA,
                        Some(1232),
                    ),
                    client_query(
                        0x9e03,
                        RD,
                        "codeload.github.com",
                        RecordType::HTTPS,
                        Some(1232),
                    ),
                ],
            },
            ClientLookup {
                client: "git",
                resolver: "glibc getaddrinfo with edns0 trust-ad",
                host: "github.com",
                port: 41003,
                address: Ipv4Addr::new(140, 82, 112, 3),
                questions: vec![
                    client_query(0x51f0, RD_AD, "github.com", RecordType::A, Some(1200)),
                    client_query(0x51f1, RD_AD, "github.com", RecordType::AAAA, Some(1200)),
                ],
            },
            ClientLookup {
                client: "npm",
                resolver: "musl getaddrinfo",
                host: "registry.npmjs.org",
                port: 41004,
                address: Ipv4Addr::new(104, 16, 1, 34),
                questions: plain(0x7a40, "registry.npmjs.org"),
            },
            ClientLookup {
                client: "npm",
                resolver: "glibc getaddrinfo",
                host: "registry.npmjs.org",
                port: 41005,
                address: Ipv4Addr::new(104, 16, 0, 34),
                questions: plain(0x7a50, "registry.npmjs.org"),
            },
            ClientLookup {
                client: "pip",
                resolver: "glibc getaddrinfo",
                host: "pypi.org",
                port: 41006,
                address: Ipv4Addr::new(151, 101, 0, 223),
                questions: plain(0x2b70, "pypi.org"),
            },
            ClientLookup {
                client: "pip",
                resolver: "musl getaddrinfo",
                host: "files.pythonhosted.org",
                port: 41007,
                address: Ipv4Addr::new(151, 101, 64, 223),
                questions: plain(0x2b80, "files.pythonhosted.org"),
            },
        ]
    }

    #[test]
    fn recorded_client_questions_are_answered() {
        let gate = gate_for(&toolchain_hosts_egress());
        let resolver = SocketAddrV4::new(RESOLVER, 53);
        let now = Instant::now();
        for lookup in recorded_client_lookups() {
            let who = format!(
                "{} through {} looking up {}",
                lookup.client, lookup.resolver, lookup.host
            );
            for datagram in &lookup.questions {
                let query = Message::from_vec(datagram)
                    .unwrap_or_else(|error| panic!("{who}: the recorded question parses: {error}"));
                let rtype = query.queries[0].query_type();
                let id = query.metadata.id;
                match gate.intercept_query(&resolver, datagram) {
                    None => {
                        assert_eq!(
                            rtype,
                            RecordType::A,
                            "{who}: the {rtype} question (id {id:#06x}) is forwarded, but only A is"
                        );
                        gate.record_question(&resolver, lookup.port, datagram, now);
                        let mut reply = query.clone();
                        reply.metadata.message_type = MessageType::Response;
                        reply.add_answer(Record::from_rdata(
                            query.queries[0].name().clone(),
                            60,
                            RData::A(A(lookup.address)),
                        ));
                        let reply = reply.to_vec().expect("the resolver's reply encodes");
                        gate.observe_response(&resolver, lookup.port, &reply, now);
                        assert!(
                            gate.admits_destination(lookup.address.octets(), now),
                            "{who}: the resolver's answer {} to the A question (id {id:#06x}) admits nothing",
                            lookup.address
                        );
                    }
                    Some(reply) => {
                        let reply = Message::from_vec(&reply).unwrap_or_else(|error| {
                            panic!(
                                "{who}: the relay's reply to the {rtype} question parses: {error}"
                            )
                        });
                        assert_eq!(
                            reply.metadata.response_code,
                            ResponseCode::NoError,
                            "{who}: the {rtype} question (id {id:#06x}) is not answered NOERROR"
                        );
                        assert_eq!(
                            reply.metadata.id, id,
                            "{who}: the reply to the {rtype} question does not carry its id"
                        );
                        assert_eq!(
                            reply.queries, query.queries,
                            "{who}: the reply to the {rtype} question (id {id:#06x}) does not echo it"
                        );
                        assert!(
                            matches!(rtype, RecordType::AAAA | RecordType::HTTPS),
                            "{who}: the {rtype} question (id {id:#06x}) is answered at the relay, not forwarded"
                        );
                    }
                }
            }
        }
    }

    const UNSTEERED_HOST: &str = "example.org";

    const STEERED_HOSTS: &[&str] = &[
        "github.com",
        "api.github.com",
        "uploads.github.com",
        "codeload.github.com",
    ];

    fn proxy_address() -> Ipv4Addr {
        ::switch::SwitchSubnet::default().box_egress_proxy_address()
    }

    /// A box that allows the GitHub hosts and declares a credentialed upstream with `steering`, or with none (which
    /// resolves to `dns`) when it is `None`.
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

    fn steered_gate(
        policy: &boxes::BoxPolicy,
        listener: &crate::net::dns::ProxyListenerState,
    ) -> DnsGate {
        gate_for(policy).with_steering(policy, STEERED_HOSTS, proxy_address(), listener.clone())
    }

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
            assert!(steered_reply(&gate, "example.org.", RecordType::A).is_none());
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
            .intercept_query(&SocketAddrV4::new(RESOLVER, 53), &uncompressed(&query))
            .expect("a mixed query is answered at the gate");
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(reply.answers.is_empty(), "a mixed query gets no address");

        assert!(listener.set_live(false));
        let reply = steered_reply(&gate, "github.com.", RecordType::A).expect("answered here");
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);

        for other in [RecordType::AAAA, RecordType::HTTPS, RecordType::SVCB] {
            let mut query = Message::query();
            query.add_query(Query::query(
                Name::from_utf8("github.com.").unwrap(),
                RecordType::A,
            ));
            query.add_query(Query::query(Name::from_utf8("github.com.").unwrap(), other));
            let bytes = uncompressed(&query);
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

    #[test]
    fn refused_names_sharing_a_bucket_each_logged() {
        let capture = captured_log();
        let gate = gate_for(&github_only_egress());
        // More names than 256, so a hash of 256 buckets would put some together on every run.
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
