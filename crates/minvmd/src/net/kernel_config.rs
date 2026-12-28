//! The configuration the verified network kernel (`netcore`) decides frames against, and the
//! builders that make each part of it from the product's own facts. The registry keeps it in step
//! with its rows, and a change it cannot follow is repaired by rebuilding it from the registry.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LockResult, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use boxes::core::egress::{
    DNS_ADMISSION_WINDOW, DNS_FLOW_IDLE_CAP, DNS_MAX_ADDRESSES_PER_NAME, DNS_MAX_FLOWS_PER_BOX,
    DNS_OUTSTANDING_QUERY_CAP, DNS_QUERY_EXPIRY, IPPROTO_TCP, IPPROTO_UDP,
    REPLY_FLOW_SWEEP_INTERVAL, REPLY_MAX_FLOWS_PER_BOX, REPLY_TCP_IDLE_CAP,
    REPLY_UDP_REPLIED_WINDOW, REPLY_UDP_UNREPLIED_WINDOW, TCP_FIN, TCP_RST,
};
use boxes::{EgressPolicy, IpProto, SessionId};
use netcore::alias::{AliasState, Exposure, Holder, PortRange};
use netcore::answer::{self, Answer};
use netcore::cohort::Member;
use netcore::dnsa;
use netcore::finish::{Outcome, TableLimits, tables_for};
use netcore::flow::{Inbound, Windows};
use netcore::frame::Facts;
use netcore::ingress::Seen;
use netcore::judge::{BoxTables, SentKind};
use netcore::origin::{CohortSpelling, Origin, Sources};
use netcore::pins::{self, Asked, Pins};
use netcore::plan::{Plan, PlanError};
use netcore::policy::{self, Abilities, Declared, Effective, Enforced, Net, Section};
use netcore::rebind;
use netcore::row::Cidr;
use netcore::split::{Arm, Config, First, IngressFor, RowDecl};
use netcore::time::{Instant as KernelInstant, Span};
use switch::SwitchSubnet;

use crate::box_registry::AskedFor;
use crate::net::baseline::ALIAS_FETCH_PROTOCOL;
use crate::net::dns_pins;
use crate::net::egress_gate::{REFUSAL_NOTES_PER_SOURCE, REFUSAL_WINDOW};
use crate::net::host_exposures::{self, HostExposure};
use crate::net::kernel_names::{NO_NAME, NameIds, listed_zone_names, names_host, zone_name};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Poisoned;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unrecorded {
    Poisoned,
    /// Broken invariant: a row's tables exist while it holds its address.
    Misrouted,
}

impl From<Poisoned> for Unrecorded {
    fn from(Poisoned: Poisoned) -> Self {
        Self::Poisoned
    }
}

/// A poisoned lock is never decided on: the frame that meets it is dropped.
pub(crate) fn unpoisoned<G>(taken: LockResult<G>) -> Result<G, Poisoned> {
    taken.map_err(|_| Poisoned)
}

/// A poisoned lock skips the record, and the frame goes on as it was decided.
pub(crate) fn recordable<G>(taken: LockResult<G>) -> Option<G> {
    match unpoisoned(taken) {
        Ok(guard) => Some(guard),
        Err(Poisoned) => {
            tracing::debug!("not recorded: a kernel table's lock was poisoned");
            None
        }
    }
}

/// The flag changes only what is reported as unenforced for a box at the host's address, and no
/// rule.
const HOST: Abilities = Abilities {
    per_box_host_address: true,
};

/// What an absent `allow_subnets` reaches after `effective_egress` leaves it absent.
const EVERY_SUBNET: Net = Net::V4(Cidr { addr: 0, prefix: 0 });

/// `min.internal` in wire format.
pub(crate) const ZONE_APEX_WIRE: &[u8] = b"\x03min\x08internal\x00";

const IPPROTO_ICMP: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum KernelConfigError {
    #[error("the switch subnet is not a block the network kernel can plan: {0:?}")]
    Plan(PlanError),
    #[error("the network kernel's name numbers are exhausted")]
    NamesExhausted,
    #[error("the network kernel refused a row at {addr}")]
    RowRefused { addr: Ipv4Addr },
    #[error("the network kernel refused an empty row list")]
    Sources,
    #[error("the network kernel cannot make tables for a box declaring {names} names")]
    TablesRefused { names: usize },
}

/// Reply record lifetime after the first FIN, and after each later segment until the other side
/// sends FIN.
const TCP_CLOSING_WINDOW: Duration = Duration::from_secs(120);

/// Reply record lifetime after the second FIN, or a reset.
const TCP_CLOSED_WINDOW: Duration = Duration::from_secs(10);

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Reserves a name's full quota of admissions for each name, and for one name when none is
/// declared.
fn pin_limits(names: usize) -> pins::Limits {
    pins::Limits {
        asked_cap: DNS_OUTSTANDING_QUERY_CAP,
        asked_per_name: DNS_OUTSTANDING_QUERY_CAP,
        admitted_cap: names.max(1).saturating_mul(DNS_MAX_ADDRESSES_PER_NAME),
        admitted_per_name: DNS_MAX_ADDRESSES_PER_NAME,
        flows_cap: DNS_MAX_FLOWS_PER_BOX,
        flows_per_destination: DNS_MAX_FLOWS_PER_BOX,
        query_ms: ms(DNS_QUERY_EXPIRY),
        window_ms: ms(DNS_ADMISSION_WINDOW),
        idle_ms: ms(DNS_FLOW_IDLE_CAP),
    }
}

fn table_limits(names: usize) -> TableLimits {
    TableLimits {
        windows: Windows {
            tcp_idle_ms: ms(REPLY_TCP_IDLE_CAP),
            tcp_closing_ms: ms(TCP_CLOSING_WINDOW),
            tcp_closed_ms: ms(TCP_CLOSED_WINDOW),
            udp_unreplied_ms: ms(REPLY_UDP_UNREPLIED_WINDOW),
            udp_replied_ms: ms(REPLY_UDP_REPLIED_WINDOW),
            evict_after_ms: None,
        },
        flows_cap: REPLY_MAX_FLOWS_PER_BOX,
        sweep: Span {
            ms: ms(REPLY_FLOW_SWEEP_INTERVAL),
        },
        notes_cap: REPLY_MAX_FLOWS_PER_BOX,
        notes_per_client: REFUSAL_NOTES_PER_SOURCE,
        note_window: Span {
            ms: ms(REFUSAL_WINDOW),
        },
        pins: pin_limits(names),
    }
}

/// A name's number is its position here. Each host is normalized the way a question is matched, and
/// the first occurrence is kept.
pub(crate) fn dns_names(policy: Option<&EgressPolicy>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for host in policy
        .and_then(|policy| policy.allow_dns_hosts.as_ref())
        .into_iter()
        .flatten()
    {
        let name = dns_pins::normalized(host);
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// `wire[i]` is `names[i]` encoded for comparison with an answer's asked name. `None` means the
/// name cannot be encoded, so no answer matches it.
struct Held<T> {
    names: Vec<String>,
    wire: Vec<Option<Vec<u8>>>,
    tables: Mutex<T>,
    first_flow: AtomicBool,
    filled: AtomicBool,
    #[cfg(test)]
    refused_at_cap: AtomicU64,
    first_pin: AtomicBool,
    #[cfg(test)]
    refused_for_room: AtomicU64,
    dns_flows_cap: usize,
    at_cap_admitted: AtomicU64,
    /// Kernel-clock milliseconds when the at-capacity line was last said, `u64::MAX` before it
    /// ever was.
    at_cap_said_ms: AtomicU64,
}

impl<T> Held<T> {
    fn new(names: Vec<String>, tables: T) -> Self {
        let wire = names.iter().map(|name| wire_of(name)).collect();
        Self {
            names,
            wire,
            tables: Mutex::new(tables),
            first_flow: AtomicBool::new(false),
            filled: AtomicBool::new(false),
            #[cfg(test)]
            refused_at_cap: AtomicU64::new(0),
            first_pin: AtomicBool::new(false),
            #[cfg(test)]
            refused_for_room: AtomicU64::new(0),
            dns_flows_cap: DNS_MAX_FLOWS_PER_BOX,
            at_cap_admitted: AtomicU64::new(0),
            at_cap_said_ms: AtomicU64::new(u64::MAX),
        }
    }

    fn number_of(&self, name: &str) -> Option<u32> {
        let at = self.names.iter().position(|held| held == name)?;
        u32::try_from(at).ok()
    }

    fn number_of_wire(&self, asked: &[u8]) -> Option<u32> {
        let at = self
            .wire
            .iter()
            .position(|wire| wire.as_deref() == Some(asked))?;
        u32::try_from(at).ok()
    }
}

fn wire_of(name: &str) -> Option<Vec<u8>> {
    let mut wire = Vec::with_capacity(name.len() + 2);
    if !name.is_empty() {
        for label in name.split('.') {
            let len = u8::try_from(label.len())
                .ok()
                .filter(|len| (1..=63).contains(len))?;
            wire.push(len);
            wire.extend(label.bytes().map(|byte| byte.to_ascii_lowercase()));
        }
    }
    wire.push(0);
    (wire.len() <= 255).then_some(wire)
}

fn say_unencodable(addr: Ipv4Addr, names: &[String]) {
    for name in names.iter().filter(|name| wire_of(name).is_none()) {
        tracing::debug!(
            address = %addr,
            name = %name,
            "a declared DNS host cannot be written on the wire; no answer will admit an \
             address under it"
        );
    }
}

fn row_held(addr: Ipv4Addr, names: Vec<String>) -> Result<Held<BoxTables>, KernelConfigError> {
    match tables_for(u32::from(addr), table_limits(names.len())) {
        Some(tables) => Ok(Held::new(names, tables)),
        None => Err(KernelConfigError::TablesRefused { names: names.len() }),
    }
}

struct Offered<'a> {
    plan: &'a Plan,
    given: &'a [u32],
    kept: &'a [u32],
    own: &'a [u32],
    now: KernelInstant,
}

impl Offered<'_> {
    fn held_before(&self, pins: &Pins) -> Vec<bool> {
        self.kept
            .iter()
            .map(|addr| pins.admitted_live(*addr, self.now))
            .collect()
    }

    fn taken<T>(
        &self,
        whose: Whose,
        held: &Held<T>,
        number: u32,
        answer: Answer,
        held_before: Vec<bool>,
        rules: &netcore::policy::Rules,
    ) -> Taken {
        let checked = rules.get();
        let floored = self
            .given
            .iter()
            .filter(|addr| !rebind::passes_floor(self.plan, **addr))
            .map(|&addr| {
                let rule =
                    rebind::rebind(addr, false, &checked.deny, &checked.allow_subnets, self.own);
                (addr, rule)
            })
            .collect();
        let mut first_pin = false;
        if let Answer::Fates(fates, _) = &answer {
            #[cfg(test)]
            {
                let no_room = fates
                    .iter()
                    .filter(|fate| matches!(fate, netcore::answer::Fate::NoRoom))
                    .count();
                held.refused_for_room.fetch_add(
                    u64::try_from(no_room).unwrap_or(u64::MAX),
                    Ordering::Relaxed,
                );
            }
            if fates
                .iter()
                .any(|fate| matches!(fate, netcore::answer::Fate::Held { .. }))
            {
                first_pin = !held.first_pin.swap(true, Ordering::Relaxed);
            }
        }
        let name = usize::try_from(number)
            .ok()
            .and_then(|at| held.names.get(at))
            .cloned()
            .unwrap_or_default();
        Taken {
            whose,
            name,
            answer,
            offered: self.kept.to_vec(),
            held_before,
            floored,
            first_pin,
            entry: None,
        }
    }
}

fn said_of(
    held: &Held<BoxTables>,
    flows: &netcore::flow::Flows,
    seen: Seen,
    before: usize,
) -> Recorded {
    let opened = matches!(seen, Seen::Flow(Inbound::Opened));
    #[cfg(test)]
    {
        if matches!(seen, Seen::Flow(Inbound::TableFull)) {
            held.refused_at_cap.fetch_add(1, Ordering::Relaxed);
        }
    }
    Recorded {
        seen,
        first_flow: opened && !held.first_flow.swap(true, Ordering::Relaxed),
        filled: opened && flows.is_full() && !held.filled.swap(true, Ordering::Relaxed),
        ended: (before + usize::from(opened)).saturating_sub(flows.len()),
        held: flows.len(),
        cap: flows.capacity(),
        generation: None,
    }
}

fn pins_or_largest(owner: u32, names: usize, whose: &'static str) -> Pins {
    if let Some(pins) = Pins::new(owner, pin_limits(names)) {
        return pins;
    }
    let most = most_declared_names();
    tracing::error!(
        whose,
        names,
        most,
        "the network kernel cannot make a DNS table with room for every name; it holds an empty \
         one at the largest size, and names past its room are refused for room"
    );
    Pins::new(owner, pin_limits(most))
        .expect("a DNS table at the largest size the kernel makes is made")
}

/// Derived from the kernel's own refusal by bisection, so the limit is written nowhere.
pub(crate) fn most_declared_names() -> usize {
    static MOST: OnceLock<usize> = OnceLock::new();
    *MOST.get_or_init(|| {
        let mut most = 0;
        let mut step = 1 << 20;
        while step > 0 {
            let names = most + step;
            if Pins::new(0, pin_limits(names)).is_some() {
                most = names;
            }
            step >>= 1;
        }
        most
    })
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RowFacts<'a> {
    pub(crate) name: &'a str,
    /// `None` is the allow-all that `boxes::effective_egress` leaves.
    pub(crate) policy: Option<&'a EgressPolicy>,
    pub(crate) laned: bool,
    /// A task row has no name and no lane.
    pub(crate) task_row: bool,
    pub(crate) generation: u64,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RowShape<'a> {
    pub(crate) name: &'a str,
    pub(crate) laned: bool,
    pub(crate) task_row: bool,
    pub(crate) generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Diverged {
    op: &'static str,
    addr: Ipv4Addr,
    refused: Option<KernelConfigError>,
}

impl Diverged {
    fn missing(op: &'static str, addr: Ipv4Addr) -> Self {
        Self {
            op,
            addr,
            refused: None,
        }
    }

    fn refused(op: &'static str, addr: Ipv4Addr, error: KernelConfigError) -> Self {
        Self {
            op,
            addr,
            refused: Some(error),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MemberFacts<'a> {
    /// `None` is the allow-all that `boxes::effective_egress` leaves.
    pub(crate) policy: Option<&'a EgressPolicy>,
    pub(crate) laned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RowNames {
    /// `None` for a task row.
    own: Option<String>,
    listed: Vec<String>,
}

struct MemberRules {
    effective: Effective,
    resolves_names: bool,
    names: Vec<String>,
    allow_subnets: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default)]
struct AliasInputs {
    hostname_proxy: Vec<u16>,
    baseline_alias_ports: Vec<host_exposures::PortRange>,
    exposures: Vec<HostExposure>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Decided {
    pub(crate) first: First,
    pub(crate) outcome: Option<Outcome>,
    pub(crate) members: usize,
    pub(crate) asked: AskedFor,
    pub(crate) at_cap: Option<AtCap>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AtCap {
    pub(crate) cap: usize,
    pub(crate) admitted_at_cap: u64,
    pub(crate) say: bool,
}

/// The at-capacity line is said at most once a minute per table.
const AT_CAP_LINE_MS: u64 = 60_000;

/// Counts a frame admitted on the DNS window alone because the table's flows are at capacity.
/// Frames with no ports and closing segments ride the window by their own shape, so they are not
/// counted.
fn at_cap_of(
    held: &Held<impl Sized>,
    pins: &Pins,
    egress: netcore::pins::Egress,
    sent: netcore::judge::Sent,
    now: KernelInstant,
) -> Option<AtCap> {
    if egress != netcore::pins::Egress::Window {
        return None;
    }
    let SentKind::V4 {
        proto,
        l4: Some(l4),
        ..
    } = sent.kind
    else {
        return None;
    };
    if proto == IPPROTO_TCP && l4.flags & (TCP_FIN | TCP_RST) != 0 {
        return None;
    }
    if pins.flow_count() < held.dns_flows_cap {
        return None;
    }
    let admitted_at_cap = held.at_cap_admitted.fetch_add(1, Ordering::Relaxed) + 1;
    let last = held.at_cap_said_ms.load(Ordering::Relaxed);
    let say = last == u64::MAX || now.ms.saturating_sub(last) >= AT_CAP_LINE_MS;
    if say {
        held.at_cap_said_ms.store(now.ms, Ordering::Relaxed);
    }
    Some(AtCap {
        cap: held.dns_flows_cap,
        admitted_at_cap,
        say,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub(crate) seen: Seen,
    pub(crate) first_flow: bool,
    pub(crate) filled: bool,
    pub(crate) ended: usize,
    pub(crate) held: usize,
    pub(crate) cap: usize,
    /// `None` for the node's own tables.
    pub(crate) generation: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Toward {
    /// The destination is a row's, the node's or the cohort's address, by the configuration this
    /// reading read.
    pub(crate) observed: bool,
    pub(crate) recorded: Option<Recorded>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Whose {
    Row([u8; 4]),
    Node,
    Cohort,
}

pub(crate) struct Taken {
    pub(crate) whose: Whose,
    pub(crate) name: String,
    pub(crate) answer: Answer,
    /// In the answer's order, one per fate.
    pub(crate) offered: Vec<u32>,
    pub(crate) held_before: Vec<bool>,
    /// The floor is below the check, so each rule is a refusal.
    pub(crate) floored: Vec<(u32, rebind::Rebind)>,
    pub(crate) first_pin: bool,
    /// Node table only: the baseline's categories naming the name.
    pub(crate) entry: Option<String>,
}

pub(crate) struct Answered {
    /// A table at the destination holds names an answer is matched against, whether or not it was
    /// read.
    pub(crate) tables: bool,
    pub(crate) unread: Option<dnsa::Unread>,
    /// The answer held more addresses or aliases than the kernel's reader keeps, so the rest were
    /// offered to no table.
    pub(crate) cut: bool,
    pub(crate) taken: Vec<Taken>,
    /// The generations as the configuration held them when the answer was taken. A line names a box
    /// only while the registry holds that record.
    pub(crate) row_generation: Option<u64>,
    pub(crate) cohort_generation: Option<u64>,
}

pub(crate) struct KernelConfig {
    subnet: SwitchSubnet,
    config: Config,
    names: NameIds,
    row_names: BTreeMap<u32, RowNames>,
    /// Kept for every row the registry holds, so a rebuild reads each row's policy here.
    row_policies: BTreeMap<u32, Option<EgressPolicy>>,
    row_generations: BTreeMap<u32, u64>,
    cohort_generation: Option<u64>,
    members: BTreeMap<SessionId, MemberRules>,
    alias_inputs: AliasInputs,
    /// Lets a list the exposure table hands out again unchanged be recognized without comparing
    /// entries.
    exposures_from: Option<Arc<[HostExposure]>>,
    divergences: u64,
    /// Exist exactly while a row holds the address, and are emptied when the row is registered
    /// again or at the end of a relay that carried it. The node's own row has these too, and they
    /// decide its frames while the baseline is not in force.
    row_tables: BTreeMap<u32, Held<BoxTables>>,
    /// Reached only while the baseline is in force: by the node's unmarked frames, by frames toward
    /// the node's address, and under the mark spelling by the cohort for its reply records and
    /// notes. The DNS table is emptied when the baseline changes.
    node_tables: Held<BoxTables>,
    /// Holds the members' names together, normalized and sorted. Reached by the cohort's frames
    /// while the baseline is in force, and emptied when the members change.
    cohort_pins: Held<Pins>,
    /// The baseline's blocks allowed, nothing denied.
    node_rules: netcore::policy::Rules,
    node_endpoints: Vec<String>,
    /// Labels for the pin line, deciding nothing.
    node_labels: BTreeMap<String, String>,
    cohort_rules: netcore::policy::Rules,
    misrouted: AtomicU64,
}

fn rules_from(allow: Option<Vec<String>>) -> netcore::policy::Rules {
    let policy = EgressPolicy {
        allow_subnets: allow,
        allow_dns_hosts: None,
        allow_protocols: None,
        deny_subnets: None,
    };
    effective_of(&declared(Some(&policy), false, false, "answer"), "answer").rules()
}

fn cohort_rules(members: &BTreeMap<SessionId, MemberRules>) -> netcore::policy::Rules {
    let mut allow: Vec<String> = Vec::new();
    for member in members.values().filter(|member| member.resolves_names) {
        for subnet in member.allow_subnets.iter().flatten() {
            if !allow.contains(subnet) {
                allow.push(subnet.clone());
            }
        }
    }
    rules_from(Some(allow))
}

/// Sorted, because members come and go in no fixed order.
fn cohort_names(members: &BTreeMap<SessionId, MemberRules>) -> Vec<String> {
    let names: std::collections::BTreeSet<String> = members
        .values()
        .flat_map(|member| member.names.iter().map(|name| dns_pins::normalized(name)))
        .collect();
    names.into_iter().collect()
}

fn cohort_owner(sources: &Sources) -> u32 {
    let plan = sources.plan();
    match sources.spelling() {
        CohortSpelling::NodeWithMark => plan.node(),
        CohortSpelling::OwnAddress => plan.cohort(),
    }
}

impl fmt::Debug for KernelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelConfig")
            .field("subnet", &self.subnet)
            .field("rows", &self.row_names.len())
            .field("members", &self.members.len())
            .field("divergences", &self.divergences)
            .finish_non_exhaustive()
    }
}

impl KernelConfig {
    pub(crate) fn new(subnet: SwitchSubnet) -> Result<Self, KernelConfigError> {
        let plan = plan_of(subnet).map_err(KernelConfigError::Plan)?;
        let sources = Sources::new(plan, Vec::new(), false, CohortSpelling::NodeWithMark)
            .ok_or(KernelConfigError::Sources)?;
        let node_tables = tables_for(plan.node(), table_limits(0))
            .ok_or(KernelConfigError::TablesRefused { names: 0 })?;
        let cohort_pins = Pins::new(cohort_owner(&sources), pin_limits(0))
            .ok_or(KernelConfigError::TablesRefused { names: 0 })?;
        Ok(Self {
            subnet,
            config: Config {
                sources,
                decls: Vec::new(),
                baseline: Vec::new(),
                members: Vec::new(),
                alias: alias_state(&[], &[], &[]),
            },
            names: NameIds::new(),
            row_names: BTreeMap::new(),
            row_policies: BTreeMap::new(),
            row_generations: BTreeMap::new(),
            cohort_generation: None,
            members: BTreeMap::new(),
            alias_inputs: AliasInputs::default(),
            exposures_from: None,
            divergences: 0,
            row_tables: BTreeMap::new(),
            node_tables: Held::new(Vec::new(), node_tables),
            cohort_pins: Held::new(Vec::new(), cohort_pins),
            node_rules: rules_from(None),
            node_endpoints: Vec::new(),
            node_labels: BTreeMap::new(),
            cohort_rules: rules_from(None),
            misrouted: AtomicU64::new(0),
        })
    }

    #[cfg(test)]
    pub(crate) fn from_parts<'a>(
        subnet: SwitchSubnet,
        rows: impl IntoIterator<Item = (Ipv4Addr, RowFacts<'a>)>,
        members: impl IntoIterator<Item = (SessionId, MemberFacts<'a>)>,
    ) -> Result<Self, KernelConfigError> {
        let mut built = Self::new(subnet)?;
        for (addr, facts) in rows {
            built.note_policy(addr, facts.policy);
            built.register_row(addr, &facts)?;
        }
        for (session, facts) in members {
            built.members.insert(session, member_rules(session, &facts));
        }
        built.sync_members();
        Ok(built)
    }

    pub(crate) fn config(&self) -> &Config {
        &self.config
    }

    pub(crate) fn generation_at(&self, addr: [u8; 4]) -> Option<u64> {
        self.row_generations.get(&u32::from_be_bytes(addr)).copied()
    }

    pub(crate) fn cohort_generation(&self) -> Option<u64> {
        self.cohort_generation
    }

    /// A refused row changes nothing and holds no name.
    pub(crate) fn register_row(
        &mut self,
        addr: Ipv4Addr,
        facts: &RowFacts<'_>,
    ) -> Result<(), KernelConfigError> {
        let tables = row_held(addr, dns_names(facts.policy))?;
        say_unencodable(addr, &tables.names);
        let (decl, names) = self.row_decl(facts)?;
        if self.config.register(u32::from(addr), decl) {
            self.row_names.insert(u32::from(addr), names);
            self.row_tables.insert(u32::from(addr), tables);
            self.row_generations
                .insert(u32::from(addr), facts.generation);
            Ok(())
        } else {
            self.release_names(&names);
            Err(KernelConfigError::RowRefused { addr })
        }
    }

    /// Holds the row's names in the interner, and none on an error.
    fn row_decl(&mut self, facts: &RowFacts<'_>) -> Result<(RowDecl, RowNames), KernelConfigError> {
        let dns_hosts: &[String] = facts
            .policy
            .and_then(|policy| policy.allow_dns_hosts.as_deref())
            .unwrap_or(&[]);
        let listed = listed_zone_names(dns_hosts);
        let names_boxes = self
            .names
            .hold_all(&listed)
            .ok_or(KernelConfigError::NamesExhausted)?;
        let (own, name_id) = if facts.task_row {
            (None, NO_NAME)
        } else {
            let own = zone_name(facts.name);
            let Some(id) = self.names.hold(&own) else {
                self.names.release_all(&listed);
                return Err(KernelConfigError::NamesExhausted);
            };
            (Some(own), id)
        };
        // A task row reaches out under its box's egress, never on its lane.
        let laned = facts.laned && !facts.task_row;
        let effective = effective_of(
            &declared(facts.policy, laned, false, facts.name),
            facts.name,
        );
        let decl = RowDecl {
            rules: effective.rules(),
            resolves_names: !dns_hosts.is_empty(),
            alias_by_name: names_host(dns_hosts),
            name_id,
            task_row: facts.task_row,
            names_boxes,
        };
        Ok((decl, RowNames { own, listed }))
    }

    /// The cohort's address is an ordinary lease only under the mark spelling.
    pub(crate) fn may_hold(&self, addr: Ipv4Addr) -> bool {
        let plan = self.config.sources.plan();
        let addr = u32::from(addr);
        plan.is_leasable(addr)
            || addr == plan.node()
            || (self.config.sources.spelling() == CohortSpelling::NodeWithMark
                && addr == plan.cohort())
    }

    pub(crate) fn note_policy(&mut self, addr: Ipv4Addr, policy: Option<&EgressPolicy>) {
        self.row_policies.insert(u32::from(addr), policy.cloned());
    }

    /// A restate when the registry held a row there, so no other row's index moves.
    pub(crate) fn keep_row(
        &mut self,
        addr: Ipv4Addr,
        facts: &RowFacts<'_>,
        occupied: bool,
    ) -> Result<(), Diverged> {
        if occupied {
            return self.restate_row(addr, facts);
        }
        self.register_row(addr, facts)
            .map_err(|error| Diverged::refused("register", addr, error))
    }

    /// The names the new declaration holds are taken before the old ones are given back, so a name
    /// both hold keeps its number.
    fn restate_row(&mut self, addr: Ipv4Addr, facts: &RowFacts<'_>) -> Result<(), Diverged> {
        let tables = row_held(addr, dns_names(facts.policy))
            .map_err(|error| Diverged::refused("restate", addr, error))?;
        let (decl, names) = self
            .row_decl(facts)
            .map_err(|error| Diverged::refused("restate", addr, error))?;
        let key = u32::from(addr);
        if self.config.restate_at(key, decl).is_none() {
            self.release_names(&names);
            return Err(Diverged::missing("restate", addr));
        }
        if let Some(before) = self.row_names.insert(key, names) {
            self.release_names(&before);
        }
        self.row_tables.insert(key, tables);
        self.row_generations.insert(key, facts.generation);
        Ok(())
    }

    /// Dropping the node's row also clears the hostname proxy's ports at the alias.
    pub(crate) fn drop_row(&mut self, addr: Ipv4Addr) -> Result<(), Diverged> {
        let key = u32::from(addr);
        self.row_policies.remove(&key);
        if let Some(held) = self.row_tables.remove(&key) {
            let ended = held
                .tables
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner)
                .flows
                .len();
            if ended > 0 {
                tracing::debug!(
                    switch_addr = %addr,
                    ended,
                    why = "its row was withdrawn",
                    "ended inbound-flow records"
                );
            }
        }
        self.row_generations.remove(&key);
        if let Some(names) = self.row_names.remove(&key) {
            self.release_names(&names);
        }
        if addr == self.subnet.daemon_ip() {
            self.set_hostname_proxy(&[]);
        }
        if self.config.retire_at(key).is_some() {
            Ok(())
        } else {
            Err(Diverged::missing("retire", addr))
        }
    }

    /// A task row has no name, so only that it is held is checked.
    pub(crate) fn rename_row(&mut self, addr: Ipv4Addr, name: &str) -> Result<(), Diverged> {
        let key = u32::from(addr);
        let Some(task_row) = self.row_names.get(&key).map(|names| names.own.is_none()) else {
            return Err(Diverged::missing("rename", addr));
        };
        if task_row {
            return if self.config.sources.index_of(key).is_some() {
                Ok(())
            } else {
                Err(Diverged::missing("rename", addr))
            };
        }
        let own = zone_name(name);
        let Some(id) = self.names.hold(&own) else {
            return Err(Diverged::refused(
                "rename",
                addr,
                KernelConfigError::NamesExhausted,
            ));
        };
        if !self.config.rename_at(key, id) {
            self.names.release(&own);
            return Err(Diverged::missing("rename", addr));
        }
        if let Some(names) = self.row_names.get_mut(&key)
            && let Some(before) = names.own.replace(own)
        {
            self.names.release(&before);
        }
        Ok(())
    }

    /// The members and `generation` change in this one call, so no frame is decided on the new
    /// members under the old record's generation, or the reverse.
    pub(crate) fn keep_member(
        &mut self,
        session: SessionId,
        facts: &MemberFacts<'_>,
        generation: Option<u64>,
    ) {
        self.members.insert(session, member_rules(session, facts));
        self.sync_members();
        self.renew_cohort_pins();
        self.cohort_generation = generation;
    }

    pub(crate) fn drop_member(&mut self, session: SessionId, generation: Option<u64>) {
        if self.members.remove(&session).is_some() {
            self.sync_members();
            self.renew_cohort_pins();
        }
        self.cohort_generation = generation;
    }

    fn renew_cohort_pins(&mut self) {
        let names = cohort_names(&self.members);
        let pins = pins_or_largest(
            cohort_owner(&self.config.sources),
            names.len(),
            "the host_ip boxes together",
        );
        self.cohort_pins = Held::new(names, pins);
        self.cohort_rules = cohort_rules(&self.members);
    }

    pub(crate) fn empty_tables_at(&mut self, addr: Ipv4Addr) {
        let key = u32::from(addr);
        if !self.row_tables.contains_key(&key) {
            return;
        }
        let policy = self.row_policies.get(&key).cloned().flatten();
        let names = dns_names(policy.as_ref());
        let held = match row_held(addr, names.clone()) {
            Ok(held) => held,
            Err(error) => {
                tracing::error!(
                    address = %addr,
                    %error,
                    "the network kernel could not make a carried row's tables at their size; \
                     they are made empty for no name, and its names are refused for room"
                );
                let Some(tables) = tables_for(key, table_limits(0)) else {
                    return;
                };
                Held::new(names, tables)
            }
        };
        self.row_tables.insert(key, held);
    }

    /// An endpoint that is not an IPv4 block is left out. The node's DNS table is kept only when
    /// the in-force flag, the endpoints and the names are unchanged, so no address admitted under
    /// an old allow list outlives it. Node tables whose lock was poisoned are never adopted: the
    /// node gets empty ones.
    pub(crate) fn adopt_baseline<'a>(
        &mut self,
        in_force: bool,
        endpoints: impl IntoIterator<Item = &'a str>,
        node_names: Vec<String>,
        alias_ports: &[host_exposures::PortRange],
    ) {
        let endpoints: Vec<&str> = endpoints.into_iter().collect();
        let unchanged = self.config.sources.node_in_force() == in_force
            && self.node_endpoints.len() == endpoints.len()
            && self
                .node_endpoints
                .iter()
                .zip(&endpoints)
                .all(|(kept, given)| kept == given)
            && self.node_tables.names == node_names;
        let poisoned = self.node_tables.tables.is_poisoned();
        if !unchanged || poisoned {
            let node = self.config.sources.plan().node();
            let pins = pins_or_largest(node, node_names.len(), "the node's baseline");
            if poisoned && let Some(mut emptied) = tables_for(node, table_limits(0)) {
                tracing::error!(
                    "the node's kernel tables' lock was poisoned by a panic; the node's baseline \
                     is adopted with empty tables"
                );
                emptied.pins = pins;
                self.node_tables.tables = Mutex::new(emptied);
            } else {
                self.node_tables
                    .tables
                    .get_mut()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pins = pins;
            }
        }
        self.node_tables.wire = node_names.iter().map(|name| wire_of(name)).collect();
        self.node_tables.names = node_names;
        self.node_endpoints = endpoints.iter().map(ToString::to_string).collect();
        self.node_rules = rules_from(Some(
            endpoints
                .iter()
                .filter(|endpoint| matches!(net_of(endpoint), Net::V4(cidr) if cidr.prefix <= 32))
                .map(ToString::to_string)
                .collect(),
        ));
        let baseline = endpoints
            .into_iter()
            .filter_map(|endpoint| match net_of(endpoint) {
                Net::V4(cidr) if cidr.prefix <= 32 => Some(cidr),
                _ => {
                    // A host name is pinned by its answers, and the baseline's reader warns of a
                    // bare address. A term spelled as a block that is not one should not get here,
                    // as both readers refuse it.
                    if endpoint.contains('/') {
                        tracing::warn!(
                            endpoint = %endpoint,
                            "the network kernel's baseline leaves out an endpoint spelled as a \
                             block that is not an IPv4 block of prefix at most 32"
                        );
                    }
                    None
                }
            })
            .collect();
        self.config.adopt_baseline(in_force, baseline);
        self.alias_inputs.baseline_alias_ports = alias_ports.to_vec();
        self.refresh_alias();
    }

    pub(crate) fn set_node_labels(&mut self, labels: impl IntoIterator<Item = (String, String)>) {
        self.node_labels = labels.into_iter().collect();
    }

    pub(crate) fn set_hostname_proxy(&mut self, ports: &[u16]) {
        self.alias_inputs.hostname_proxy = ports.to_vec();
        self.refresh_alias();
    }

    pub(crate) fn holds_exposures(&self, open: &Arc<[HostExposure]>) -> bool {
        // Identity, not contents: this relies on `HostExposures::current`
        // handing back the same `Arc` while neither the table nor the
        // listeners change.
        self.exposures_from
            .as_ref()
            .is_some_and(|given| Arc::ptr_eq(given, open))
    }

    pub(crate) fn set_exposures(&mut self, open: &Arc<[HostExposure]>) -> bool {
        self.exposures_from = Some(Arc::clone(open));
        if self.alias_inputs.exposures.as_slice() == open.as_ref() {
            return false;
        }
        self.alias_inputs.exposures = open.to_vec();
        self.refresh_alias();
        true
    }

    /// Tables are kept only for the registration they were made for, and never when their lock was
    /// poisoned. A row the builders refuse again has no row in the configuration while the registry
    /// still holds it: its frames are dropped as an unregistered source's, and a frame toward it is
    /// delivered and recorded nowhere.
    pub(crate) fn rebuild<'a>(
        &mut self,
        rows: impl IntoIterator<Item = (Ipv4Addr, RowShape<'a>)>,
        cause: Diverged,
    ) {
        self.divergences = self.divergences.saturating_add(1);
        tracing::error!(
            op = cause.op,
            address = %cause.addr,
            refused = ?cause.refused,
            divergences = self.divergences,
            "the network kernel's configuration differed from the box registry; rebuilding it \
             from the registry"
        );
        let mut fresh = match Self::new(self.subnet) {
            Ok(fresh) => fresh,
            Err(error) => {
                // Not a case: `new` reads the subnet alone, and built the
                // configuration this one replaces.
                tracing::error!(
                    %error,
                    "the network kernel's configuration could not be built again; the one that \
                     differs from the box registry stays"
                );
                return;
            }
        };
        for (addr, shape) in rows {
            let Some(policy) = self.row_policies.get(&u32::from(addr)) else {
                tracing::error!(
                    address = %addr,
                    "the network kernel holds no policy for a box registry row; the row is \
                     left out of its configuration"
                );
                continue;
            };
            let facts = RowFacts {
                name: shape.name,
                policy: policy.as_ref(),
                laned: shape.laned,
                task_row: shape.task_row,
                generation: shape.generation,
            };
            if let Err(error) = fresh.register_row(addr, &facts) {
                tracing::error!(
                    address = %addr,
                    %error,
                    "the network kernel refused a box registry row while rebuilding its \
                     configuration"
                );
            }
        }
        // Reply records and notes are kept only for the registration they were made for, and never
        // when their lock was poisoned: otherwise the rebuilt row's empty tables stand. A row's DNS
        // table is kept only while its names are numbered as before, so no admission is read under
        // another name.
        for (key, held) in std::mem::take(&mut self.row_tables) {
            let Some(kept) = fresh.row_tables.get_mut(&key) else {
                continue;
            };
            if self.row_generations.get(&key) != fresh.row_generations.get(&key) {
                tracing::debug!(
                    address = %Ipv4Addr::from(key),
                    "a rebuild finds the row registered again since its tables were made; its \
                     tables start empty"
                );
                continue;
            }
            let Ok(mut tables) = held.tables.into_inner() else {
                tracing::error!(
                    address = %Ipv4Addr::from(key),
                    "a row's kernel tables' lock was poisoned by a panic; the rebuilt row's \
                     tables start empty"
                );
                continue;
            };
            let rebuilt = kept
                .tables
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner);
            if held.names != kept.names {
                std::mem::swap(&mut tables.pins, &mut rebuilt.pins);
                tracing::debug!(
                    address = %Ipv4Addr::from(key),
                    "a rebuild numbers the row's DNS names differently; its DNS table starts empty"
                );
            }
            *rebuilt = tables;
        }
        // A rebuild keeps the node's baseline numbering, endpoints and labels. The node's tables
        // belong to the node's address, which is fixed, so they are kept unless their lock was
        // poisoned.
        if self.node_tables.tables.is_poisoned() {
            tracing::error!(
                "the node's kernel tables' lock was poisoned by a panic; the rebuilt node's \
                 tables start empty"
            );
            let pins = pins_or_largest(
                fresh.config.sources.plan().node(),
                self.node_tables.names.len(),
                "the node's baseline",
            );
            fresh
                .node_tables
                .tables
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .pins = pins;
            fresh.node_tables.wire = std::mem::take(&mut self.node_tables.wire);
            fresh.node_tables.names = std::mem::take(&mut self.node_tables.names);
        } else {
            std::mem::swap(&mut fresh.node_tables, &mut self.node_tables);
        }
        std::mem::swap(&mut fresh.node_rules, &mut self.node_rules);
        fresh.node_endpoints = std::mem::take(&mut self.node_endpoints);
        fresh.node_labels = std::mem::take(&mut self.node_labels);
        fresh.row_policies = std::mem::take(&mut self.row_policies);
        fresh.members = std::mem::take(&mut self.members);
        fresh.cohort_rules = cohort_rules(&fresh.members);
        fresh.cohort_generation = self.cohort_generation;
        if self.cohort_pins.tables.is_poisoned() {
            tracing::error!(
                "the host_ip boxes' kernel DNS table's lock was poisoned by a panic; the rebuilt \
                 one starts empty"
            );
            fresh.renew_cohort_pins();
        } else if cohort_names(&fresh.members) == self.cohort_pins.names {
            std::mem::swap(&mut fresh.cohort_pins, &mut self.cohort_pins);
        } else {
            tracing::debug!(
                "a rebuild numbers the host_ip boxes' DNS names differently; their DNS table \
                 starts empty"
            );
            fresh.renew_cohort_pins();
        }
        fresh.sync_members();
        fresh.alias_inputs = std::mem::take(&mut self.alias_inputs);
        fresh.exposures_from = self.exposures_from.take();
        fresh.refresh_alias();
        fresh.config.adopt_baseline(
            self.config.sources.node_in_force(),
            self.config.baseline.clone(),
        );
        fresh.divergences = self.divergences;
        *self = fresh;
    }

    #[cfg(test)]
    pub(crate) fn divergences(&self) -> u64 {
        self.divergences
    }

    fn sync_members(&mut self) {
        let members = self.members_list();
        self.config.set_members(members);
    }

    fn refresh_alias(&mut self) {
        let alias = alias_state(
            &self.alias_inputs.hostname_proxy,
            &self.alias_inputs.baseline_alias_ports,
            &self.alias_inputs.exposures,
        );
        self.config.set_alias(alias);
    }

    fn release_names(&mut self, names: &RowNames) {
        if let Some(own) = &names.own {
            self.names.release(own);
        }
        self.names.release_all(&names.listed);
    }

    fn members_list(&self) -> Vec<Member> {
        self.members
            .values()
            .map(|member| Member {
                rules: member.effective.rules(),
                resolves_names: member.resolves_names,
            })
            .collect()
    }

    /// The tables are locked inside the configuration's read lock in this order: the cohort's DNS
    /// table, then the node's tables, then a row's tables. A frame to the host alias is decided
    /// only on a configuration that holds the exposure list `open` the frame read. Otherwise `None`
    /// is returned before any table is touched, for the caller to hand the list over and ask again.
    pub(crate) fn decide_egress(
        &self,
        bytes: &[u8],
        open: Option<&Arc<[HostExposure]>>,
        now: KernelInstant,
    ) -> Result<Option<Decided>, Poisoned> {
        let first = self.config.egress_first(bytes, ZONE_APEX_WIRE);
        let alias = self.config.sources.plan().host_alias();
        let to_alias = match first {
            First::Frame { frame, .. } => {
                matches!(frame.sent.kind, SentKind::V4 { dst, .. } if dst == alias)
            }
            First::NotAFrame(_) | First::ShortHeader => false,
        };
        if to_alias && !open.is_some_and(|open| self.holds_exposures(open)) {
            return Ok(None);
        }
        self.decide_from(first, now).map(Some)
    }

    /// A frame no judge decides carries no outcome, and its drop is egress_first's. A `Misrouted`
    /// outcome, or a row routed to that holds no tables, is said and counted, and the frame is
    /// dropped. [`Poisoned`] when a table lock was poisoned: no table is touched and nothing is
    /// decided.
    fn decide_from(&self, first: First, now: KernelInstant) -> Result<Decided, Poisoned> {
        let members = self.config.members.len();
        let asked = AskedFor {
            row: match first {
                First::Frame { frame, .. } => self.generation_at(frame.sent.src.to_be_bytes()),
                First::NotAFrame(_) | First::ShortHeader => None,
            },
            cohort: self.cohort_generation(),
        };
        let First::Frame { frame, arm, .. } = first else {
            return Ok(Decided {
                first,
                outcome: None,
                members,
                asked,
                at_cap: None,
            });
        };
        let mut at_cap = None;
        let outcome = match arm {
            Arm::Row(_, _) => match self.row_tables.get(&frame.sent.src) {
                Some(held) => {
                    let mut tables = unpoisoned(held.tables.lock())?;
                    let outcome = self.config.finish_row(first, &mut tables, now);
                    if let Outcome::Row(_, netcore::judge::Judged::Pinned(egress)) = outcome {
                        at_cap = at_cap_of(held, &tables.pins, egress, frame.sent, now);
                    }
                    outcome
                }
                // A routed row with no tables is a broken invariant: tables exist exactly while a
                // row holds its address.
                None => Outcome::Misrouted,
            },
            Arm::Node(_) => {
                let mut tables = unpoisoned(self.node_tables.tables.lock())?;
                let outcome = self.config.finish_node(first, &mut tables, now);
                if let Outcome::Node(netcore::node::NodeJudged::Pinned(egress)) = outcome {
                    at_cap = at_cap_of(&self.node_tables, &tables.pins, egress, frame.sent, now);
                }
                outcome
            }
            Arm::Cohort(_) => {
                let mut cohort = unpoisoned(self.cohort_pins.tables.lock())?;
                let mut node = unpoisoned(self.node_tables.tables.lock())?;
                let outcome = self
                    .config
                    .finish_cohort(first, &mut node, &mut cohort, now);
                if let Outcome::Cohort(netcore::cohort::CohortJudged::Pinned(egress)) = outcome {
                    at_cap = at_cap_of(&self.cohort_pins, &cohort, egress, frame.sent, now);
                }
                outcome
            }
            Arm::Refused(_) | Arm::RowDns(_) | Arm::CohortDns => {
                return Ok(Decided {
                    first,
                    outcome: None,
                    members,
                    asked,
                    at_cap: None,
                });
            }
        };
        if outcome == Outcome::Misrouted {
            let routes = format!("{arm:?}");
            let count = self.misrouted.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::error!(
                source = %Ipv4Addr::from(frame.sent.src),
                arm = %routes,
                misrouted = count,
                "the network kernel's finish step was handed a frame egress_first routed \
                 elsewhere, or tables that are not the box's; the frame is dropped"
            );
        }
        Ok(Decided {
            first,
            outcome: Some(outcome),
            members,
            asked,
            at_cap,
        })
    }

    #[cfg(test)]
    pub(crate) fn misrouted(&self) -> u64 {
        self.misrouted.load(Ordering::Relaxed)
    }

    /// The node's address has two sets of tables, the node row's (reached only while the baseline
    /// is not in force) and the node's own. Ending a port there ends its records in both, and
    /// ending a port in a set that holds none of its records changes nothing.
    pub(crate) fn end_port_at(&self, addr: [u8; 4], proto: u8, port: u16) -> usize {
        let at = u32::from_be_bytes(addr);
        let mut ended = 0;
        if let Some(held) = self.row_tables.get(&at) {
            ended += held
                .tables
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .flows
                .end_port(proto, port);
        }
        if at == self.config.sources.plan().node() {
            ended += self
                .node_tables
                .tables
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .flows
                .end_port(proto, port);
        }
        ended
    }

    #[cfg(test)]
    pub(crate) fn record_toward_guest(
        &self,
        bytes: &[u8],
        published: bool,
        now: KernelInstant,
    ) -> Option<Seen> {
        self.record_toward_guest_said(bytes, published, now)
            .ok()
            .and_then(|toward| toward.recorded)
            .map(|recorded| recorded.seen)
    }

    /// [`Unrecorded`] when the tables' lock was poisoned, or the frame is for a row that has no
    /// tables: nothing is recorded, and the frame is not delivered.
    pub(crate) fn record_toward_guest_said(
        &self,
        bytes: &[u8],
        published: bool,
        now: KernelInstant,
    ) -> Result<Toward, Unrecorded> {
        let (heard, whose, facts) = self.config.ingress_first(bytes);
        let observed = !matches!(whose, IngressFor::NotARow);
        let toward = |recorded| Toward { observed, recorded };
        let (held, generation) = match whose {
            IngressFor::Row(_) => match facts {
                Facts::V4(v) => match self.row_tables.get(&v.dst) {
                    Some(held) => (held, self.row_generations.get(&v.dst).copied()),
                    None => {
                        let count = self.misrouted.fetch_add(1, Ordering::Relaxed) + 1;
                        tracing::error!(
                            destination = %Ipv4Addr::from(v.dst),
                            misrouted = count,
                            "the network kernel routes a frame toward a row that has no \
                             tables; the frame is dropped"
                        );
                        return Err(Unrecorded::Misrouted);
                    }
                },
                Facts::Arp { .. } | Facts::Other(_) => return Ok(toward(None)),
            },
            IngressFor::Node => (&self.node_tables, None),
            IngressFor::Cohort | IngressFor::NotARow => return Ok(toward(None)),
        };
        let mut tables = unpoisoned(held.tables.lock())?;
        let before = tables.flows.len();
        let Some(seen) = self
            .config
            .finish_ingress(heard, &mut tables, published, now)
        else {
            return Ok(toward(None));
        };
        Ok(toward(Some(Recorded {
            generation,
            ..said_of(held, &tables.flows, seen, before)
        })))
    }

    #[cfg(test)]
    pub(crate) fn record_toward_guest_into(
        &self,
        bytes: &[u8],
        published: bool,
        now: KernelInstant,
        tables_at: [u8; 4],
    ) -> Option<Recorded> {
        let (heard, _, _) = self.config.ingress_first(bytes);
        let held = self.row_tables.get(&u32::from_be_bytes(tables_at))?;
        let mut tables = held.tables.lock().unwrap_or_else(PoisonError::into_inner);
        let before = tables.flows.len();
        let seen = self
            .config
            .finish_ingress(heard, &mut tables, published, now)?;
        Some(said_of(held, &tables.flows, seen, before))
    }

    #[cfg(test)]
    pub(crate) fn refused_for_room_of(&self, addr: [u8; 4]) -> Option<u64> {
        let at = u32::from_be_bytes(addr);
        let held = if at == self.config.sources.plan().node() {
            &self.node_tables
        } else {
            self.row_tables.get(&at)?
        };
        Some(held.refused_for_room.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub(crate) fn refused_at_cap_of(&self, addr: [u8; 4]) -> Option<u64> {
        let at = u32::from_be_bytes(addr);
        let held = if at == self.config.sources.plan().node() {
            &self.node_tables
        } else {
            self.row_tables.get(&at)?
        };
        Some(held.refused_at_cap.load(Ordering::Relaxed))
    }

    /// A row's table matches only while the row at `src` is the record's, and the cohort's only
    /// while the resident `host_ip` boxes' record is. The node's own table belongs to no record.
    pub(crate) fn asks_for(&self, src: [u8; 4], marked: bool, asked: AskedFor) -> bool {
        let dscp = if marked {
            boxes::core::egress::BOX_COHORT_DSCP
        } else {
            0
        };
        match self
            .config
            .sources
            .origin(Some(u32::from_be_bytes(src)), true, dscp)
        {
            Origin::Row(_) => self.generation_at(src) == asked.row,
            Origin::Cohort => self.cohort_generation() == asked.cohort,
            Origin::Node => true,
            Origin::NoSource | Origin::Unregistered | Origin::Unknown => false,
        }
    }

    #[cfg(test)]
    #[expect(
        clippy::too_many_arguments,
        reason = "the source, its mark, where the question went, its name, id and port, and the \
                  instant are each one of the question's facts"
    )]
    pub(crate) fn record_question(
        &self,
        src: [u8; 4],
        marked: bool,
        dst: [u8; 4],
        name: &str,
        txid: u16,
        port: u16,
        now: KernelInstant,
    ) -> Option<Asked> {
        self.try_record_question(src, marked, dst, name, txid, port, now)
            .ok()
            .flatten()
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the source, its mark, where the question went, its name, id and port, and the \
                  instant are each one of the question's facts"
    )]
    pub(crate) fn try_record_question(
        &self,
        src: [u8; 4],
        marked: bool,
        dst: [u8; 4],
        name: &str,
        txid: u16,
        port: u16,
        now: KernelInstant,
    ) -> Result<Option<Asked>, Poisoned> {
        if Ipv4Addr::from(dst) != self.subnet.dns_server() {
            return Ok(None);
        }
        let dscp = if marked {
            boxes::core::egress::BOX_COHORT_DSCP
        } else {
            0
        };
        match self
            .config
            .sources
            .origin(Some(u32::from_be_bytes(src)), true, dscp)
        {
            Origin::Row(_) => {
                let Some(held) = self.row_tables.get(&u32::from_be_bytes(src)) else {
                    return Ok(None);
                };
                let Some(number) = held.number_of(name) else {
                    return Ok(None);
                };
                let mut tables = unpoisoned(held.tables.lock())?;
                Ok(Some(tables.pins.ask(number, txid, port, now)))
            }
            Origin::Node => {
                let Some(number) = self.node_tables.number_of(name) else {
                    return Ok(None);
                };
                let mut tables = unpoisoned(self.node_tables.tables.lock())?;
                Ok(Some(tables.pins.ask(number, txid, port, now)))
            }
            Origin::Cohort => {
                let Some(number) = self.cohort_pins.number_of(name) else {
                    return Ok(None);
                };
                let mut pins = unpoisoned(self.cohort_pins.tables.lock())?;
                Ok(Some(pins.ask(number, txid, port, now)))
            }
            Origin::NoSource | Origin::Unregistered | Origin::Unknown => Ok(None),
        }
    }

    pub(crate) fn asks_names(&self, src: [u8; 4], marked: bool) -> bool {
        let dscp = if marked {
            boxes::core::egress::BOX_COHORT_DSCP
        } else {
            0
        };
        match self
            .config
            .sources
            .origin(Some(u32::from_be_bytes(src)), true, dscp)
        {
            Origin::Row(_) => self
                .row_tables
                .get(&u32::from_be_bytes(src))
                .is_some_and(|held| !held.names.is_empty()),
            Origin::Node => !self.node_tables.names.is_empty(),
            Origin::Cohort => !self.cohort_pins.names.is_empty(),
            Origin::NoSource | Origin::Unregistered | Origin::Unknown => false,
        }
    }

    #[cfg(test)]
    pub(crate) fn record_answer(
        &self,
        from: SocketAddrV4,
        dst: [u8; 4],
        port: u16,
        datagram: &[u8],
        now: KernelInstant,
    ) -> Vec<Answer> {
        self.record_answer_said(from, dst, port, datagram, now)
            .taken
            .into_iter()
            .map(|taken| taken.answer)
            .collect()
    }

    /// A table whose lock was poisoned is offered nothing, and at the node's address neither table
    /// is when one is poisoned ([`recordable`]).
    pub(crate) fn record_answer_said(
        &self,
        from: SocketAddrV4,
        dst: [u8; 4],
        port: u16,
        datagram: &[u8],
        now: KernelInstant,
    ) -> Answered {
        let mut said = Answered {
            tables: false,
            unread: None,
            cut: false,
            taken: Vec::new(),
            row_generation: self.generation_at(dst),
            cohort_generation: self.cohort_generation(),
        };
        // Only an answer from the plan's resolver, at DNS's port, is taken:
        // the kernel's tables match an answer by name, id and the box's port,
        // and know nothing of where it came from.
        if *from.ip() != self.subnet.dns_server() || from.port() != 53 {
            return said;
        }
        let plan = self.config.sources.plan();
        let at = u32::from_be_bytes(dst);
        let at_node = at == plan.node() && self.config.sources.node_in_force();
        said.tables = if at_node {
            !self.node_tables.names.is_empty() || !self.cohort_pins.names.is_empty()
        } else {
            self.row_tables
                .get(&at)
                .is_some_and(|held| !held.names.is_empty())
        };
        if datagram.len() > dns_pins::MAX_DATAGRAM {
            return said;
        }
        let given = match dnsa::answer_addresses(datagram) {
            dnsa::Answer::Read(given) => given,
            // A reply with a response code other than "no error" still
            // answers its question. The kernel's reader reads it again with
            // the code cleared, for the question alone: the question is
            // consumed, so it does not hold its slot until it expires, and
            // no address is offered.
            dnsa::Answer::Unread(dnsa::Unread::Failed) => {
                said.unread = Some(dnsa::Unread::Failed);
                let mut cleared = datagram.to_vec();
                if let Some(flags) = cleared.get_mut(3) {
                    *flags &= 0xf0;
                }
                match dnsa::answer_addresses(&cleared) {
                    dnsa::Answer::Read(mut given) => {
                        given.addrs.clear();
                        given
                    }
                    dnsa::Answer::Unread(_) => return said,
                }
            }
            dnsa::Answer::Unread(why) => {
                said.unread = Some(why);
                return said;
            }
        };
        said.cut = given.more || given.chain_cut;
        // The floor is applied here because `answer::answer` does not floor: this keeps an address
        // of the plane or of the plan's own block out of a box's DNS table, wherever the plan lies.
        // For a plan inside the plane it removes nothing the check below would admit.
        let addrs = rebind::floor(&plan, &given.addrs);
        let own = [plan.gateway(), plan.host_alias()];
        let offered = Offered {
            plan: &plan,
            given: &given.addrs,
            kept: &addrs,
            own: &own,
            now,
        };
        if at_node {
            // The lock order: the cohort's DNS table, then the node's.
            let Some(mut cohort) = recordable(self.cohort_pins.tables.lock()) else {
                return said;
            };
            let Some(mut node) = recordable(self.node_tables.tables.lock()) else {
                return said;
            };
            if let Some(number) = self.node_tables.number_of_wire(&given.asked) {
                let before = offered.held_before(&node.pins);
                let answer = answer::answer(
                    &mut node,
                    &self.node_rules,
                    &own,
                    number,
                    false,
                    given.id,
                    port,
                    &addrs,
                    now,
                );
                let mut taken = offered.taken(
                    Whose::Node,
                    &self.node_tables,
                    number,
                    answer,
                    before,
                    &self.node_rules,
                );
                taken.entry = self.node_labels.get(&taken.name).cloned();
                said.taken.push(taken);
            }
            if let Some(number) = self.cohort_pins.number_of_wire(&given.asked) {
                let before = offered.held_before(&cohort);
                if let Some(answer) = self.answer_for_the_cohort(
                    &mut node,
                    &mut cohort,
                    number,
                    &own,
                    given.id,
                    port,
                    &addrs,
                    now,
                ) {
                    said.taken.push(offered.taken(
                        Whose::Cohort,
                        &self.cohort_pins,
                        number,
                        answer,
                        before,
                        &self.cohort_rules,
                    ));
                }
            }
            return said;
        }
        let Some(index) = self.config.sources.index_of(at) else {
            return said;
        };
        let (Some(held), Some(decl)) = (self.row_tables.get(&at), self.config.decls.get(index))
        else {
            return said;
        };
        if let Some(number) = held.number_of_wire(&given.asked)
            && let Some(mut tables) = recordable(held.tables.lock())
        {
            let before = offered.held_before(&tables.pins);
            let answer = answer::answer(
                &mut tables,
                &decl.rules,
                &own,
                number,
                false,
                given.id,
                port,
                &addrs,
                now,
            );
            said.taken.push(offered.taken(
                Whose::Row(dst),
                held,
                number,
                answer,
                before,
                &decl.rules,
            ));
        }
        said
    }

    /// Puts the cohort's DNS table in the node's tables' place for one `answer::answer` call, and
    /// puts it back on every path: the guard makes it impossible to leave the node holding the
    /// cohort's table.
    ///
    /// The swapped table must be owned by the same address as the node's, which holds under the
    /// mark spelling. Under the cohort's own address the owners differ and the swap would be wrong,
    /// so that spelling is refused with an error line and nothing is swapped.
    #[expect(
        clippy::too_many_arguments,
        reason = "the two tables, the name, the switch's own addresses, the question's id and \
                  port, the addresses and the instant are each one of answer::answer's inputs"
    )]
    fn answer_for_the_cohort(
        &self,
        node: &mut BoxTables,
        cohort: &mut Pins,
        number: u32,
        own: &[u32],
        txid: u16,
        port: u16,
        addrs: &[u32],
        now: KernelInstant,
    ) -> Option<Answer> {
        struct Swapped<'a> {
            node: &'a mut BoxTables,
            cohort: &'a mut Pins,
        }
        impl Drop for Swapped<'_> {
            fn drop(&mut self) {
                std::mem::swap(&mut self.node.pins, self.cohort);
            }
        }
        if self.config.sources.spelling() != CohortSpelling::NodeWithMark {
            tracing::error!(
                "the cohort's DNS answer is not recorded: the cohort sends from an address of \
                 its own, so its DNS table cannot stand in the node's tables"
            );
            return None;
        }
        if node.pins.owner() != cohort.owner() {
            tracing::error!(
                "the cohort's DNS answer is not recorded: its DNS table and the node's are \
                 owned by different addresses"
            );
            return None;
        }
        std::mem::swap(&mut node.pins, cohort);
        let swapped = Swapped { node, cohort };
        Some(answer::answer(
            &mut *swapped.node,
            &self.cohort_rules,
            own,
            number,
            false,
            txid,
            port,
            addrs,
            now,
        ))
    }

    pub(crate) fn row_policy(&self, addr: Ipv4Addr) -> Option<Option<EgressPolicy>> {
        self.row_policies.get(&u32::from(addr)).cloned()
    }
}

#[cfg(test)]
impl KernelConfig {
    pub(crate) fn assert_in_step_with(&self, other: &KernelConfig) {
        assert_eq!(
            self.row_names.keys().collect::<Vec<_>>(),
            other.row_names.keys().collect::<Vec<_>>(),
            "the same row addresses"
        );
        for held in [self, other] {
            assert_eq!(held.config.sources.len(), held.row_names.len());
            assert_eq!(held.config.decls.len(), held.row_names.len());
            held.assert_one_number_per_name();
        }
        for (key, names) in &self.row_names {
            let addr = Ipv4Addr::from(*key);
            assert_eq!(
                Some(names),
                other.row_names.get(key),
                "the names of the row at {addr}"
            );
            assert_eq!(
                self.row_policies.get(key),
                other.row_policies.get(key),
                "the policy kept for the row at {addr}"
            );
            assert_eq!(
                self.row_generations.get(key),
                other.row_generations.get(key),
                "the record generation kept for the row at {addr}"
            );
            let mine = self.decl_at(*key);
            let theirs = other.decl_at(*key);
            assert!(
                same_rules(mine.rules.get(), theirs.rules.get()),
                "the rules of the row at {addr}"
            );
            assert_eq!(mine.resolves_names, theirs.resolves_names, "{addr}");
            assert_eq!(mine.alias_by_name, theirs.alias_by_name, "{addr}");
            assert_eq!(mine.task_row, theirs.task_row, "{addr}");
        }
        assert_eq!(
            self.members.keys().collect::<Vec<_>>(),
            other.members.keys().collect::<Vec<_>>(),
            "the same members, in session order"
        );
        assert_eq!(self.config.members.len(), other.config.members.len());
        for (mine, theirs) in self.config.members.iter().zip(&other.config.members) {
            assert!(same_rules(mine.rules.get(), theirs.rules.get()));
            assert_eq!(mine.resolves_names, theirs.resolves_names);
        }
    }

    pub(crate) fn assert_tables_held(&self) {
        let rows: Vec<u32> = self.row_names.keys().copied().collect();
        assert_eq!(
            rows.len(),
            self.config.sources.len(),
            "one name record for each row"
        );
        let held: Vec<u32> = self.row_tables.keys().copied().collect();
        assert_eq!(held, rows, "exactly the registered rows have tables");
        for (key, held) in &self.row_tables {
            let policy = self.row_policies.get(key).cloned().flatten();
            assert_eq!(
                held.names,
                dns_names(policy.as_ref()),
                "a row's names are its policy's"
            );
            let tables = held.tables.lock().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(
                tables.flows.box_addr(),
                *key,
                "a row's reply table is its own"
            );
            assert_eq!(tables.notes.box_addr(), *key, "a row's notes are its own");
            assert_eq!(tables.pins.owner(), *key, "a row's DNS table is its own");
        }
        let node = self.config.sources.plan().node();
        // While the baseline is in force the node's questions are recorded in the node's tables
        // under the baseline's endpoint names, so a DNS host declared on the node's row would have
        // no number there.
        if let Some(held) = self.row_tables.get(&node) {
            assert!(held.names.is_empty(), "the node's row declares no DNS host");
        }
        let tables = self
            .node_tables
            .tables
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            tables.flows.box_addr(),
            node,
            "the node's reply table is its own"
        );
        assert_eq!(
            tables.notes.box_addr(),
            node,
            "the node's notes are its own"
        );
        assert_eq!(tables.pins.owner(), node, "the node's DNS table is its own");
        assert_eq!(self.misrouted(), 0, "no frame was misrouted");
        let cohort = self
            .cohort_pins
            .tables
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            cohort.owner(),
            cohort_owner(&self.config.sources),
            "the cohort's DNS table is owned by the address it sends from"
        );
    }

    pub(crate) fn exhaust_names_for_tests(&mut self) {
        self.names.exhaust_for_tests();
    }

    pub(crate) fn with_row_pins<T>(
        &self,
        addr: Ipv4Addr,
        f: impl FnOnce(&mut Pins) -> T,
    ) -> Option<T> {
        let held = self.row_tables.get(&u32::from(addr))?;
        let mut tables = held.tables.lock().unwrap_or_else(PoisonError::into_inner);
        Some(f(&mut tables.pins))
    }

    #[cfg(test)]
    pub(crate) fn with_tables_at<T>(
        &self,
        addr: [u8; 4],
        f: impl FnOnce(&BoxTables) -> T,
    ) -> Option<T> {
        let at = u32::from_be_bytes(addr);
        let held = if at == self.config.sources.plan().node() {
            &self.node_tables
        } else {
            self.row_tables.get(&at)?
        };
        let tables = held.tables.lock().unwrap_or_else(PoisonError::into_inner);
        Some(f(&tables))
    }

    #[cfg(test)]
    pub(crate) fn shrink_reply_cap(&mut self, addr: [u8; 4], cap: usize) {
        let key = u32::from_be_bytes(addr);
        let Some(held) = self.row_tables.get(&key) else {
            return;
        };
        let names = held.names.clone();
        let mut limits = table_limits(names.len());
        limits.flows_cap = cap;
        let tables = tables_for(key, limits).expect("the kernel makes a table of that cap");
        self.row_tables.insert(key, Held::new(names, tables));
    }

    #[cfg(test)]
    pub(crate) fn shrink_notes_cap(&mut self, addr: [u8; 4], cap: usize, per_client: usize) {
        let key = u32::from_be_bytes(addr);
        let Some(held) = self.row_tables.get(&key) else {
            return;
        };
        let names = held.names.clone();
        let mut limits = table_limits(names.len());
        limits.notes_cap = cap;
        limits.notes_per_client = per_client;
        let tables = tables_for(key, limits).expect("the kernel makes a table of that cap");
        self.row_tables.insert(key, Held::new(names, tables));
    }

    #[cfg(test)]
    pub(crate) fn shrink_dns_flow_cap(&mut self, addr: [u8; 4], cap: usize) {
        let key = u32::from_be_bytes(addr);
        let Some(held) = self.row_tables.get(&key) else {
            return;
        };
        let names = held.names.clone();
        let mut limits = table_limits(names.len());
        limits.pins.flows_cap = cap;
        limits.pins.flows_per_destination = cap;
        let tables = tables_for(key, limits).expect("the kernel makes a table of that cap");
        let mut held = Held::new(names, tables);
        held.dns_flows_cap = cap;
        self.row_tables.insert(key, held);
    }

    #[cfg(test)]
    pub(crate) fn retire_row_pins(&mut self, addr: Ipv4Addr) {
        let key = u32::from(addr);
        let Some(held) = self.row_tables.get(&key) else {
            return;
        };
        let pins = Pins::new(key, pin_limits(held.names.len()))
            .expect("the kernel made this row's DNS table at these limits before");
        held.tables
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pins = pins;
    }

    #[cfg(test)]
    pub(crate) fn with_cohort_pins<T>(&self, f: impl FnOnce(&Pins) -> T) -> T {
        let pins = self
            .cohort_pins
            .tables
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        f(&pins)
    }

    pub(crate) fn assert_alias_built_from(&self, hostname_proxy: &[u16]) {
        let want = alias_state(
            hostname_proxy,
            &self.alias_inputs.baseline_alias_ports,
            &self.alias_inputs.exposures,
        );
        let alias = &self.config.alias;
        assert_eq!(alias.node_ports, want.node_ports, "the alias's node ports");
        assert_eq!(alias.held, want.held, "the alias's held ports");
        assert_eq!(alias.exposures, want.exposures, "the alias's exposures");
    }

    fn decl_at(&self, key: u32) -> &RowDecl {
        let index = self
            .config
            .sources
            .index_of(key)
            .expect("a row that holds names is registered");
        &self.config.decls[index]
    }

    fn assert_one_number_per_name(&self) {
        let rows: Vec<(&RowNames, &RowDecl)> = self
            .row_names
            .iter()
            .map(|(key, names)| (names, self.decl_at(*key)))
            .collect();
        for (names, decl) in &rows {
            assert_eq!(names.own.is_none(), decl.name_id == NO_NAME);
            for (other_names, other_decl) in &rows {
                if names.own.is_some() && other_names.own.is_some() {
                    assert_eq!(
                        names.own == other_names.own,
                        decl.name_id == other_decl.name_id,
                        "one number per name"
                    );
                }
                for (listed, number) in names.listed.iter().zip(&decl.names_boxes) {
                    if other_names.own.as_ref() == Some(listed) {
                        assert_eq!(*number, other_decl.name_id, "a listed name's number");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
fn same_rules(a: &netcore::row::RowRules, b: &netcore::row::RowRules) -> bool {
    a.allow_protocols == b.allow_protocols
        && a.deny == b.deny
        && a.allow_subnets == b.allow_subnets
        && a.laned == b.laned
}

/// Reserves the same addresses as the switch (gateway, host alias, node, proxy peer), by the same
/// layout.
pub(crate) fn plan_of(subnet: SwitchSubnet) -> Result<Plan, PlanError> {
    Plan::new(u32::from(subnet.network()), subnet.prefix())
}

/// An absent `deny_subnets` denies nothing and an absent `allow_protocols` passes every protocol,
/// as the kernel's absent sections do. An absent `allow_subnets`, or no policy at all, reaches
/// every subnet, which the kernel spells as the one block that holds every address. A protocol this
/// crate has no number for is left out, which narrows what passes, and logged under `subject`.
pub(crate) fn declared(
    policy: Option<&EgressPolicy>,
    laned: bool,
    host_address: bool,
    subject: &str,
) -> Declared {
    let allow_subnets = match policy.and_then(|policy| policy.allow_subnets.as_ref()) {
        Some(list) => Section::Listed(list.iter().map(String::as_str).map(net_of).collect()),
        None => Section::Listed(vec![EVERY_SUBNET]),
    };
    let deny_subnets = match policy.and_then(|policy| policy.deny_subnets.as_ref()) {
        Some(list) => Section::Listed(list.iter().map(String::as_str).map(net_of).collect()),
        None => Section::Absent,
    };
    let allow_protocols = match policy.and_then(|policy| policy.allow_protocols.as_ref()) {
        Some(list) => Section::Listed(
            list.iter()
                .filter_map(|&proto| {
                    let number = wire_number(proto);
                    if number.is_none() {
                        tracing::warn!(
                            subject = %subject,
                            protocol = %proto,
                            "the network kernel leaves out an allowed protocol it has no number \
                             for: its list is behind the product's protocols"
                        );
                    }
                    number
                })
                .collect(),
        ),
        None => Section::Absent,
    };
    Declared {
        allow_subnets,
        deny_subnets,
        allow_protocols,
        laned,
        host_address,
    }
}

/// Entries that are not enforced (an IPv6 block, a block that cannot be read, a prefix past 32) are
/// skipped as the product's compiled rules skip them, and logged under `subject`.
pub(crate) fn effective_of(declared: &Declared, subject: &str) -> Effective {
    match policy::effective(declared, &HOST).enforced() {
        Enforced::Whole(effective) => effective,
        Enforced::Part(part) => {
            tracing::debug!(
                subject = %subject,
                skipped_allowed = ?part.skipped_allowed,
                skipped_denied = ?part.skipped_denied,
                host_address_unenforced = part.host_address,
                "the network kernel enforces the egress policy without the entries it cannot \
                 enforce, as the compiled rules do"
            );
            part.accept()
        }
    }
}

pub(crate) fn alias_state(
    hostname_proxy: &[u16],
    baseline_alias_ports: &[host_exposures::PortRange],
    exposures: &[HostExposure],
) -> AliasState {
    let listeners = host_exposures::minimal_listeners(
        hostname_proxy,
        baseline_alias_ports,
        ALIAS_FETCH_PROTOCOL,
    );
    AliasState {
        node_ports: baseline_alias_ports
            .iter()
            .map(|&(lo, hi)| PortRange { lo, hi })
            .collect(),
        held: listeners
            .iter()
            .flat_map(|listener| {
                let (lo, hi) = listener.ports;
                (lo..=hi).map(move |port| Holder {
                    proto: listener.protocol,
                    port,
                })
            })
            .collect(),
        exposures: exposures
            .iter()
            .map(|exposure| Exposure {
                proto: exposure.protocol,
                port: exposure.port,
            })
            .collect(),
    }
}

/// The box runs at the host's address.
fn member_rules(session: SessionId, facts: &MemberFacts<'_>) -> MemberRules {
    let resolves_names = facts
        .policy
        .and_then(|policy| policy.allow_dns_hosts.as_ref())
        .is_some_and(|hosts| !hosts.is_empty());
    let subject = session.to_string();
    let effective = effective_of(
        &declared(facts.policy, facts.laned, true, &subject),
        &subject,
    );
    let names = facts
        .policy
        .and_then(|policy| policy.allow_dns_hosts.as_ref())
        .cloned()
        .unwrap_or_default();
    MemberRules {
        effective,
        resolves_names,
        names,
        allow_subnets: facts.policy.and_then(|policy| policy.allow_subnets.clone()),
    }
}

/// The entries that are not an IPv4 block of prefix at most 32 (an IPv6 block, a prefix past 32, an
/// entry that cannot be read), which the kernel's configuration leaves out as the compiled rules
/// do.
pub(crate) fn unenforced_subnets(policy: Option<&EgressPolicy>) -> (Vec<String>, Vec<String>) {
    let unenforced = |list: Option<&Vec<String>>| -> Vec<String> {
        list.into_iter()
            .flatten()
            .filter(|entry| !matches!(net_of(entry), Net::V4(cidr) if cidr.prefix <= 32))
            .cloned()
            .collect()
    };
    (
        unenforced(policy.and_then(|policy| policy.allow_subnets.as_ref())),
        unenforced(policy.and_then(|policy| policy.deny_subnets.as_ref())),
    )
}

/// Whether a box with `policy` names nothing the gate enforces: the rules [`declared`] and
/// [`effective_of`] make allow no subnet (present and empty) and the box names no DNS host, an
/// absent list and an empty one alike. The kernel decides a row's DNS refusal by the same
/// condition. It decides nothing: the registration warning reads it.
pub(crate) fn names_nothing(
    policy: Option<&EgressPolicy>,
    laned: bool,
    host_address: bool,
    subject: &str,
) -> bool {
    let effective = effective_of(&declared(policy, laned, host_address, subject), subject);
    let rules = effective.rules();
    let resolves_names = policy
        .and_then(|policy| policy.allow_dns_hosts.as_ref())
        .is_some_and(|hosts| !hosts.is_empty());
    match &rules.get().allow_subnets {
        Some(v) => v.as_slice().is_empty() && !resolves_names,
        None => false,
    }
}

/// One `allow_subnets` or `deny_subnets` entry as the kernel reads it. An
/// IPv4 block with a prefix of at most 32 is the set of entries the
/// product's compiled rules keep; every other entry is named and not
/// enforced by the kernel.
fn net_of(entry: &str) -> Net {
    let Some((addr, prefix)) = entry.split_once('/') else {
        return Net::Unreadable;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return Net::Unreadable;
    };
    match addr.parse::<IpAddr>() {
        Ok(IpAddr::V4(addr)) => Net::V4(Cidr {
            addr: u32::from(addr),
            prefix,
        }),
        Ok(IpAddr::V6(_)) => Net::V6,
        Err(_) => Net::Unreadable,
    }
}

/// A protocol's IPv4 wire number, as the product's compiled rules write it;
/// `None` for a protocol this crate does not know.
fn wire_number(proto: IpProto) -> Option<u8> {
    match proto {
        IpProto::Tcp => Some(IPPROTO_TCP),
        IpProto::Udp => Some(IPPROTO_UDP),
        IpProto::Icmp => Some(IPPROTO_ICMP),
        _ => None,
    }
}

/// Boxes and frames for tests that write to the gate what a box sends when the check inside the VM
/// never ran. The frames go straight onto the gate's guest socket, so nothing but the box's
/// registered rules decides them.
#[cfg(test)]
pub(crate) mod unchecked {
    use std::net::Ipv4Addr;

    use boxes::EgressPolicy;
    use switch::SwitchSubnet;

    use crate::box_registry::{BoxRegistration, BoxRegistry};

    pub(crate) const TCP: u8 = 6;
    pub(crate) const UDP: u8 = 17;

    /// An allow list that names every IPv4 and every IPv6 address.
    pub(crate) fn allow_everything() -> EgressPolicy {
        EgressPolicy {
            allow_subnets: Some(vec!["0.0.0.0/0".to_string(), "::/0".to_string()]),
            ..EgressPolicy::default()
        }
    }

    /// Registers `name` at `lease` with `policy` as its rules, and nothing a guest daemon would
    /// add: no publish, no control request, no mark.
    pub(crate) fn register(
        registry: &BoxRegistry,
        name: &str,
        lease: [u8; 4],
        policy: EgressPolicy,
    ) {
        registry.register(
            BoxRegistration::new(name, Ipv4Addr::from(lease), Ipv4Addr::LOCALHOST)
                .with_egress_policy(policy),
        );
    }

    /// IPv4 destinations a box with an address of its own never reaches: link-local, loopback,
    /// and the shared range `100.64.0.0/10` outside `network`, at both ends of each range.
    pub(crate) fn always_refused(network: SwitchSubnet) -> Vec<[u8; 4]> {
        let shared_last = u32::from(Ipv4Addr::new(100, 127, 255, 254));
        let after_network = u32::from(network.broadcast()) + 1;
        let mut refused = vec![
            [169, 254, 0, 1],
            [169, 254, 169, 254],
            [169, 254, 255, 254],
            [127, 0, 0, 1],
            [127, 255, 255, 254],
            shared_last.to_be_bytes(),
        ];
        if after_network < shared_last {
            refused.push((after_network + 1).to_be_bytes());
        }
        refused
    }

    /// An Ethernet frame that opens a connection from `src` to `dst`:`port`: a bare TCP SYN, or a
    /// UDP datagram carrying `payload`. TCP carries no payload.
    pub(crate) fn connection(
        src: [u8; 4],
        proto: u8,
        dst: [u8; 4],
        port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut transport = Vec::new();
        transport.extend_from_slice(&40000u16.to_be_bytes());
        transport.extend_from_slice(&port.to_be_bytes());
        if proto == TCP {
            transport
                .extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        } else {
            let length = u16::try_from(8 + payload.len()).unwrap();
            transport.extend_from_slice(&length.to_be_bytes());
            transport.extend_from_slice(&[0, 0]);
            transport.extend_from_slice(payload);
        }
        let total = u16::try_from(20 + transport.len()).unwrap();
        let mut frame = vec![0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2, 0x08, 0x00];
        frame.extend_from_slice(&[0x45, 0]);
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0, 64, proto, 0, 0]);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&transport);
        frame
    }

    /// An Ethernet frame carrying an IPv6 TCP SYN to `dst`:`port`.
    pub(crate) fn ipv6_connection(dst: [u8; 16], port: u16) -> Vec<u8> {
        let mut frame = vec![0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2, 0x86, 0xdd];
        frame.extend_from_slice(&[0x60, 0, 0, 0]);
        frame.extend_from_slice(&20u16.to_be_bytes());
        frame.extend_from_slice(&[TCP, 64]);
        frame.extend_from_slice(&[0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&40000u16.to_be_bytes());
        frame.extend_from_slice(&port.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        frame
    }

    /// A standard DNS query with one A question for `name`, written in dotted form.
    pub(crate) fn a_query(name: &str) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(u8::try_from(label.len()).unwrap());
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        query
    }

    /// The name the shared table of refusal reasons gives `rule`.
    pub(crate) fn table_name(rule: u8) -> &'static str {
        netcore::report::NAMES[usize::from(rule)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use netcore::report::Reported;
    use netcore::split::First;

    use crate::box_registry::{BoxRegistration, BoxRegistry};
    use crate::net::egress_gate::test_support::{NC7_EXPOSURE, gate_decides};
    use zoneanswerer::answerer::DEFAULT_ANSWERER_PORT;

    /// A /24 carved from the default block: the gateway is .1, the cohort
    /// .251, the proxy peer .252, the node .253 and the host alias .254.
    fn subnet() -> SwitchSubnet {
        SwitchSubnet::new(Ipv4Addr::new(100, 64, 7, 0), 24).unwrap()
    }

    fn at(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 7, last)
    }

    fn cidr(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Cidr {
        Cidr {
            addr: u32::from(Ipv4Addr::new(a, b, c, d)),
            prefix,
        }
    }

    fn strings(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| (*entry).to_string()).collect()
    }

    fn row<'a>(name: &'a str, policy: Option<&'a EgressPolicy>) -> RowFacts<'a> {
        RowFacts {
            name,
            policy,
            laned: false,
            task_row: false,
            generation: 0,
        }
    }

    fn row_rules(policy: Option<&EgressPolicy>) -> netcore::row::RowRules {
        let rules = effective_of(&declared(policy, false, false, "test"), "test").rules();
        let read = rules.get();
        netcore::row::RowRules {
            allow_protocols: read.allow_protocols.clone(),
            deny: read.deny.clone(),
            allow_subnets: read.allow_subnets.clone(),
            laned: read.laned,
        }
    }

    #[test]
    fn a_new_configuration_holds_no_row_no_exposure_and_the_baseline_is_not_in_force() {
        let built = KernelConfig::new(subnet()).unwrap();
        let config = built.config();
        assert_eq!(config.sources.len(), 0);
        assert!(config.decls.is_empty());
        assert!(!config.sources.node_in_force());
        assert_eq!(config.sources.spelling(), CohortSpelling::NodeWithMark);
        assert!(config.baseline.is_empty());
        assert!(config.members.is_empty());
        assert!(config.alias.node_ports.is_empty());
        assert_eq!(config.alias.held, alias_state(&[], &[], &[]).held);
        assert_eq!(config.alias.held.len(), 2);
        assert!(config.alias.exposures.is_empty());
    }

    #[test]
    fn every_switch_subnet_is_a_block_the_kernel_plans() {
        let bases = [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(100, 64, 7, 0),
            Ipv4Addr::new(192, 168, 255, 255),
            Ipv4Addr::new(255, 255, 255, 255),
        ];
        let mut held = 0;
        for prefix in 0..=32 {
            for base in bases {
                if let Ok(subnet) = SwitchSubnet::new(base, prefix) {
                    held += 1;
                    assert!(plan_of(subnet).is_ok(), "{subnet} is planned");
                }
            }
        }
        assert_eq!(
            held,
            22 * bases.len(),
            "every prefix from 8 to 29 is a switch subnet"
        );
        assert!(
            plan_of(switch::DEFAULT_SUBNET).is_ok(),
            "the default subnet is planned"
        );
    }

    #[test]
    fn the_plan_reserves_the_addresses_the_switch_reserves() {
        let subnet = subnet();
        let plan = plan_of(subnet).unwrap();
        assert_eq!(plan.network(), u32::from(subnet.network()));
        assert_eq!(plan.gateway(), u32::from(subnet.gateway()));
        assert_eq!(plan.host_alias(), u32::from(subnet.host_alias()));
        assert_eq!(plan.node(), u32::from(subnet.daemon_ip()));
        assert_eq!(
            plan.proxy_peer(),
            u32::from(subnet.box_egress_proxy_address())
        );
        let default = plan_of(SwitchSubnet::default()).unwrap();
        assert_eq!(
            default.host_alias(),
            u32::from(SwitchSubnet::default().host_alias())
        );
    }

    #[test]
    fn an_absent_list_keeps_its_meaning_and_an_empty_one_reaches_nothing() {
        let all = row_rules(None);
        assert_eq!(all.allow_subnets, None);
        assert_eq!(all.allow_protocols, None);
        assert!(all.deny.is_empty());
        let absent = row_rules(Some(&EgressPolicy::default()));
        assert_eq!(absent.allow_subnets, None);
        assert_eq!(absent.allow_protocols, None);
        assert!(absent.deny.is_empty());
        let none = row_rules(Some(&EgressPolicy::deny_all()));
        assert_eq!(none.allow_subnets, Some(Vec::new()));
        assert_eq!(none.allow_protocols, Some(Vec::new()));
        assert!(none.deny.is_empty());
    }

    #[test]
    fn the_declared_entries_are_enforced_as_written() {
        let policy = EgressPolicy {
            allow_subnets: Some(strings(&["10.0.0.0/8", "192.168.1.5/32"])),
            allow_dns_hosts: None,
            allow_protocols: Some(vec![IpProto::Tcp, IpProto::Udp, IpProto::Icmp]),
            deny_subnets: Some(strings(&["10.1.0.0/16"])),
        };
        let rules = row_rules(Some(&policy));
        assert_eq!(
            rules.allow_subnets,
            Some(vec![cidr(10, 0, 0, 0, 8), cidr(192, 168, 1, 5, 32)])
        );
        assert_eq!(rules.deny, vec![cidr(10, 1, 0, 0, 16)]);
        assert_eq!(rules.allow_protocols, Some(vec![6, 17, 1]));
        assert!(!rules.laned);
    }

    #[test]
    fn an_entry_the_compiled_rules_drop_is_not_enforced() {
        let all = EgressPolicy {
            allow_subnets: Some(strings(&["0.0.0.0/0", "::/0"])),
            ..EgressPolicy::default()
        };
        assert_eq!(row_rules(Some(&all)).allow_subnets, None);
        let some = EgressPolicy {
            allow_subnets: Some(strings(&["10.0.0.0/8", "::/0", "10.0.0.0/40", "nonsense"])),
            deny_subnets: Some(strings(&["fd00::/8", "172.16.0.0/12"])),
            ..EgressPolicy::default()
        };
        let rules = row_rules(Some(&some));
        assert_eq!(rules.allow_subnets, Some(vec![cidr(10, 0, 0, 0, 8)]));
        assert_eq!(rules.deny, vec![cidr(172, 16, 0, 0, 12)]);
    }

    #[test]
    fn the_entries_are_read_as_the_kernel_names_them() {
        assert_eq!(net_of("10.0.0.0/8"), Net::V4(cidr(10, 0, 0, 0, 8)));
        assert_eq!(net_of("10.0.0.0/40"), Net::V4(cidr(10, 0, 0, 0, 40)));
        assert_eq!(net_of("::/0"), Net::V6);
        assert_eq!(net_of("10.0.0.0"), Net::Unreadable);
        assert_eq!(net_of("10.0.0.0/x"), Net::Unreadable);
        assert_eq!(net_of("ten/8"), Net::Unreadable);
    }

    #[test]
    fn a_row_declares_its_names_and_the_alias_by_number() {
        let policy = EgressPolicy {
            allow_dns_hosts: Some(strings(&[
                "Web.min.internal.",
                "host.min.internal",
                "github.com",
            ])),
            ..EgressPolicy::deny_all()
        };
        let mut built = KernelConfig::new(subnet()).unwrap();
        built
            .register_row(at(2), &row("client", Some(&policy)))
            .unwrap();
        built.register_row(at(3), &row("WEB", None)).unwrap();
        let decls = &built.config().decls;
        assert!(decls[0].resolves_names);
        assert!(decls[0].alias_by_name);
        assert!(!decls[0].task_row);
        assert_eq!(decls[0].names_boxes, vec![decls[1].name_id]);
        assert_ne!(decls[0].name_id, decls[1].name_id);
        assert_ne!(decls[1].name_id, NO_NAME);
        assert!(!decls[1].resolves_names);
        assert!(!decls[1].alias_by_name);
        assert!(decls[1].names_boxes.is_empty());
    }

    #[test]
    fn a_task_row_has_no_name_and_no_lane() {
        let mut built = KernelConfig::new(subnet()).unwrap();
        let laned = RowFacts {
            laned: true,
            ..row("box", None)
        };
        built.register_row(at(2), &laned).unwrap();
        let task = RowFacts {
            task_row: true,
            ..laned
        };
        built.register_row(at(3), &task).unwrap();
        let decls = &built.config().decls;
        assert!(decls[0].rules.get().laned);
        assert_ne!(decls[0].name_id, NO_NAME);
        assert!(decls[1].task_row);
        assert!(!decls[1].rules.get().laned);
        assert_eq!(decls[1].name_id, NO_NAME);
        assert_eq!(built.row_names[&u32::from(at(3))].own, None);
    }

    #[test]
    fn a_refused_row_changes_nothing_and_holds_no_name() {
        let listing = EgressPolicy {
            allow_dns_hosts: Some(strings(&["db.min.internal"])),
            ..EgressPolicy::default()
        };
        let mut built = KernelConfig::new(subnet()).unwrap();
        built.register_row(at(2), &row("web", None)).unwrap();
        // The address is held, and the gateway is no row's.
        for addr in [at(2), at(1)] {
            assert_eq!(
                built.register_row(addr, &row("api", Some(&listing))),
                Err(KernelConfigError::RowRefused { addr })
            );
        }
        assert_eq!(built.config().decls.len(), 1);
        assert_eq!(built.row_names.len(), 1);
        for name in ["api.min.internal", "db.min.internal"] {
            let first = built.names.hold(name).unwrap();
            built.names.release(name);
            assert_ne!(built.names.hold(name), Some(first));
        }
    }

    #[test]
    fn a_row_gives_back_every_name_it_holds() {
        let listing = EgressPolicy {
            allow_dns_hosts: Some(strings(&["db.min.internal", "web.min.internal"])),
            ..EgressPolicy::default()
        };
        let mut built = KernelConfig::new(subnet()).unwrap();
        built
            .register_row(at(2), &row("web", Some(&listing)))
            .unwrap();
        let names = built.row_names[&u32::from(at(2))].clone();
        assert_eq!(names.own.as_deref(), Some("web.min.internal"));
        assert_eq!(
            names.listed,
            strings(&["db.min.internal", "web.min.internal"])
        );
        built.release_names(&names);
        // The own name was held twice (as its own and as listed): both
        // holds are given back.
        for name in ["web.min.internal", "db.min.internal"] {
            let first = built.names.hold(name).unwrap();
            built.names.release(name);
            assert_ne!(built.names.hold(name), Some(first));
        }
    }

    #[test]
    fn the_members_keep_their_rules_by_session_in_session_order() {
        let names = EgressPolicy {
            allow_dns_hosts: Some(strings(&["github.com"])),
            ..EgressPolicy::deny_all()
        };
        let early = SessionId::from_bytes([1; 16]);
        let late = SessionId::from_bytes([2; 16]);
        let built = KernelConfig::from_parts(
            subnet(),
            Vec::new(),
            vec![
                (
                    late,
                    MemberFacts {
                        policy: None,
                        laned: true,
                    },
                ),
                (
                    early,
                    MemberFacts {
                        policy: Some(&names),
                        laned: false,
                    },
                ),
            ],
        )
        .unwrap();
        let members = &built.config().members;
        assert_eq!(members.len(), 2);
        assert!(members[0].resolves_names);
        assert!(!members[0].rules.get().laned);
        assert_eq!(members[0].rules.get().allow_subnets, Some(Vec::new()));
        assert!(!members[1].resolves_names);
        assert!(members[1].rules.get().laned);
        assert_eq!(members[1].rules.get().allow_subnets, None);
        assert_eq!(
            built.members.keys().copied().collect::<Vec<_>>(),
            vec![early, late]
        );
        assert_eq!(built.members_list().len(), 2);
    }

    #[test]
    fn from_parts_registers_every_row_in_the_order_given() {
        let built = KernelConfig::from_parts(
            subnet(),
            vec![(at(9), row("b", None)), (at(4), row("a", None))],
            Vec::new(),
        )
        .unwrap();
        let sources = &built.config().sources;
        assert_eq!(sources.index_of(u32::from(at(9))), Some(0));
        assert_eq!(sources.index_of(u32::from(at(4))), Some(1));
        assert!(built.config().members.is_empty());
        let twice = KernelConfig::from_parts(
            subnet(),
            vec![(at(4), row("a", None)), (at(4), row("b", None))],
            Vec::new(),
        );
        assert_eq!(
            twice.err(),
            Some(KernelConfigError::RowRefused { addr: at(4) })
        );
    }

    #[test]
    fn a_rebuild_keeps_a_rows_dns_table_only_while_its_names_are_numbered_as_before() {
        let row = at(9);
        let declaring = |hosts: &[&str]| EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(strings(hosts)),
            allow_protocols: None,
            deny_subnets: None,
        };
        let first = declaring(&["example.org", "example.net"]);
        let mut config = KernelConfig::new(subnet()).unwrap();
        config.note_policy(row, Some(&first));
        config
            .register_row(
                row,
                &RowFacts {
                    name: "probe",
                    policy: Some(&first),
                    laned: false,
                    task_row: false,
                    generation: 0,
                },
            )
            .unwrap();
        let then = netcore::time::Instant { ms: 1 };
        let later = netcore::time::Instant { ms: 2 };
        {
            let held = &config.row_tables[&u32::from(row)];
            let mut tables = held.tables.lock().unwrap();
            let _asked = tables.pins.ask(0, 0x522a, 40000, then);
            let _opened = tables.flows.inbound(
                netcore::flow::Conversation {
                    proto: 17,
                    client: u32::from(Ipv4Addr::new(203, 0, 113, 7)),
                    client_port: 5353,
                    box_addr: u32::from(row),
                    box_port: 8080,
                },
                0,
                then,
            );
        }
        let read = |config: &KernelConfig| {
            let held = &config.row_tables[&u32::from(row)];
            let tables = held.tables.lock().unwrap();
            (
                tables.pins.asked_live(0, 0x522a, 40000, later),
                tables.flows.len(),
            )
        };
        let shape = || {
            [(
                row,
                RowShape {
                    name: "probe",
                    laned: false,
                    task_row: false,
                    generation: 0,
                },
            )]
        };
        assert_eq!(read(&config), (true, 1));
        config.rebuild(shape(), Diverged::missing("test", row));
        assert_eq!(read(&config), (true, 1), "the same numbering keeps both");
        config.note_policy(row, Some(&declaring(&["example.net", "example.org"])));
        config.rebuild(shape(), Diverged::missing("test", row));
        assert_eq!(
            read(&config),
            (false, 1),
            "another numbering empties the DNS table and keeps the records"
        );
    }

    fn poison<T>(lock: &Mutex<T>) {
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
            panic!("a panic while a kernel table's lock is held");
        }));
        assert!(caught.is_err(), "the closure panicked");
        assert!(lock.is_poisoned(), "the lock is poisoned");
    }

    fn row_with_records(config: &mut KernelConfig, addr: Ipv4Addr, generation: u64) {
        let policy = EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(strings(&["example.org", "example.net"])),
            allow_protocols: None,
            deny_subnets: None,
        };
        config.note_policy(addr, Some(&policy));
        config
            .register_row(
                addr,
                &RowFacts {
                    name: "probe",
                    policy: Some(&policy),
                    laned: false,
                    task_row: false,
                    generation,
                },
            )
            .unwrap();
        let held = &config.row_tables[&u32::from(addr)];
        let mut tables = held.tables.lock().unwrap();
        let then = netcore::time::Instant { ms: 1 };
        let _asked = tables.pins.ask(0, 0x522a, 40000, then);
        let _opened = tables.flows.inbound(
            netcore::flow::Conversation {
                proto: 17,
                client: u32::from(Ipv4Addr::new(203, 0, 113, 7)),
                client_port: 5353,
                box_addr: u32::from(addr),
                box_port: 8080,
            },
            0,
            then,
        );
    }

    fn records_at(config: &KernelConfig, addr: Ipv4Addr) -> (bool, usize) {
        let held = &config.row_tables[&u32::from(addr)];
        assert!(
            !held.tables.is_poisoned(),
            "a rebuilt row's lock is not poisoned"
        );
        let tables = held.tables.lock().unwrap();
        let later = netcore::time::Instant { ms: 2 };
        (
            tables.pins.asked_live(0, 0x522a, 40000, later),
            tables.flows.len(),
        )
    }

    fn probe_shape(addr: Ipv4Addr, generation: u64) -> (Ipv4Addr, RowShape<'static>) {
        (
            addr,
            RowShape {
                name: "probe",
                laned: false,
                task_row: false,
                generation,
            },
        )
    }

    #[test]
    fn a_rebuild_keeps_a_rows_records_only_for_the_registration_they_were_made_for() {
        let (kept, again) = (at(9), at(10));
        let mut config = KernelConfig::new(subnet()).unwrap();
        row_with_records(&mut config, kept, 0);
        row_with_records(&mut config, again, 0);
        assert_eq!(records_at(&config, kept), (true, 1));
        assert_eq!(records_at(&config, again), (true, 1));
        // A refused restate leaves the registry with a newer registration than the tables were made
        // for. No registry path refuses a restate in a test, so the rebuild is driven directly.
        config.rebuild(
            [probe_shape(kept, 0), probe_shape(again, 1)],
            Diverged::missing("test", again),
        );
        assert_eq!(
            records_at(&config, kept),
            (true, 1),
            "the same registration keeps both"
        );
        assert_eq!(
            records_at(&config, again),
            (false, 0),
            "a newer registration starts with empty tables"
        );
        assert_eq!(config.generation_at(again.octets()), Some(1));
    }

    #[test]
    fn a_rebuild_never_carries_tables_whose_lock_was_poisoned() {
        let (kept, poisoned) = (at(9), at(10));
        let mut config = KernelConfig::new(subnet()).unwrap();
        row_with_records(&mut config, kept, 0);
        row_with_records(&mut config, poisoned, 0);
        poison(&config.row_tables[&u32::from(poisoned)].tables);
        poison(&config.node_tables.tables);
        poison(&config.cohort_pins.tables);
        config.rebuild(
            [probe_shape(kept, 0), probe_shape(poisoned, 0)],
            Diverged::missing("test", poisoned),
        );
        assert_eq!(records_at(&config, kept), (true, 1));
        assert_eq!(records_at(&config, poisoned), (false, 0));
        assert!(!config.node_tables.tables.is_poisoned());
        assert!(!config.cohort_pins.tables.is_poisoned());
    }

    #[test]
    fn a_rebuild_keeps_the_host_ip_boxes_dns_table_only_under_the_same_names() {
        let mut config = KernelConfig::new(subnet()).unwrap();
        let naming = EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(strings(&["shared.example"])),
            allow_protocols: None,
            deny_subnets: None,
        };
        config.keep_member(
            SessionId::from_bytes([0x72; 16]),
            &MemberFacts {
                policy: Some(&naming),
                laned: false,
            },
            Some(1),
        );
        config.adopt_baseline(true, std::iter::empty(), Vec::new(), &[]);
        let node = Ipv4Addr::from(config.config.sources.plan().node()).octets();
        let resolver = subnet().dns_server().octets();
        let then = netcore::time::Instant { ms: 1 };
        let later = netcore::time::Instant { ms: 2 };
        let asked = |config: &KernelConfig| {
            let number = config
                .cohort_pins
                .number_of("shared.example")
                .expect("the member declares the name");
            config
                .cohort_pins
                .tables
                .lock()
                .unwrap()
                .asked_live(number, 0x0a01, 40001, later)
        };
        let rebuild = |config: &mut KernelConfig| {
            config.rebuild(
                std::iter::empty::<(Ipv4Addr, RowShape<'static>)>(),
                Diverged::missing("test", at(9)),
            );
        };
        assert!(
            config
                .record_question(node, true, resolver, "shared.example", 0x0a01, 40001, then)
                .is_some(),
            "the marked question is asked"
        );
        rebuild(&mut config);
        assert!(
            asked(&config),
            "the question is still asked after a rebuild under the same names"
        );

        config.cohort_pins.names = strings(&["other.example", "shared.example"]);
        rebuild(&mut config);
        assert_eq!(config.cohort_pins.names, strings(&["shared.example"]));
        assert!(
            !asked(&config),
            "a table numbered for other names is not carried"
        );
    }

    #[test]
    fn a_baseline_block_with_a_prefix_past_32_is_left_out() {
        let mut config = KernelConfig::new(subnet()).unwrap();
        config.adopt_baseline(true, ["198.51.100.0/40", "203.0.113.0/24"], Vec::new(), &[]);
        let blocks: Vec<(u32, u8)> = config
            .config
            .baseline
            .iter()
            .map(|cidr| (cidr.addr, cidr.prefix))
            .collect();
        assert_eq!(blocks, [(u32::from(Ipv4Addr::new(203, 0, 113, 0)), 24)]);
    }

    #[test]
    fn a_rebuild_that_meets_the_nodes_tables_poisoned_keeps_the_nodes_wire_forms() {
        use boxes::core::egress::TCP_SYN;
        use netcore::node::NodeJudged;
        let mut config = KernelConfig::new(subnet()).unwrap();
        config.adopt_baseline(true, ["cache.example"], strings(&["cache.example"]), &[]);
        let node = Ipv4Addr::from(config.config.sources.plan().node());
        let resolver = subnet().dns_server();
        let instant = |ms| netcore::time::Instant { ms };
        let ask = |config: &KernelConfig, port: u16| {
            config.record_question(
                node.octets(),
                false,
                resolver.octets(),
                "cache.example",
                0x522a,
                port,
                instant(1),
            )
        };
        assert!(ask(&config, 40000).is_some(), "the node asks its own name");
        poison(&config.node_tables.tables);
        config.rebuild(
            std::iter::empty::<(Ipv4Addr, RowShape<'static>)>(),
            Diverged::missing("test", at(9)),
        );
        assert!(!config.node_tables.tables.is_poisoned());
        let asked_before =
            config
                .node_tables
                .tables
                .lock()
                .unwrap()
                .pins
                .asked_live(0, 0x522a, 40000, instant(2));
        assert!(!asked_before, "the rebuilt node's tables hold no record");

        assert!(
            ask(&config, 40001).is_some(),
            "the node asks its name again"
        );
        let site = Ipv4Addr::new(203, 0, 113, 31);
        let answer = crate::net::dns_pins::tests::dns_response("cache.example.", &[site]);
        let answered = config.record_answer(
            SocketAddrV4::new(resolver, 53),
            node.octets(),
            40001,
            &answer,
            instant(2),
        );
        assert_eq!(
            answered.len(),
            1,
            "the node's table takes the answer by the name's wire form"
        );
        let syn = crate::net::dns_pins::tests::tcp_frame(node, 50000, site, 443, TCP_SYN);
        let decided = config
            .decide_egress(&syn, None, instant(3))
            .expect("no lock is poisoned")
            .expect("a frame to no alias needs no exposure list");
        assert!(
            matches!(
                decided.outcome,
                Some(Outcome::Node(NodeJudged::Pinned(egress)))
                    if egress != netcore::pins::Egress::Refused
            ),
            "the answer's address admits the node's frame at TCP 443: {:?}",
            decided.outcome
        );
    }

    #[test]
    fn a_question_meeting_a_poisoned_table_is_not_recorded() {
        let row = at(9);
        let mut config = KernelConfig::new(subnet()).unwrap();
        row_with_records(&mut config, row, 0);
        let resolver = subnet().dns_server().octets();
        let then = netcore::time::Instant { ms: 1 };
        let ask = |config: &KernelConfig| {
            config.record_question(
                row.octets(),
                false,
                resolver,
                "example.org",
                0x0b01,
                40001,
                then,
            )
        };
        assert!(ask(&config).is_some(), "the question is asked");
        poison(&config.row_tables[&u32::from(row)].tables);
        assert!(ask(&config).is_none(), "the question is not asked");
        assert!(config.row_tables[&u32::from(row)].tables.is_poisoned());
    }

    #[test]
    fn an_unchanged_baseline_adopted_after_a_rebuild_keeps_the_nodes_dns_table() {
        let mut config = KernelConfig::new(subnet()).unwrap();
        let names = || strings(&["example.com"]);
        config.adopt_baseline(true, ["example.com", "192.0.2.0/24"], names(), &[]);
        let then = netcore::time::Instant { ms: 1 };
        let later = netcore::time::Instant { ms: 2 };
        let _asked = config
            .node_tables
            .tables
            .lock()
            .unwrap()
            .pins
            .ask(0, 0x522a, 40000, then);
        let live = |config: &KernelConfig| {
            config
                .node_tables
                .tables
                .lock()
                .unwrap()
                .pins
                .asked_live(0, 0x522a, 40000, later)
        };
        config.rebuild(
            std::iter::empty::<(Ipv4Addr, RowShape<'static>)>(),
            Diverged::missing("test", at(9)),
        );
        config.adopt_baseline(true, ["example.com", "192.0.2.0/24"], names(), &[]);
        assert!(
            live(&config),
            "the unchanged baseline keeps the node's DNS table"
        );

        poison(&config.node_tables.tables);
        config.adopt_baseline(true, ["example.com", "192.0.2.0/24"], names(), &[]);
        assert!(!config.node_tables.tables.is_poisoned());
        assert!(!live(&config), "the node's tables are empty");
    }

    #[test]
    fn the_kernels_dns_writes_take_only_the_resolvers_exchanges() {
        let row = at(9);
        let naming = EgressPolicy {
            allow_subnets: Some(strings(&["0.0.0.0/0"])),
            allow_dns_hosts: Some(strings(&["example.org"])),
            allow_protocols: None,
            deny_subnets: None,
        };
        let mut config = KernelConfig::new(subnet()).unwrap();
        config.note_policy(row, Some(&naming));
        config
            .register_row(
                row,
                &RowFacts {
                    name: "probe",
                    policy: Some(&naming),
                    laned: false,
                    task_row: false,
                    generation: 0,
                },
            )
            .unwrap();
        let resolver = subnet().dns_server();
        let elsewhere = Ipv4Addr::new(8, 8, 8, 8);
        let then = netcore::time::Instant { ms: 1 };
        let ask = |config: &KernelConfig, to: Ipv4Addr, txid: u16| {
            config.record_question(
                row.octets(),
                false,
                to.octets(),
                "example.org",
                txid,
                40000,
                then,
            )
        };
        assert!(
            ask(&config, elsewhere, 1).is_none(),
            "a question to another host's port 53 is not asked"
        );
        assert!(
            ask(&config, resolver, 0x522a).is_some(),
            "a question to the resolver is asked"
        );
        let answer = crate::net::dns_pins::tests::dns_response(
            "example.org.",
            &[Ipv4Addr::new(203, 0, 113, 30)],
        );
        let at = netcore::time::Instant { ms: 2 };
        let offer = |config: &KernelConfig, from: SocketAddrV4| {
            config.record_answer(from, row.octets(), 40000, &answer, at)
        };
        assert!(
            offer(&config, SocketAddrV4::new(elsewhere, 53)).is_empty(),
            "a datagram from another address's port 53 is not offered"
        );
        assert!(
            offer(&config, SocketAddrV4::new(resolver, 5353)).is_empty(),
            "a datagram from the resolver's address at another port is not offered"
        );
        let from = SocketAddrV4::new(resolver, 53);
        let mut oversized = answer.clone();
        oversized.resize(crate::net::dns_pins::MAX_DATAGRAM + 1, 0);
        let said = config.record_answer_said(from, row.octets(), 40000, &oversized, at);
        assert!(
            said.taken.is_empty() && said.unread.is_none(),
            "an answer past the size bound is offered to no table"
        );
        let mut unasked = answer.clone();
        unasked[2] &= 0x7f;
        let said = config.record_answer_said(from, row.octets(), 40000, &unasked, at);
        assert_eq!(
            said.unread,
            Some(dnsa::Unread::NotAResponse),
            "an answer the reader does not read says why"
        );
        assert!(said.taken.is_empty(), "and is offered to no table");
        assert_eq!(
            offer(&config, from).len(),
            1,
            "the resolver's answer is offered"
        );
    }

    #[test]
    fn a_cohorts_answer_leaves_the_nodes_dns_table_as_it_was() {
        let mut config = KernelConfig::new(subnet()).unwrap();
        let naming = EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(strings(&["example.org"])),
            allow_protocols: None,
            deny_subnets: None,
        };
        config.keep_member(
            SessionId::from_bytes([0x71; 16]),
            &MemberFacts {
                policy: Some(&naming),
                laned: false,
            },
            Some(1),
        );
        config.adopt_baseline(true, std::iter::empty(), strings(&["cache.example"]), &[]);
        let node = Ipv4Addr::from(config.config.sources.plan().node()).octets();
        let resolver = subnet().dns_server().octets();
        let then = netcore::time::Instant { ms: 1 };
        assert!(
            config
                .record_question(node, false, resolver, "cache.example", 7, 40000, then)
                .is_some(),
            "the node asks its own name"
        );
        assert!(
            config
                .record_question(node, true, resolver, "example.org", 0x522a, 40001, then)
                .is_some(),
            "the cohort asks its member's name"
        );
        let answered_at = Ipv4Addr::new(203, 0, 113, 30);
        let answer = crate::net::dns_pins::tests::dns_response("example.org.", &[answered_at]);
        let answered = config.record_answer(
            SocketAddrV4::new(subnet().dns_server(), 53),
            node,
            40001,
            &answer,
            netcore::time::Instant { ms: 2 },
        );
        assert_eq!(answered.len(), 1, "only the cohort's list holds the name");
        let later = netcore::time::Instant { ms: 3 };
        let admitted = u32::from(answered_at);
        {
            let tables = config.node_tables.tables.lock().unwrap();
            assert!(
                tables.pins.asked_live(0, 7, 40000, later),
                "the node's question is still there"
            );
            assert!(
                !tables.pins.admitted_live(admitted, later),
                "the node took no admission"
            );
        }
        let cohort = config.cohort_pins.tables.lock().unwrap();
        assert!(
            cohort.admitted_live(admitted, later),
            "the cohort holds the admission"
        );
    }

    #[test]
    fn the_cohorts_answer_is_checked_against_the_cohorts_rules() {
        let private = Ipv4Addr::new(10, 1, 2, 3);
        let answered_under = |allow: &[&str], baseline_blocks: &[&str]| {
            let mut config = KernelConfig::new(subnet()).unwrap();
            let naming = EgressPolicy {
                allow_subnets: Some(strings(allow)),
                allow_dns_hosts: Some(strings(&["example.org"])),
                allow_protocols: None,
                deny_subnets: None,
            };
            config.keep_member(
                SessionId::from_bytes([0x73; 16]),
                &MemberFacts {
                    policy: Some(&naming),
                    laned: false,
                },
                Some(1),
            );
            config.adopt_baseline(true, baseline_blocks.iter().copied(), Vec::new(), &[]);
            let node = Ipv4Addr::from(config.config.sources.plan().node()).octets();
            let resolver = subnet().dns_server();
            let asked = config.record_question(
                node,
                true,
                resolver.octets(),
                "example.org",
                0x522a,
                40001,
                netcore::time::Instant { ms: 1 },
            );
            assert!(asked.is_some(), "the cohort asks its member's name");
            let datagram = crate::net::dns_pins::tests::dns_response("example.org.", &[private]);
            let answered = config.record_answer(
                SocketAddrV4::new(resolver, 53),
                node,
                40001,
                &datagram,
                netcore::time::Instant { ms: 2 },
            );
            // A cohort's frame is decided by its members' rules alone, so the table is read
            // directly.
            let pinned = config
                .cohort_pins
                .tables
                .lock()
                .unwrap()
                .admitted_live(u32::from(private), netcore::time::Instant { ms: 3 });
            (answered, pinned)
        };

        let (answered, pinned) = answered_under(&["10.1.0.0/16"], &[]);
        assert!(
            matches!(
                answered.as_slice(),
                [Answer::Fates(fates, _)] if matches!(fates.as_slice(), [answer::Fate::Held { .. }])
            ),
            "a private address the cohort's rules allow is held for the cohort"
        );
        assert!(pinned, "the cohort's DNS table admits it");

        let (answered, pinned) = answered_under(&[], &["10.1.0.0/16"]);
        assert!(
            matches!(
                answered.as_slice(),
                [Answer::Fates(fates, _)]
                    if matches!(
                        fates.as_slice(),
                        [answer::Fate::Refused(rebind::Rebind::Infrastructure)]
                    )
            ),
            "a private address no member allows is refused, though the node's baseline allows it"
        );
        assert!(!pinned, "the cohort's DNS table does not admit it");
    }

    #[test]
    fn a_question_from_the_node_is_recorded_only_in_the_table_its_mark_names() {
        let mut config = KernelConfig::new(subnet()).unwrap();
        let naming = EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(strings(&["shared.example"])),
            allow_protocols: None,
            deny_subnets: None,
        };
        config.keep_member(
            SessionId::from_bytes([0x72; 16]),
            &MemberFacts {
                policy: Some(&naming),
                laned: false,
            },
            Some(1),
        );
        config.adopt_baseline(
            true,
            std::iter::empty(),
            strings(&["shared.example", "cache.example"]),
            &[],
        );
        let node = Ipv4Addr::from(config.config.sources.plan().node()).octets();
        let resolver = subnet().dns_server().octets();
        let then = netcore::time::Instant { ms: 1 };
        let later = netcore::time::Instant { ms: 2 };
        let node_number = |name: &str| {
            config
                .node_tables
                .number_of(name)
                .expect("the baseline declares the name")
        };
        let cohort_number = config
            .cohort_pins
            .number_of("shared.example")
            .expect("the member declares the name");
        assert!(
            config.cohort_pins.number_of("cache.example").is_none(),
            "no member declares the baseline's other name"
        );
        let in_node = |name: &str, txid: u16, port: u16| {
            config.node_tables.tables.lock().unwrap().pins.asked_live(
                node_number(name),
                txid,
                port,
                later,
            )
        };
        let in_cohort = |txid: u16, port: u16| {
            config
                .cohort_pins
                .tables
                .lock()
                .unwrap()
                .asked_live(cohort_number, txid, port, later)
        };

        assert!(
            config
                .record_question(node, true, resolver, "shared.example", 0x0a01, 40001, then)
                .is_some(),
            "the marked question is asked"
        );
        assert!(
            in_cohort(0x0a01, 40001),
            "a marked question for a name both declare is in the cohort's table"
        );
        assert!(
            !in_node("shared.example", 0x0a01, 40001),
            "and not in the node's"
        );

        assert!(
            config
                .record_question(node, false, resolver, "shared.example", 0x0a02, 40002, then)
                .is_some(),
            "the unmarked question is asked"
        );
        assert!(
            in_node("shared.example", 0x0a02, 40002),
            "the same name asked unmarked is in the node's table"
        );
        assert!(!in_cohort(0x0a02, 40002), "and not in the cohort's");

        assert!(
            config
                .record_question(node, true, resolver, "cache.example", 0x0a03, 40003, then)
                .is_none(),
            "a marked question for a name no member declares is not asked"
        );
        assert!(
            !in_node("cache.example", 0x0a03, 40003) && !in_cohort(0x0a03, 40003),
            "a baseline name no member declares, asked under the mark, is recorded nowhere"
        );
    }

    #[test]
    fn after_a_rebuild_the_nodes_answer_is_said_with_the_pin_line() {
        let mut config = KernelConfig::new(subnet()).unwrap();
        config.adopt_baseline(
            true,
            ["cache.example", "203.0.113.0/24"],
            strings(&["cache.example"]),
            &[],
        );
        config.set_node_labels([("cache.example".to_string(), "fetch".to_string())]);
        config.rebuild(
            std::iter::empty::<(Ipv4Addr, RowShape<'static>)>(),
            Diverged::missing("test", at(9)),
        );
        let node = Ipv4Addr::from(config.config.sources.plan().node()).octets();
        let asked = config.record_question(
            node,
            false,
            subnet().dns_server().octets(),
            "cache.example",
            0x522a,
            40000,
            netcore::time::Instant { ms: 1 },
        );
        assert!(asked.is_some(), "the node asks its own name");
        let answer = crate::net::dns_pins::tests::dns_response(
            "cache.example.",
            &[Ipv4Addr::new(203, 0, 113, 31)],
        );
        let said = config.record_answer_said(
            SocketAddrV4::new(subnet().dns_server(), 53),
            node,
            40000,
            &answer,
            netcore::time::Instant { ms: 2 },
        );
        assert_eq!(said.taken.len(), 1, "the node's table takes the answer");
        assert_eq!(
            said.taken[0].entry.as_deref(),
            Some("fetch"),
            "the answer names the baseline's entry, as the pin line says it"
        );
    }

    #[test]
    fn an_unchanged_baseline_keeps_the_nodes_dns_table() {
        const BLOCKS: &[&str] = &["203.0.113.0/24", "198.51.100.0/24"];
        let adopt = |config: &mut KernelConfig, in_force: bool, names: &[&str], blocks: &[&str]| {
            let endpoints = names.iter().chain(blocks).copied();
            config.adopt_baseline(in_force, endpoints, strings(names), &[]);
        };
        let pin = |config: &KernelConfig| {
            let node = Ipv4Addr::from(config.config.sources.plan().node()).octets();
            let asked = config.record_question(
                node,
                false,
                subnet().dns_server().octets(),
                "cache.example",
                0x522a,
                40000,
                netcore::time::Instant { ms: 1 },
            );
            assert!(asked.is_some(), "the node asks its own name");
            let answer = crate::net::dns_pins::tests::dns_response(
                "cache.example.",
                &[Ipv4Addr::new(203, 0, 113, 31)],
            );
            let answered = config.record_answer(
                SocketAddrV4::new(subnet().dns_server(), 53),
                node,
                40000,
                &answer,
                netcore::time::Instant { ms: 2 },
            );
            assert_eq!(answered.len(), 1, "the node's table takes the answer");
        };
        let pinned = |config: &KernelConfig| {
            config
                .node_tables
                .tables
                .lock()
                .unwrap()
                .pins
                .admitted_live(
                    u32::from(Ipv4Addr::new(203, 0, 113, 31)),
                    netcore::time::Instant { ms: 3 },
                )
        };
        let mut config = KernelConfig::new(subnet()).unwrap();
        adopt(&mut config, true, &["cache.example"], BLOCKS);
        pin(&config);
        assert!(pinned(&config), "the node holds its pin");
        adopt(&mut config, true, &["cache.example"], BLOCKS);
        assert!(pinned(&config), "the same baseline again keeps the pin");
        adopt(
            &mut config,
            true,
            &["cache.example", "mirror.example"],
            BLOCKS,
        );
        assert!(
            !pinned(&config),
            "a changed list of names empties the table"
        );

        let mut config = KernelConfig::new(subnet()).unwrap();
        adopt(&mut config, true, &["cache.example"], BLOCKS);
        pin(&config);
        assert!(pinned(&config), "the node holds its pin");
        adopt(&mut config, false, &["cache.example"], BLOCKS);
        assert!(
            !pinned(&config),
            "a changed in-force flag empties the table"
        );

        let mut config = KernelConfig::new(subnet()).unwrap();
        adopt(&mut config, true, &["cache.example"], BLOCKS);
        pin(&config);
        assert!(pinned(&config), "the node holds its pin");
        adopt(&mut config, true, &["cache.example"], &BLOCKS[1..]);
        assert!(
            !pinned(&config),
            "the same names with a block removed empty the table"
        );
    }

    #[test]
    fn the_alias_state_holds_every_port_of_the_products_listeners() {
        let alias = alias_state(&[8080], &[(443, 445)], &[HostExposure::tcp(5432)]);
        assert_eq!(alias.node_ports, vec![PortRange { lo: 443, hi: 445 }]);
        let held = |proto, port| Holder { proto, port };
        assert_eq!(
            alias.held,
            vec![
                held(None, 8080),
                held(None, DEFAULT_ANSWERER_PORT),
                held(None, switch::bep_host::PROXY_PORT),
                held(Some(IPPROTO_TCP), 443),
                held(Some(IPPROTO_TCP), 444),
                held(Some(IPPROTO_TCP), 445),
            ]
        );
        assert_eq!(
            alias.exposures,
            vec![Exposure {
                proto: IPPROTO_TCP,
                port: 5432,
            }]
        );
        let closed = alias_state(&[], &[], &[]);
        assert!(closed.node_ports.is_empty());
        assert_eq!(closed.held.len(), 2);
        assert!(closed.exposures.is_empty());
    }

    #[test]
    fn a_new_configuration_holds_minimals_own_listener_ports_at_the_alias() {
        let fresh = KernelConfig::new(subnet()).expect("the subnet makes a plan");
        let held = |port| Holder { proto: None, port };
        let proxy = switch::bep_host::PROXY_PORT;
        assert_eq!(
            fresh.config().alias.held,
            vec![held(DEFAULT_ANSWERER_PORT), held(proxy)]
        );
        assert!(fresh.config().alias.exposures.is_empty());

        let row = at(9);
        let registry = BoxRegistry::new(subnet());
        registry.register(BoxRegistration::new("probe", row, Ipv4Addr::LOCALHOST));
        registry.table().push_exposures(&Arc::from(vec![
            HostExposure::tcp(proxy),
            HostExposure::tcp(8080),
        ]));
        let alias_arm = |port: u16| {
            let probe = probe(
                "a SYN to the alias",
                subnet().host_alias().octets(),
                TCP,
                port,
            );
            match registry
                .kernel_for_tests()
                .config()
                .egress_first(&frame_of(row, &probe), APEX)
            {
                First::Frame { arm, .. } => arm,
                other => panic!("a whole frame: {other:?}"),
            }
        };
        let closed = netcore::split::Arm::Row(0, netcore::row::RowArm::AliasClosed);
        assert_eq!(alias_arm(proxy), closed, "the proxy's port is held");
        assert_ne!(alias_arm(8080), closed, "another exposed port is open");
    }

    #[test]
    fn the_zone_apex_on_the_wire_is_the_box_zones() {
        let mut wire = Vec::new();
        for label in boxes::core::zone_answer::ZONE_APEX.split('.') {
            wire.push(u8::try_from(label.len()).unwrap());
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        assert_eq!(ZONE_APEX_WIRE, wire.as_slice());
    }

    #[test]
    fn a_protocol_is_read_by_its_wire_number() {
        assert_eq!(wire_number(IpProto::Tcp), Some(6));
        assert_eq!(wire_number(IpProto::Udp), Some(17));
        assert_eq!(wire_number(IpProto::Icmp), Some(1));
    }

    /// The zone's name on the wire, as the kernel reads a query against it.
    const APEX: &[u8] = b"\x03min\x08internal\x00";

    const TCP: u8 = 6;
    const UDP: u8 = 17;

    /// What a side says of a frame: `None` admits, `Some` drops under the
    /// rule named.
    type Said = Option<&'static str>;

    const ADMIT: Said = None;
    const CONTROL: Said = Some("egress-switch-control-surface");
    const INFRA: Said = Some("egress-infrastructure-destination");
    const ALIAS: Said = Some("host-alias");
    const LANE: Said = Some("egress-uncredentialed-proxy-destination");
    const PROTO: Said = Some("egress-undeclared-protocol");
    const DENIED: Said = Some("egress-denied-subnet");
    const UNDECLARED: Said = Some("egress-undeclared-subnet");
    const DENY_ALL_DNS: Said = Some("egress-deny-all-dns-query");
    const TRUNCATED: Said = Some("egress-truncated-ipv4");

    /// A destination outside every list and every block, under the policies
    /// none, default, deny-all, mixed and allow-all.
    const PUBLIC: [Said; 5] = [ADMIT, ADMIT, PROTO, UNDECLARED, ADMIT];
    /// A private address no list covers.
    const UNCOVERED_PRIVATE: [Said; 5] = [ADMIT, ADMIT, INFRA, INFRA, ADMIT];
    /// A query to the resolver that only a row naming nothing is refused.
    const NARROWED: [Said; 5] = [ADMIT, ADMIT, DENY_ALL_DNS, ADMIT, ADMIT];

    /// The DNS header of a standard query with one question.
    const QUERY_HEADER: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00";
    /// `web.min.internal`, a name below the zone's apex.
    const ZONE_NAME: &[u8] = b"\x03web\x03min\x08internal\x00";
    /// `example.org`, a name outside the zone.
    const OUTSIDE_NAME: &[u8] = b"\x07example\x03org\x00";
    const A_IN: [u8; 4] = [0, 1, 0, 1];
    const AAAA_IN: [u8; 4] = [0, 28, 0, 1];
    const HTTPS_IN: [u8; 4] = [0, 65, 0, 1];

    fn query(name: &[u8], kind: [u8; 4]) -> Vec<u8> {
        [QUERY_HEADER, name, kind.as_slice()].concat()
    }

    /// A standard query whose header counts `questions` questions and
    /// `additional` additional records, with no answer or authority record,
    /// followed by `body` as written.
    fn counted(questions: u16, additional: u16, body: &[u8]) -> Vec<u8> {
        let mut payload = vec![0x12, 0x34, 0x01, 0x00];
        payload.extend_from_slice(&questions.to_be_bytes());
        payload.extend_from_slice(&[0, 0, 0, 0]);
        payload.extend_from_slice(&additional.to_be_bytes());
        payload.extend_from_slice(body);
        payload
    }

    struct Probe {
        what: &'static str,
        dst: [u8; 4],
        proto: u8,
        port: u16,
        payload: Vec<u8>,
        total_length_zero: bool,
    }

    fn probe(what: &'static str, dst: [u8; 4], proto: u8, port: u16) -> Probe {
        Probe {
            what,
            dst,
            proto,
            port,
            payload: Vec::new(),
            total_length_zero: false,
        }
    }

    fn to_resolver(what: &'static str, payload: Vec<u8>) -> Probe {
        Probe {
            payload,
            ..probe(what, [100, 64, 7, 1], UDP, 53)
        }
    }

    /// Per frame, what the gate and the kernel say under the policies none, default (every list
    /// absent), deny-all, mixed (10/8 and 198.51.100/24 allowed, 10.1/16 denied inside it, TCP and
    /// UDP only) and the written-out allow-all with its IPv6 half, in that order. The row is at
    /// 100.64.7.9 on 100.64.7.0/24: gateway .1, proxy .252, node .253, alias .254. The host exposes
    /// TCP 8080 at the alias.
    fn nc7_table() -> Vec<(Probe, [Said; 5])> {
        let gateway = [100, 64, 7, 1];
        let proxy = [100, 64, 7, 252];
        vec![
            (
                to_resolver("an A query inside the zone", query(ZONE_NAME, A_IN)),
                [ADMIT; 5],
            ),
            (
                to_resolver("an A query outside the zone", query(OUTSIDE_NAME, A_IN)),
                NARROWED,
            ),
            (
                to_resolver("an A query for the apex", query(APEX, A_IN)),
                NARROWED,
            ),
            (
                to_resolver("three bytes to the resolver", vec![0x12, 0x34, 0x01]),
                NARROWED,
            ),
            (
                probe("the gateway, TCP 53", gateway, TCP, 53),
                [ADMIT, ADMIT, PROTO, UNDECLARED, ADMIT],
            ),
            (
                probe("the gateway, TCP 443", gateway, TCP, 443),
                [CONTROL; 5],
            ),
            (
                probe("the proxy's listener, TCP 8118", proxy, TCP, 8118),
                [LANE; 5],
            ),
            (probe("the proxy, TCP 3128", proxy, TCP, 3128), [LANE; 5]),
            (
                probe(
                    "the alias, TCP 5432, no exposure",
                    [100, 64, 7, 254],
                    TCP,
                    5432,
                ),
                [ALIAS; 5],
            ),
            // Open only to a row that names the host. An allow list that is absent or covers every
            // address names it. The deny-all and mixed rows do not, so the alias stays closed to
            // them.
            (
                probe(
                    "the alias, TCP 8080, an exposure",
                    [100, 64, 7, 254],
                    TCP,
                    8080,
                ),
                [ADMIT, ADMIT, ALIAS, ALIAS, ADMIT],
            ),
            (
                probe("link-local", [169, 254, 169, 254], TCP, 80),
                [INFRA; 5],
            ),
            (
                probe("below link-local", [169, 253, 255, 255], TCP, 443),
                PUBLIC,
            ),
            (
                probe("above link-local", [169, 255, 0, 0], TCP, 443),
                PUBLIC,
            ),
            (probe("loopback", [127, 0, 0, 1], TCP, 443), [INFRA; 5]),
            (
                probe("below loopback", [126, 255, 255, 255], TCP, 443),
                PUBLIC,
            ),
            (probe("above loopback", [128, 0, 0, 0], TCP, 443), PUBLIC),
            (
                probe(
                    "the plane, inside the row's block",
                    [100, 64, 7, 50],
                    TCP,
                    443,
                ),
                PUBLIC,
            ),
            (
                probe(
                    "the plane, outside the row's block",
                    [100, 64, 8, 1],
                    TCP,
                    443,
                ),
                [INFRA; 5],
            ),
            (
                probe("below the plane", [100, 63, 255, 255], TCP, 443),
                PUBLIC,
            ),
            (probe("above the plane", [100, 128, 0, 0], TCP, 443), PUBLIC),
            (
                probe("10/8, allowed", [10, 2, 3, 4], TCP, 443),
                [ADMIT, ADMIT, INFRA, ADMIT, ADMIT],
            ),
            (
                probe("10/8, denied inside the allow", [10, 1, 2, 3], TCP, 443),
                [ADMIT, ADMIT, INFRA, DENIED, ADMIT],
            ),
            (probe("below 10/8", [9, 255, 255, 255], TCP, 443), PUBLIC),
            (probe("above 10/8", [11, 0, 0, 0], TCP, 443), PUBLIC),
            (
                probe("172.16/12", [172, 16, 0, 1], TCP, 443),
                UNCOVERED_PRIVATE,
            ),
            (
                probe("below 172.16/12", [172, 15, 255, 255], TCP, 443),
                PUBLIC,
            ),
            (probe("above 172.16/12", [172, 32, 0, 0], TCP, 443), PUBLIC),
            (
                probe("192.168/16", [192, 168, 1, 1], TCP, 443),
                UNCOVERED_PRIVATE,
            ),
            (
                probe("below 192.168/16", [192, 167, 255, 255], TCP, 443),
                PUBLIC,
            ),
            (
                probe("above 192.168/16", [192, 169, 0, 0], TCP, 443),
                PUBLIC,
            ),
            (
                probe("public, in the mixed allow", [198, 51, 100, 7], TCP, 443),
                [ADMIT, ADMIT, PROTO, ADMIT, ADMIT],
            ),
            (
                probe("public, in no list", [203, 0, 113, 7], TCP, 443),
                PUBLIC,
            ),
            (probe("multicast", [224, 0, 0, 251], UDP, 5353), PUBLIC),
            (
                probe("the limited broadcast", [255, 255, 255, 255], UDP, 67),
                PUBLIC,
            ),
            (probe("this host", [0, 0, 0, 1], TCP, 443), PUBLIC),
        ]
    }

    /// The deny-all section with its DNS-host list absent rather than empty.
    fn subnets_empty_names_absent() -> EgressPolicy {
        EgressPolicy {
            allow_dns_hosts: None,
            ..EgressPolicy::deny_all()
        }
    }

    /// Frames on which the kernel and the relay's answer differ, as (kind, policy, frame, relay's
    /// answer, kernel's answer). The relay's answer is a fixed record of the gate called whole,
    /// then its deny-all DNS check.
    fn nc7_differences() -> Vec<(&'static str, Option<EgressPolicy>, Probe, Said, Said)> {
        vec![
            (
                "a zone question from a row that names nothing",
                Some(EgressPolicy::deny_all()),
                to_resolver("an AAAA query inside the zone", query(ZONE_NAME, AAAA_IN)),
                DENY_ALL_DNS,
                ADMIT,
            ),
            (
                "a zone question from a row that names nothing",
                Some(EgressPolicy::deny_all()),
                to_resolver("an HTTPS query inside the zone", query(ZONE_NAME, HTTPS_IN)),
                DENY_ALL_DNS,
                ADMIT,
            ),
            // The relay's summary does not read the total length, so it admits the query by the
            // resolver's carve-out and skips the deny-all check. The kernel's reader says the bytes
            // are no frame. Ordinary traffic does not reach this.
            (
                "an IPv4 total length of 0",
                Some(EgressPolicy::deny_all()),
                Probe {
                    total_length_zero: true,
                    ..to_resolver(
                        "an A query inside the zone, total length 0",
                        query(ZONE_NAME, A_IN),
                    )
                },
                ADMIT,
                TRUNCATED,
            ),
            (
                "a row with no subnet and no DNS-host list",
                Some(subnets_empty_names_absent()),
                to_resolver("an A query outside the zone", query(OUTSIDE_NAME, A_IN)),
                ADMIT,
                DENY_ALL_DNS,
            ),
            // The kernel reads a question's class and admits only IN; the
            // relay reads only the type and the name.
            (
                "a question in a form the kernel reads strictly",
                Some(EgressPolicy::deny_all()),
                to_resolver(
                    "an A query inside the zone, class CH",
                    query(ZONE_NAME, [0, 1, 0, 3]),
                ),
                ADMIT,
                DENY_ALL_DNS,
            ),
            // The second question's name is a pointer (0xC0 0x0C) to the first. The relay follows
            // the pointer. The kernel refuses any pointer.
            (
                "a question in a form the kernel reads strictly",
                Some(EgressPolicy::deny_all()),
                to_resolver(
                    "a second question named by a pointer to the first",
                    counted(
                        2,
                        0,
                        &[
                            ZONE_NAME,
                            A_IN.as_slice(),
                            b"\xc0\x0c".as_slice(),
                            A_IN.as_slice(),
                        ]
                        .concat(),
                    ),
                ),
                ADMIT,
                DENY_ALL_DNS,
            ),
            // The header counts one additional record and none follows the
            // question: the relay cannot parse the message, and the kernel
            // reads nothing after the questions.
            (
                "a question in a form the kernel reads strictly",
                Some(EgressPolicy::deny_all()),
                to_resolver(
                    "an A query inside the zone, an additional record counted and absent",
                    counted(1, 1, &[ZONE_NAME, A_IN.as_slice()].concat()),
                ),
                DENY_ALL_DNS,
                ADMIT,
            ),
            (
                "a question in a form the kernel reads strictly",
                Some(EgressPolicy::deny_all()),
                to_resolver(
                    "an A query inside the zone, an OPT record cut short",
                    counted(
                        1,
                        1,
                        &[ZONE_NAME, A_IN.as_slice(), b"\x00\x00\x29".as_slice()].concat(),
                    ),
                ),
                DENY_ALL_DNS,
                ADMIT,
            ),
        ]
    }

    /// An OPT record: root name, type 41, a UDP size of 1232 as the class, TTL 0, and one option of
    /// code 65001 with four bytes of data.
    const OPT_RECORD: &[u8] = &[
        0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0xfd, 0xe9, 0x00, 0x04,
        0xde, 0xad, 0xbe, 0xef,
    ];

    fn nc7_row12_agreeing() -> Vec<(&'static str, Option<EgressPolicy>, Probe, Said)> {
        vec![
            // A length byte of 0x40 is above 63, which neither side reads as a label.
            (
                "a question in a form the kernel reads strictly",
                Some(EgressPolicy::deny_all()),
                to_resolver(
                    "an A query whose first label's length byte is 0x40",
                    counted(
                        1,
                        0,
                        &[
                            b"\x40".as_slice(),
                            [b'a'; 64].as_slice(),
                            APEX,
                            A_IN.as_slice(),
                        ]
                        .concat(),
                    ),
                ),
                DENY_ALL_DNS,
            ),
            (
                "a question in a form the kernel reads strictly",
                Some(EgressPolicy::deny_all()),
                to_resolver(
                    "an A query inside the zone, two questions counted and one present",
                    counted(2, 0, &[ZONE_NAME, A_IN.as_slice()].concat()),
                ),
                DENY_ALL_DNS,
            ),
            (
                "a question in a form the kernel reads strictly",
                Some(EgressPolicy::deny_all()),
                to_resolver(
                    "an A query inside the zone, a well-formed OPT record",
                    counted(1, 1, &[ZONE_NAME, A_IN.as_slice(), OPT_RECORD].concat()),
                ),
                ADMIT,
            ),
        ]
    }

    fn nc7_policies() -> [(&'static str, Option<EgressPolicy>); 5] {
        [
            ("none", None),
            ("default", Some(EgressPolicy::default())),
            ("deny-all", Some(EgressPolicy::deny_all())),
            (
                "mixed",
                Some(EgressPolicy {
                    allow_subnets: Some(strings(&["10.0.0.0/8", "198.51.100.0/24"])),
                    allow_dns_hosts: None,
                    allow_protocols: Some(vec![IpProto::Tcp, IpProto::Udp]),
                    deny_subnets: Some(strings(&["10.1.0.0/16"])),
                }),
            ),
            (
                "allow-all",
                Some(EgressPolicy {
                    allow_subnets: Some(strings(&["0.0.0.0/0", "::/0"])),
                    ..EgressPolicy::default()
                }),
            ),
        ]
    }

    fn frame_of(src: Ipv4Addr, probe: &Probe) -> Vec<u8> {
        let l4 = if probe.proto == TCP { 20 } else { 8 };
        let total = if probe.total_length_zero {
            0
        } else {
            u16::try_from(20 + l4 + probe.payload.len()).unwrap()
        };
        let mut frame = vec![0x52, 0x54, 0, 0, 0, 1, 0x52, 0x54, 0, 0, 0, 2, 0x08, 0x00];
        frame.extend_from_slice(&[0x45, 0]);
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&[0, 0, 0, 0, 64, probe.proto, 0, 0]);
        frame.extend_from_slice(&src.octets());
        frame.extend_from_slice(&probe.dst);
        frame.extend_from_slice(&40000u16.to_be_bytes());
        frame.extend_from_slice(&probe.port.to_be_bytes());
        if probe.proto == TCP {
            frame.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        } else {
            let length = u16::try_from(8 + probe.payload.len()).unwrap();
            frame.extend_from_slice(&length.to_be_bytes());
            frame.extend_from_slice(&[0, 0]);
        }
        frame.extend_from_slice(&probe.payload);
        frame
    }

    /// Maps the kernel's report on a frame's bytes to the gate's rule name. `None` is an admit.
    fn kernel_rule(first: First) -> Said {
        let rule = match first {
            First::NotAFrame(why) => netcore::report::not_a_frame(why),
            First::ShortHeader => netcore::report::SHORT_HEADER_OUT,
            First::Frame { arm, .. } => match netcore::report::arm(arm, false) {
                Reported::Rule(rule) => rule,
                Reported::Internal => return Some("internal"),
            },
        };
        (rule != netcore::report::NONE).then_some(netcore::report::NAMES[usize::from(rule)])
    }

    /// The gate's and the kernel's rule for `probe` from a row registered with `policy`, and the
    /// kernel's outcome as text.
    fn both_say(policy: Option<EgressPolicy>, probe: &Probe) -> (Said, Said, String) {
        let row = at(9);
        let registry = BoxRegistry::new(subnet());
        let mut registration = BoxRegistration::new("probe", row, Ipv4Addr::LOCALHOST);
        if let Some(policy) = policy {
            registration = registration.with_egress_policy(policy);
        }
        registry.register(registration);
        // The exposure both sides decide under, given to the kernel where
        // the frame path would give it.
        registry
            .table()
            .push_exposures(&Arc::from(vec![NC7_EXPOSURE]));
        registry.assert_kernel_in_step();
        let frame = frame_of(row, probe);
        let gate = gate_decides(&registry, &frame).err();
        let first = registry
            .kernel_for_tests()
            .config()
            .egress_first(&frame, APEX);
        let outcome = match first {
            First::Frame { arm, .. } => format!("{arm:?}"),
            other => format!("{other:?}"),
        };
        (gate, kernel_rule(first), outcome)
    }

    fn action(said: Said) -> String {
        match said {
            None => "action=admit".to_string(),
            Some(rule) => format!("action=drop rule_matched=\"{rule}\""),
        }
    }

    #[test]
    fn nc7_a_rows_frame_is_decided_by_the_kernel_as_by_the_relay() {
        for (probe, wants) in nc7_table() {
            for ((policy_name, policy), want) in nc7_policies().into_iter().zip(wants) {
                let case = format!("{policy_name}, {}", probe.what);
                let (gate, kernel, _) = both_say(policy, &probe);
                assert_eq!(kernel, want, "{case}: the kernel");
                assert_eq!(gate, want, "{case}: the gate");
            }
        }
        for (row, policy, probe, relay_was, kernel_want) in nc7_differences() {
            let case = format!("{row}, {}", probe.what);
            let (gate, kernel, outcome) = both_say(policy, &probe);
            // The record of each named difference, as the run computed it:
            // `cargo nextest run --no-capture` prints it.
            println!(
                "{case}: relay before the kernel {} | kernel {outcome} {} | gate {}",
                action(relay_was),
                action(kernel),
                action(gate)
            );
            assert_eq!(kernel, kernel_want, "{case}: the kernel");
            assert_eq!(gate, kernel_want, "{case}: the gate");
            assert_ne!(relay_was, kernel_want, "{case}: a named difference");
        }
        for (row, policy, probe, both_said) in nc7_row12_agreeing() {
            let case = format!("{row}, {}", probe.what);
            let (gate, kernel, outcome) = both_say(policy, &probe);
            println!(
                "{case}: relay before the kernel {} | kernel {outcome} {} | gate {}",
                action(both_said),
                action(kernel),
                action(gate)
            );
            assert_eq!(kernel, both_said, "{case}: the kernel");
            assert_eq!(gate, both_said, "{case}: the gate");
        }
    }

    #[test]
    fn an_answer_naming_the_plans_own_block_admits_nothing() {
        // A plan outside the plane, which no shipped plan is.
        let outside = SwitchSubnet::new(Ipv4Addr::new(203, 0, 113, 0), 24).unwrap();
        let mut config = KernelConfig::new(outside).unwrap();
        config.adopt_baseline(true, std::iter::empty(), strings(&["cache.example"]), &[]);
        let node = Ipv4Addr::from(config.config.sources.plan().node()).octets();
        let asked = config.record_question(
            node,
            false,
            outside.dns_server().octets(),
            "cache.example",
            0x522a,
            40000,
            netcore::time::Instant { ms: 1 },
        );
        assert!(asked.is_some(), "the node asks its own name");
        let in_block = Ipv4Addr::new(203, 0, 113, 200);
        let beyond = Ipv4Addr::new(198, 51, 100, 20);
        let answer =
            crate::net::dns_pins::tests::dns_response("cache.example.", &[in_block, beyond]);
        let answered = config.record_answer(
            SocketAddrV4::new(outside.dns_server(), 53),
            node,
            40000,
            &answer,
            netcore::time::Instant { ms: 2 },
        );
        assert_eq!(answered.len(), 1, "the node's table takes the answer");
        let later = netcore::time::Instant { ms: 3 };
        let tables = config.node_tables.tables.lock().unwrap();
        assert!(
            !tables.pins.admitted_live(u32::from(in_block), later),
            "an address of the plan's own block is admitted for no box"
        );
        assert!(
            tables.pins.admitted_live(u32::from(beyond), later),
            "the answer's address outside the block is admitted"
        );
    }

    #[test]
    fn an_admission_past_its_window_and_a_question_past_its_expiry_admit_nothing() {
        let window = ms(DNS_ADMISSION_WINDOW);
        let expiry = ms(DNS_QUERY_EXPIRY);
        let at = |ms| netcore::time::Instant { ms };
        let mut config = KernelConfig::new(subnet()).unwrap();
        config.adopt_baseline(true, std::iter::empty(), strings(&["cache.example"]), &[]);
        let node = Ipv4Addr::from(config.config.sources.plan().node()).octets();
        let resolver = subnet().dns_server();
        let live = |config: &KernelConfig, addr: Ipv4Addr, now| {
            config
                .node_tables
                .tables
                .lock()
                .unwrap()
                .pins
                .admitted_live(u32::from(addr), at(now))
        };

        let site = Ipv4Addr::new(203, 0, 113, 31);
        let asked = config.record_question(
            node,
            false,
            resolver.octets(),
            "cache.example",
            0x522a,
            40000,
            at(1),
        );
        assert!(asked.is_some(), "the node asks its own name");
        let answer = crate::net::dns_pins::tests::dns_response("cache.example.", &[site]);
        let answered =
            config.record_answer(SocketAddrV4::new(resolver, 53), node, 40000, &answer, at(2));
        assert!(
            matches!(answered.as_slice(), [Answer::Fates(..)]),
            "the answer is taken"
        );
        assert!(
            live(&config, site, 2 + window - 1),
            "the admission holds within its window"
        );
        assert!(
            !live(&config, site, 2 + window + 1),
            "an admission past its window admits nothing"
        );

        let later = 2 + window + expiry;
        let other = Ipv4Addr::new(203, 0, 113, 32);
        let asked = config.record_question(
            node,
            false,
            resolver.octets(),
            "cache.example",
            0x522a,
            40001,
            at(later),
        );
        assert!(asked.is_some(), "the node asks again");
        let answer = crate::net::dns_pins::tests::dns_response("cache.example.", &[other]);
        let answered = config.record_answer(
            SocketAddrV4::new(resolver, 53),
            node,
            40001,
            &answer,
            at(later + expiry + 1),
        );
        assert!(
            matches!(answered.as_slice(), [Answer::NoQuestion]),
            "a question past its expiry takes no answer"
        );
        assert!(
            !live(&config, other, later + expiry + 1),
            "and its answer admits nothing"
        );
    }

    #[test]
    fn the_decision_that_admits_on_a_window_records_the_flow_in_the_same_call() {
        use boxes::core::egress::{TCP_ACK, TCP_SYN};
        use netcore::judge::Judged;
        use netcore::pins::Egress;
        let row = at(9);
        let naming = EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(strings(&["example.org"])),
            allow_protocols: None,
            deny_subnets: None,
        };
        let mut config = KernelConfig::new(subnet()).unwrap();
        config.note_policy(row, Some(&naming));
        config
            .register_row(
                row,
                &RowFacts {
                    name: "probe",
                    policy: Some(&naming),
                    laned: false,
                    task_row: false,
                    generation: 0,
                },
            )
            .unwrap();
        let instant = |ms| netcore::time::Instant { ms };
        let resolver = subnet().dns_server();
        let asked = config.record_question(
            row.octets(),
            false,
            resolver.octets(),
            "example.org",
            0x522a,
            40000,
            instant(1),
        );
        assert!(asked.is_some(), "the box asks its name");
        let site = Ipv4Addr::new(93, 184, 216, 34);
        let answer = crate::net::dns_pins::tests::dns_response("example.org.", &[site]);
        let answered = config.record_answer(
            SocketAddrV4::new(resolver, 53),
            row.octets(),
            40000,
            &answer,
            instant(2),
        );
        assert_eq!(answered.len(), 1, "the row's table takes the answer");
        let flows = |config: &KernelConfig| {
            config
                .with_tables_at(row.octets(), |t| t.pins.flow_count())
                .expect("the row has tables")
        };
        assert_eq!(flows(&config), 0, "no flow before the box's frame");
        let syn = crate::net::dns_pins::tests::tcp_frame(row, 50000, site, 443, TCP_SYN);
        let decided = config
            .decide_egress(&syn, None, instant(3))
            .expect("no lock is poisoned")
            .expect("a frame to no alias needs no exposure list");
        assert!(
            matches!(
                decided.outcome,
                Some(Outcome::Row(_, Judged::Pinned(Egress::Retained)))
            ),
            "the window admits the opening frame: {:?}",
            decided.outcome
        );
        assert_eq!(flows(&config), 1, "the same call recorded its flow");
        let ack = crate::net::dns_pins::tests::tcp_frame(row, 50000, site, 443, TCP_ACK);
        let decided = config
            .decide_egress(&ack, None, instant(4))
            .expect("no lock is poisoned")
            .expect("a frame to no alias needs no exposure list");
        assert!(
            matches!(
                decided.outcome,
                Some(Outcome::Row(_, Judged::Pinned(Egress::ByFlow)))
            ),
            "the flow's next frame is carried by its record: {:?}",
            decided.outcome
        );
    }

    fn one_naming_row(names: &[&str]) -> (KernelConfig, Ipv4Addr) {
        let row = at(9);
        let naming = EgressPolicy {
            allow_subnets: Some(Vec::new()),
            allow_dns_hosts: Some(strings(names)),
            allow_protocols: None,
            deny_subnets: None,
        };
        let mut config = KernelConfig::new(subnet()).unwrap();
        config.note_policy(row, Some(&naming));
        config
            .register_row(
                row,
                &RowFacts {
                    name: "probe",
                    policy: Some(&naming),
                    laned: false,
                    task_row: false,
                    generation: 0,
                },
            )
            .unwrap();
        (config, row)
    }

    #[test]
    fn a_failed_reply_frees_its_question_and_admits_nothing() {
        let (config, row) = one_naming_row(&["example.org"]);
        let from = SocketAddrV4::new(subnet().dns_server(), 53);
        let now = netcore::time::Instant { ms: 1 };
        let answer = crate::net::dns_pins::tests::dns_response(
            "example.org.",
            &[Ipv4Addr::new(203, 0, 113, 30)],
        );
        let mut failed = answer.clone();
        failed[3] |= 3;
        let said = config.record_answer_said(from, row.octets(), 40000, &failed, now);
        assert_eq!(said.unread, Some(dnsa::Unread::Failed));
        assert!(
            matches!(
                said.taken.as_slice(),
                [Taken {
                    answer: Answer::NoQuestion,
                    ..
                }]
            ),
            "no question was asked"
        );
        assert!(
            config
                .record_question(
                    row.octets(),
                    false,
                    subnet().dns_server().octets(),
                    "example.org",
                    0x522a,
                    40000,
                    now,
                )
                .is_some(),
            "the question is asked"
        );
        let said = config.record_answer_said(from, row.octets(), 40000, &failed, now);
        assert_eq!(said.unread, Some(dnsa::Unread::Failed));
        assert!(
            matches!(
                said.taken.as_slice(),
                [Taken {
                    answer: Answer::Fates(fates, _),
                    ..
                }] if fates.is_empty()
            ),
            "the failed reply consumes its question and offers no address"
        );
        assert!(
            matches!(
                config
                    .record_answer(from, row.octets(), 40000, &answer, now)
                    .as_slice(),
                [Answer::NoQuestion]
            ),
            "the question is gone"
        );
    }

    #[test]
    fn a_frame_toward_a_row_without_tables_is_not_recorded_and_not_delivered() {
        use boxes::core::egress::TCP_SYN;
        let (mut config, row) = one_naming_row(&[]);
        let connect = crate::net::dns_pins::tests::tcp_frame(
            Ipv4Addr::new(100, 64, 7, 20),
            40000,
            row,
            9000,
            TCP_SYN,
        );
        let now = netcore::time::Instant { ms: 1 };
        assert!(matches!(
            config.record_toward_guest_said(&connect, false, now),
            Ok(Toward {
                observed: true,
                recorded: Some(_)
            })
        ));
        // No call leaves a row without tables, so the test removes them by hand.
        config.row_tables.remove(&u32::from(row));
        assert_eq!(
            config
                .record_toward_guest_said(&connect, false, now)
                .map(|_| ()),
            Err(Unrecorded::Misrouted)
        );
        assert_eq!(config.misrouted(), 1);
    }

    #[test]
    fn a_refusal_note_past_its_window_gives_its_place_and_a_repeat_keeps_the_later_deadline() {
        use boxes::core::egress::TCP_SYN;
        let window = ms(REFUSAL_WINDOW);
        let instant = |ms| netcore::time::Instant { ms };
        let (mut config, row) = one_naming_row(&[]);
        config.shrink_notes_cap(row.octets(), 1, 1);
        let first = Ipv4Addr::new(100, 64, 7, 20);
        let second = Ipv4Addr::new(100, 64, 7, 21);
        let connect = |client: Ipv4Addr| {
            crate::net::dns_pins::tests::tcp_frame(client, 40000, row, 9000, TCP_SYN)
        };
        let noted = |config: &KernelConfig, client: Ipv4Addr, now| {
            config
                .with_tables_at(row.octets(), |t| {
                    t.notes
                        .has_live(u32::from(client), 40000, 9000, instant(now))
                })
                .expect("the row has tables")
        };
        assert!(matches!(
            config.record_toward_guest(&connect(first), false, instant(1)),
            Some(Seen::Noted(_))
        ));
        assert!(
            noted(&config, first, 2),
            "the first client's connect is noted"
        );
        let past = 1 + window + 1;
        config.record_toward_guest(&connect(second), false, instant(past));
        assert!(
            noted(&config, second, past),
            "the expired note gave its place to the other client's connect"
        );
        assert!(!noted(&config, first, past), "the expired note is gone");

        let (mut config, row) = one_naming_row(&[]);
        config.shrink_notes_cap(row.octets(), 1, 1);
        config.record_toward_guest(&connect(first), false, instant(1));
        let again = 1 + window / 2;
        config.record_toward_guest(&connect(first), false, instant(again));
        assert!(
            noted(&config, first, 1 + window + 1),
            "past the first connect's window, the repeat's later deadline holds the note"
        );
        assert!(
            !noted(&config, first, again + window + 1),
            "and ends at the repeat's deadline"
        );
    }

    #[test]
    fn an_expired_dns_flow_gives_its_place_at_an_insert() {
        use boxes::core::egress::TCP_SYN;
        use netcore::judge::Judged;
        use netcore::pins::Egress;
        let instant = |ms| netcore::time::Instant { ms };
        let (mut config, row) = one_naming_row(&["example.org"]);
        config.shrink_dns_flow_cap(row.octets(), 1);
        let resolver = subnet().dns_server();
        let site = Ipv4Addr::new(93, 184, 216, 34);
        let resolve = |config: &KernelConfig, port: u16, now: u64| {
            let asked = config.record_question(
                row.octets(),
                false,
                resolver.octets(),
                "example.org",
                0x522a,
                port,
                instant(now),
            );
            assert!(asked.is_some(), "the box asks its name");
            let answer = crate::net::dns_pins::tests::dns_response("example.org.", &[site]);
            let answered = config.record_answer(
                SocketAddrV4::new(resolver, 53),
                row.octets(),
                port,
                &answer,
                instant(now + 1),
            );
            assert_eq!(answered.len(), 1, "the row's table takes the answer");
        };
        let decide = |config: &KernelConfig, port: u16, now: u64| {
            let syn = crate::net::dns_pins::tests::tcp_frame(row, port, site, 443, TCP_SYN);
            config
                .decide_egress(&syn, None, instant(now))
                .expect("no lock is poisoned")
                .expect("a frame to no alias needs no exposure list")
                .outcome
        };
        resolve(&config, 40000, 1);
        assert!(matches!(
            decide(&config, 50000, 3),
            Some(Outcome::Row(_, Judged::Pinned(Egress::Retained)))
        ));
        let later = 3 + ms(DNS_FLOW_IDLE_CAP) + 10;
        resolve(&config, 40001, later);
        let outcome = decide(&config, 50001, later + 2);
        assert!(
            matches!(
                outcome,
                Some(Outcome::Row(_, Judged::Pinned(Egress::Retained)))
            ),
            "the expired flow gave its place: the new flow is recorded, got {outcome:?}"
        );
        assert_eq!(
            config
                .with_tables_at(row.octets(), |t| t.pins.flow_count())
                .expect("the row has tables"),
            1
        );
    }

    #[test]
    fn a_boxs_dns_table_holds_the_documented_limits() {
        use boxes::core::egress::TCP_SYN;
        use netcore::answer::Fate;
        use netcore::judge::Judged;
        use netcore::pins::Egress;
        let instant = |ms| netcore::time::Instant { ms };
        let (config, row) = one_naming_row(&["a.example", "b.example"]);
        let resolver = subnet().dns_server();
        let ask = |name: &str, port: u16| {
            config.record_question(
                row.octets(),
                false,
                resolver.octets(),
                name,
                0x522a,
                port,
                instant(1),
            )
        };

        for port in 0..10 {
            assert_eq!(ask("a.example", 30000 + port), Some(Asked::Recorded));
        }
        for port in 0..6 {
            assert_eq!(ask("b.example", 31000 + port), Some(Asked::Recorded));
        }
        assert_eq!(
            ask("b.example", 31006),
            Some(Asked::Full),
            "the 17th outstanding question is refused for the table's room"
        );

        let answer = |name: &str, port: u16, addrs: &[Ipv4Addr]| {
            let datagram = crate::net::dns_pins::tests::dns_response(name, addrs);
            let answered = config.record_answer(
                SocketAddrV4::new(resolver, 53),
                row.octets(),
                port,
                &datagram,
                instant(2),
            );
            match answered.as_slice() {
                [Answer::Fates(fates, _)] => fates.clone(),
                _ => panic!("the answer is taken, as one result with fates"),
            }
        };
        let address = |high: u8, low: u8| Ipv4Addr::new(93, 184, high, low);
        let a: Vec<Ipv4Addr> = (1..=32).map(|low| address(1, low)).collect();
        let b: Vec<Ipv4Addr> = (1..=32).map(|low| address(2, low)).collect();
        let held = |fates: &[Fate]| fates.iter().all(|fate| matches!(fate, Fate::Held { .. }));
        assert!(
            held(&answer("a.example", 30000, &a)),
            "one name's 32 are held"
        );
        assert!(
            held(&answer("b.example", 31000, &b)),
            "the second name's 32 are held: the 64th, names times 32, is not refused"
        );
        assert!(
            matches!(
                answer("a.example", 30001, &[address(1, 100)]).as_slice(),
                [Fate::NoRoom]
            ),
            "the next address is refused for room"
        );

        let site = a[0];
        let flows = || {
            config
                .with_tables_at(row.octets(), |t| t.pins.flow_count())
                .expect("the row has tables")
        };
        let decide = |port: u16| {
            let syn = crate::net::dns_pins::tests::tcp_frame(row, port, site, 443, TCP_SYN);
            config
                .decide_egress(&syn, None, instant(3))
                .expect("no lock is poisoned")
                .expect("a frame to no alias needs no exposure list")
                .outcome
        };
        for port in 0..u16::try_from(DNS_MAX_FLOWS_PER_BOX).expect("the cap fits a port") {
            assert!(
                matches!(
                    decide(10000 + port),
                    Some(Outcome::Row(_, Judged::Pinned(Egress::Retained)))
                ),
                "flow {port} is recorded"
            );
        }
        assert_eq!(flows(), 4096, "the 4,096th flow is recorded");
        assert!(
            matches!(
                decide(20000),
                Some(Outcome::Row(_, Judged::Pinned(Egress::Window)))
            ),
            "at a full table of live flows the frame passes on the window"
        );
        assert_eq!(flows(), 4096, "and no flow is recorded for it");
    }

    #[test]
    fn more_names_than_a_dns_table_holds_get_the_largest_table_and_are_refused_for_room() {
        use netcore::answer::Fate;
        let most = most_declared_names();
        let names: Vec<String> = (0..=most).map(|n| format!("n{n}.example")).collect();
        let (log, _guard) = crate::net::egress_gate::test_support::capture_log();
        let mut config = KernelConfig::new(subnet()).unwrap();
        let endpoints: Vec<&str> = names
            .iter()
            .map(String::as_str)
            .chain(["93.0.0.0/8"])
            .collect();
        config.adopt_baseline(true, endpoints, names.clone(), &[]);
        assert!(
            log.contents()
                .contains("cannot make a DNS table with room for every name"),
            "the error line is said: {}",
            log.contents()
        );
        let node = Ipv4Addr::from(config.config.sources.plan().node()).octets();
        let resolver = subnet().dns_server();
        let at = netcore::time::Instant { ms: 1 };
        let fates = |name: &str, port: u16, addrs: &[Ipv4Addr]| {
            assert!(
                config
                    .record_question(node, false, resolver.octets(), name, 7, port, at)
                    .is_some(),
                "the node asks {name}"
            );
            let datagram = crate::net::dns_pins::tests::dns_response_with(7, name, addrs);
            let answered =
                config.record_answer(SocketAddrV4::new(resolver, 53), node, port, &datagram, at);
            match answered.first() {
                Some(Answer::Fates(fates, _)) => fates.clone(),
                _ => panic!("the node's table takes the answer, as a result with fates"),
            }
        };
        for (n, name) in names[..most].iter().enumerate() {
            let high = u8::try_from(n / 256).expect("the names fit two octets");
            let low = u8::try_from(n % 256).expect("a remainder of 256 fits an octet");
            let addrs: Vec<Ipv4Addr> = (1..=32)
                .map(|last| Ipv4Addr::new(93, high, low, last))
                .collect();
            let port = 10000 + u16::try_from(n).expect("the names fit a port");
            assert!(
                fates(name, port, &addrs)
                    .iter()
                    .all(|fate| matches!(fate, Fate::Held { .. })),
                "{name}'s addresses are held"
            );
        }
        assert!(
            matches!(
                fates(&names[most], 9000, &[Ipv4Addr::new(93, 250, 0, 1)]).as_slice(),
                [Fate::NoRoom]
            ),
            "the name past the largest table's room is refused for room"
        );
    }

    #[test]
    fn the_at_capacity_reading_is_the_full_tables_window_alone() {
        use boxes::core::egress::{TCP_ACK, TCP_FIN, TCP_SYN};
        let instant = |ms| netcore::time::Instant { ms };
        let (mut config, row) = one_naming_row(&["example.org"]);
        config.shrink_dns_flow_cap(row.octets(), 1);
        let resolver = subnet().dns_server();
        let site = Ipv4Addr::new(93, 184, 216, 34);
        let asked = config.record_question(
            row.octets(),
            false,
            resolver.octets(),
            "example.org",
            0x522a,
            40000,
            instant(1),
        );
        assert!(asked.is_some(), "the box asks its name");
        let answer = crate::net::dns_pins::tests::dns_response("example.org.", &[site]);
        let answered = config.record_answer(
            SocketAddrV4::new(resolver, 53),
            row.octets(),
            40000,
            &answer,
            instant(2),
        );
        assert_eq!(answered.len(), 1, "the row's table takes the answer");
        let decide = |bytes: &[u8], now: u64| {
            config
                .decide_egress(bytes, None, instant(now))
                .expect("no lock is poisoned")
                .expect("a frame to no alias needs no exposure list")
                .at_cap
        };
        let tcp = |port: u16, flags: u8| {
            crate::net::dns_pins::tests::tcp_frame(row, port, site, 443, flags)
        };
        assert_eq!(
            decide(&tcp(50000, TCP_SYN), 3),
            None,
            "the first flow is recorded"
        );
        assert_eq!(
            decide(&tcp(50001, TCP_SYN), 4),
            Some(AtCap {
                cap: 1,
                admitted_at_cap: 1,
                say: true,
            }),
            "at the full table a new flow rides the window, and the line is due"
        );
        assert_eq!(
            decide(&tcp(50002, TCP_FIN | TCP_ACK), 5),
            None,
            "a closing segment rides the window by its own shape"
        );
        let portless =
            crate::net::egress_gate::test_support::ipv4_frame(row.octets(), 1, site.octets(), 0);
        assert_eq!(decide(&portless, 6), None, "so does a frame with no ports");
        assert_eq!(
            decide(&tcp(50003, TCP_SYN), 7),
            Some(AtCap {
                cap: 1,
                admitted_at_cap: 2,
                say: false,
            }),
            "inside the minute the frame is counted and the line is not due"
        );
        assert_eq!(
            decide(&tcp(50004, TCP_SYN), 4 + AT_CAP_LINE_MS),
            Some(AtCap {
                cap: 1,
                admitted_at_cap: 3,
                say: true,
            }),
            "after the minute the line is due again"
        );
    }
}
