//! Types and specifications the composition modules share.
//!
//! Layer 5 of the crate, composition: it decides nothing the layers below did not. It uses modules of its own
//! layer and of the layers below, and no other ([`crate`] lists them).
//!
//! [`Stray`] says why a frame was refused before any decision. [`Decision`]
//! is the form [`crate::report`] names a rule for. [`DnsTable`] and [`Which`]
//! are the words of the theorems below.
//!
//! THEOREM GR1, for every gate:
//!   (a) `register` adds one row after the others and `retire` removes one;
//!       neither changes any other row, the node, the cohort, the ledger or
//!       the alias;
//!   (b) a registered row's tables belong to its address and hold nothing,
//!       whatever they held when they were handed in;
//!   (c) tables that hold nothing admit nothing (`theorem_fresh_admits_nothing`):
//!       no record of a row that held an address before admits a frame of
//!       the row registered there after.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use crate::cohort::CohortJudged;
#[cfg(verus_keep_ghost)]
use crate::cohort::cohort_judged_ok;
use crate::judge::Judged;
#[cfg(verus_keep_ghost)]
use crate::judge::{BoxTables, Sent, SentKind, judged_ok, owners_same};
use crate::node::NodeJudged;
#[cfg(verus_keep_ghost)]
use crate::node::node_judged_ok;
#[cfg(verus_keep_ghost)]
use crate::origin::{
    CohortSpelling, Sources, first_at, in_force_of, plan_of, registered, rows_of, spelling_of,
};
#[cfg(verus_keep_ghost)]
use crate::pins::{Admits, Pins, resolve_post};
#[cfg(verus_keep_ghost)]
use crate::plan::Plan;
#[cfg(verus_keep_ghost)]
use crate::plan::{spec_cohort, spec_contains, spec_host_alias, spec_node, spec_proxy_peer};
#[cfg(verus_keep_ghost)]
use crate::rebind::{floor_ok, floored};
#[cfg(verus_keep_ghost)]
use crate::route::Frame;

/// Why a frame was refused before any decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Stray {
    ControlSurface,
    Unregistered,
    Unknown,
}

/// The gate's answer for one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Decision {
    /// Drop: the source is no row, not the node and not the cohort.
    Refused(Stray),
    /// Decided as the row at this index.
    Row(usize, Judged),
    Node(NodeJudged),
    Cohort(CohortJudged),
}

/// One of the gate's DNS tables: the row's at an address, the node's, or the
/// cohort's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum DnsTable {
    Row(u32),
    Node,
    Cohort,
}

/// Which of a target's tables to empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Which {
    /// The reply records and the notes.
    Records,
    /// The DNS tables.
    Dns,
    /// All three.
    All,
}

#[cfg(verus_keep_ghost)]
verus! {

/// The tables hold no record at all.
pub open spec fn fresh(t: BoxTables) -> bool {
    &&& crate::flow::table(t.flows).len() == 0
    &&& crate::notes::table(t.notes).len() == 0
    &&& crate::pins::asked(t.pins).len() == 0
    &&& crate::pins::admitted(t.pins).len() == 0
    &&& crate::pins::flows(t.pins).len() == 0
}

/// Tables with no record admit nothing: no reply, no refusal, no DNS lift.
/// A row registered at an address another row held before starts here, so
/// nothing the earlier row recorded admits a frame of the later one.
pub proof fn theorem_fresh_admits_nothing(plan: Plan, t: BoxTables, sent: Sent, now_ms: u64)
    requires
        fresh(t),
    ensures
        !crate::judge::reply_ok(plan, t.flows, sent, now_ms),
        !crate::judge::refusal_ok(plan, t.notes, sent, now_ms),
        !crate::judge::pin_ok(t.pins, sent, now_ms),
{
}

/// The reply records and the notes are gone, the reply table is as one that
/// has not swept, and the two tables' settings are kept.
pub open spec fn records_cleared(now: BoxTables, before: BoxTables) -> bool {
    &&& crate::flow::table(now.flows).len() == 0
    &&& crate::flow::throttle_of(now.flows).last_ms.is_none()
    &&& crate::notes::table(now.notes).len() == 0
    &&& crate::flow::same_frame(now.flows, before.flows)
    &&& crate::notes::same_frame(now.notes, before.notes)
}

/// The DNS tables are empty, their settings kept, their epoch raised.
pub open spec fn dns_cleared(now: BoxTables, before: BoxTables) -> bool {
    &&& crate::pins::asked(now.pins).len() == 0
    &&& crate::pins::admitted(now.pins).len() == 0
    &&& crate::pins::flows(now.pins).len() == 0
    &&& crate::pins::same_sizes(now.pins, before.pins)
    &&& crate::pins::epoch_of(before.pins) < u64::MAX ==> crate::pins::epoch_of(now.pins) > crate::pins::epoch_of(before.pins)
}

/// GC1: the named tables are emptied and the others are as they were.
pub open spec fn cleared(now: BoxTables, before: BoxTables, which: Which) -> bool {
    match which {
        Which::Records => records_cleared(now, before) && crate::judge::pins_same(now.pins, before.pins),
        Which::Dns => {
            &&& dns_cleared(now, before)
            &&& crate::judge::flows_same(now.flows, before.flows)
            &&& crate::judge::notes_same(now.notes, before.notes)
        },
        Which::All => records_cleared(now, before) && dns_cleared(now, before),
    }
}

/// GC1: clearing the records leaves the DNS tables as they were, so an
/// admission that was live is still live.
pub proof fn lemma_cleared_records_keeps_dns(now: BoxTables, before: BoxTables)
    requires
        cleared(now, before, Which::Records),
    ensures
        crate::judge::pins_same(now.pins, before.pins),
{
}

/// The DNS tables are emptied and everything else about the tables is kept.
pub open spec fn tables_reset(now: BoxTables, before: BoxTables) -> bool {
    owners_same(now, before) && cleared(now, before, Which::Dns)
}

/// GD0 (a): tables whose DNS part was reset lift nothing.
pub proof fn theorem_reset_admits_no_lift(now: BoxTables, before: BoxTables, sent: Sent, now_ms: u64)
    requires
        tables_reset(now, before),
    ensures
        !crate::judge::pin_ok(now.pins, sent, now_ms),
{
}

/// The table a DNS query from `src` is recorded in. Under the mark spelling
/// a marked query from the node's address is the cohort's in every phase,
/// and an unmarked one is the node's while its baseline is in force. Under
/// the cohort's own address the mark is not read. Any other source is a
/// row's, if a row holds it.
pub open spec fn ask_route(s: Sources, src: u32, marked: bool) -> Option<DnsTable> {
    let node = src as int == spec_node(plan_of(s));
    let row = if registered(rows_of(s), src) { Some(DnsTable::Row(src)) } else { None };
    match spelling_of(s) {
        CohortSpelling::NodeWithMark => {
            if node && marked {
                Some(DnsTable::Cohort)
            } else if node && in_force_of(s) {
                Some(DnsTable::Node)
            } else {
                row
            }
        },
        CohortSpelling::OwnAddress => {
            if in_force_of(s) && src as int == spec_cohort(plan_of(s)) {
                Some(DnsTable::Cohort)
            } else if in_force_of(s) && node {
                Some(DnsTable::Node)
            } else {
                row
            }
        },
    }
}

/// GD0 (b): under the mark spelling a marked query from the node's address
/// is the cohort's whatever the baseline's phase.
pub proof fn theorem_marked_node_query_is_the_cohorts(s: Sources, src: u32)
    requires
        spelling_of(s) == CohortSpelling::NodeWithMark,
        src as int == spec_node(plan_of(s)),
    ensures
        ask_route(s, src, true) == Some(DnsTable::Cohort),
{
}

/// GD0 (b): a question is recorded in a row's table only for a query from
/// that row's address, and never while the node or the cohort answers for
/// that address.
pub proof fn theorem_row_question_is_the_rows_own(s: Sources, src: u32, marked: bool, a: u32)
    requires
        ask_route(s, src, marked) == Some(DnsTable::Row(a)),
    ensures
        a == src,
        registered(rows_of(s), src),
        !(in_force_of(s) && src as int == spec_node(plan_of(s))),
{
}

/// The destination's own table for a reply: the one an unmarked query from
/// that address is recorded in.
pub open spec fn answer_own(s: Sources, dst: u32) -> Option<DnsTable> {
    ask_route(s, dst, false)
}

/// The reply is also offered to the cohort's table: under the mark spelling
/// the cohort asks from the node's address, in every phase.
pub open spec fn answer_cohort_too(s: Sources, dst: u32) -> bool {
    spelling_of(s) == CohortSpelling::NodeWithMark && dst as int == spec_node(plan_of(s))
}

/// What one table did with a reply it was offered: `Pins::resolve` of the
/// name and addresses it was given, or nothing when it was given no name.
pub open spec fn offered(now: Pins, before: Pins, name: Option<u32>, txid: u16, port: u16, addrs: Seq<u32>, now_ms: u64, r: Option<Admits>) -> bool {
    match name {
        Some(n) => resolve_post(before, now, n, txid, port, addrs, now_ms, r),
        None => r.is_none() && now == before,
    }
}

/// GD1 (a): the table a query is recorded in is offered the replies to that
/// query's source, whatever the mark and the baseline's phase.
pub proof fn theorem_gd1_a_answer_reaches_the_asked_table(s: Sources, src: u32, marked: bool, t: DnsTable)
    requires
        ask_route(s, src, marked) == Some(t),
    ensures
        answer_own(s, src) == Some(t) || (t == DnsTable::Cohort && answer_cohort_too(s, src)),
{
}

/// GD1 (a): the two tables a reply at the node's address may be offered to
/// are never the same table.
pub proof fn theorem_gd1_a_offered_tables_differ(s: Sources, dst: u32)
    requires
        answer_cohort_too(s, dst),
    ensures
        answer_own(s, dst) != Some(DnsTable::Cohort),
{
}

/// GD1 (b): a table offered a reply with no name is as it was: no question
/// consumed, no address admitted.
pub proof fn theorem_gd1_b_unnamed_table_is_untouched(now: Pins, before: Pins, txid: u16, port: u16, addrs: Seq<u32>, now_ms: u64, r: Option<Admits>)
    requires
        offered(now, before, None, txid, port, addrs, now_ms, r),
    ensures
        r.is_none(),
        crate::pins::asked(now) == crate::pins::asked(before),
        crate::pins::admitted(now) == crate::pins::admitted(before),
{
}

/// GD1 (d): from the answer operation's guarantee alone, an entry a table's
/// admissions did not hold before is there because that table held a live
/// question for the name it was given, and is under that name and among
/// the addresses it was given.
pub proof fn theorem_gd1_d_admitted_by_its_own_question(now: Pins, before: Pins, name: u32, txid: u16, port: u16, addrs: Seq<u32>, now_ms: u64, r: Option<Admits>, j: int)
    requires
        offered(now, before, Some(name), txid, port, addrs, now_ms, r),
        0 <= j < crate::pins::admitted(now).len(),
        !crate::table::holds(crate::pins::admitted(before), crate::pins::admitted(now)[j].row, crate::pins::admitted(now)[j].key),
    ensures
        crate::flow::live(crate::pins::asked(before), name, crate::pins::question_key(txid, port), now_ms),
        crate::pins::admitted(now)[j].row == name,
        crate::pins::listed(addrs, crate::pins::admitted(now)[j].key),
{
    crate::pins::theorem_gd_a_admitted_only_by_its_question(before, now, name, txid, port, addrs, now_ms, r, j);
}

/// GD2 (a): an entry a DNS table's admitted addresses did not hold before a
/// reply is one of the reply's addresses, and that address passes the floor:
/// it is not in 100.64.0.0/10, not in the plan's block, and not in a range
/// no name may name.
pub proof fn theorem_gd2_a_admitted_addresses_pass_the_floor(plan: Plan, now: Pins, before: Pins, name: u32, txid: u16, port: u16, addrs: Seq<u32>, now_ms: u64, r: Option<Admits>, j: int)
    requires
        offered(now, before, Some(name), txid, port, floored(plan, addrs), now_ms, r),
        0 <= j < crate::pins::admitted(now).len(),
        !crate::table::holds(crate::pins::admitted(before), crate::pins::admitted(now)[j].row, crate::pins::admitted(now)[j].key),
    ensures
        exists|i: int| 0 <= i < addrs.len() && addrs[i] as u64 == crate::pins::admitted(now)[j].key
            && floor_ok(plan, addrs[i]),
{
    theorem_gd1_d_admitted_by_its_own_question(now, before, name, txid, port, floored(plan, addrs), now_ms, r, j);
    let f = floored(plan, addrs);
    let k = choose|k: int| 0 <= k < f.len() && f[k] as u64 == crate::pins::admitted(now)[j].key;
    crate::rebind::theorem_floored_members(plan, addrs, k);
    let i = choose|i: int| 0 <= i < addrs.len() && addrs[i] == f[k];
    assert(addrs[i] as u64 == crate::pins::admitted(now)[j].key && floor_ok(plan, addrs[i]));
}

/// GD2 (b): an address that passes the floor is no address of the plan's
/// block: no box's lease, nor the gateway, the node, the proxy, the
/// cohort's address or the host alias. For every plan.
pub proof fn theorem_gd2_b_the_floor_excludes_the_block(plan: Plan, a: u32)
    requires
        crate::plan::wf(plan),
        floor_ok(plan, a),
    ensures
        !spec_contains(plan, a as int),
        a as int != spec_node(plan),
        a as int != spec_host_alias(plan),
        a as int != spec_proxy_peer(plan),
        a as int != spec_cohort(plan),
        a as int != crate::plan::spec_gateway(plan),
        a >> 22 != 0x191u32,
{
    // The five addresses lie inside the block, and the floor excludes the
    // whole block.
    crate::plan::lemma_reserved_inside(plan);
}

/// The list names `id`.
pub open spec fn listed(names: Seq<u32>, id: u32) -> bool {
    exists|k: int| 0 <= k < names.len() && names[k] == id
}

/// The first row holding `a`.
pub open spec fn target_of(addrs: Seq<u32>, a: u32) -> int {
    choose|t: int| 0 <= t < addrs.len() && addrs[t] == a && first_at(addrs, a, t)
}

/// The first row holding an address is the one a search from the front finds.
pub proof fn lemma_target_is(addrs: Seq<u32>, a: u32, t: int)
    requires
        0 <= t < addrs.len(),
        addrs[t] == a,
        first_at(addrs, a, t),
    ensures
        target_of(addrs, a) == t,
{
    let u = choose|u: int| 0 <= u < addrs.len() && addrs[u] == a && first_at(addrs, a, u);
    if u < t {
        assert(addrs[u] != a);
    } else if t < u {
        assert(addrs[t] != a);
    }
}

/// The frame's protocol and destination port, when it has ports.
pub open spec fn pair_of(f: Frame) -> Option<(u8, u16)> {
    match f.sent.kind {
        SentKind::V4 { dst, proto, l4: Some(x) } => Some((proto, x.dport)),
        _ => None,
    }
}

/// The decision admits the frame.
pub open spec fn decision_admits(d: Decision) -> bool {
    match d {
        Decision::Refused(_) => false,
        Decision::Row(_, j) => judged_ok(j),
        Decision::Node(j) => node_judged_ok(j),
        Decision::Cohort(j) => cohort_judged_ok(j),
    }
}

} // verus!
