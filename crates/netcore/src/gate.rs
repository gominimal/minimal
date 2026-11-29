//! Types and specifications the composition modules share.
//!
//! Layer 5 of the crate, composition: it decides nothing the layers below did not. It uses modules of its own
//! layer and of the layers below, and no other ([`crate`] lists them).
//!
//! [`Stray`] says why a frame was refused before any decision. [`Decision`]
//! and [`Arrived`] are the forms [`crate::report`] names a rule for.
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
use crate::ingress::Seen;
#[cfg(verus_keep_ghost)]
use crate::ingress::delivers;
use crate::judge::Judged;
#[cfg(verus_keep_ghost)]
use crate::judge::{BoxTables, Sent, SentKind, judged_ok};
use crate::node::NodeJudged;
#[cfg(verus_keep_ghost)]
use crate::node::node_judged_ok;
#[cfg(verus_keep_ghost)]
use crate::origin::first_at;
#[cfg(verus_keep_ghost)]
use crate::plan::Plan;
#[cfg(verus_keep_ghost)]
use crate::plan::{spec_cohort, spec_contains, spec_host_alias, spec_node, spec_proxy_peer};
#[cfg(verus_keep_ghost)]
use crate::rebind::floor_ok;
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

/// What a frame toward a guest did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Arrived {
    /// Deliver; nothing recorded: no row holds the destination address.
    NotARow,
    /// For the row at this index.
    Row(usize, Seen),
    /// For the node.
    Node(Seen),
    /// For the cohort, at its own address.
    Cohort(Seen),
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

/// The frame is delivered.
pub open spec fn arrived_delivers(a: Arrived) -> bool {
    match a {
        Arrived::NotARow => true,
        Arrived::Row(_, s) => delivers(s),
        Arrived::Node(s) => delivers(s),
        Arrived::Cohort(s) => delivers(s),
    }
}

} // verus!
