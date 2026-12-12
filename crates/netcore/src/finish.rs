//! The second half of a decision, for a caller that holds one box's tables.
//!
//! Layer 5 of the crate, composition: it decides nothing the layers below did not. It uses modules of its own
//! layer and of the layers below, and no other ([`crate`] lists them).
//!
//! [`crate::split::Config::egress_first`] says, from a frame's bytes, what
//! the frame is, which box decides it and what that box's judge needs
//! besides its tables. This module is the rest: handed that answer whole and
//! the box's tables, it runs the judge with the rules, the baseline or the
//! members of the configuration itself, and with the lifts and the alias
//! state that answer carries. A caller that hands the answer over as it was
//! returned passes no rule, no lift and no index of its own, and reads no
//! field of the frame.
//!
//! THEOREM FN1, for a row, the node and the cohort:
//!   (a) handed a frame whose arm is its own kind's, a call returns that
//!       kind's judge's result, and the tables change, as the judge
//!       guarantees for the configuration's own rules, baseline or members
//!       and for the lifts, the alias state and the row-destination flag the
//!       frame came with ([`crate::judge::row_post`],
//!       [`crate::node::node_post`], [`crate::cohort::cohort_post`]);
//!   (b) handed anything else, a call changes no table and returns the drop
//!       the first half already was (what is no frame, a short transport
//!       header, a stray source, the DNS refusal of a row or of the cohort),
//!       or, for a frame of another kind, `Misrouted`: never another box's
//!       decision;
//!   (c) a call asks its judge only with tables whose owner is the address
//!       it decides for, and otherwise changes nothing and returns
//!       `Misrouted`: a row's call when the configuration holds the row
//!       index and the reply table's owner is the row's address
//!       (`rows_frame`); the node's when the reply table's owner is the
//!       node's address (`nodes_tables`); the cohort's when the reply
//!       table's owner and the DNS tables' owner are the address the cohort
//!       sends from (`cohorts_tables`, `cohort_from`). A box's three tables
//!       have one owner (`crate::judge::one_owner`, part of the invariant
//!       each call requires and keeps), so the tables a judge was asked with
//!       are all owned by that address.
//!
//! THEOREM FN2: `finish_ingress` records a frame toward a box, in the tables
//! it is handed, as [`crate::ingress::observe`] guarantees, with the proxy's
//! address taken from the configuration's plan and `published` as the caller
//! gives it; handed anything but [`crate::ingress::Heard::Transport`] it
//! changes no table, and what `ingress_first` returns as `Transport` is a
//! first fragment with a whole TCP or UDP header (IG2).
//!
//! THEOREM FN3: `tables_for` gives the three empty tables of one owner
//! address, sound, or nothing.
//!
//! THEOREM FN4: `admits` says whether an outcome passes the frame: exactly
//! when a judge was asked and its result admits (`outcome_ok`). No drop of
//! the first half, and no `Misrouted`, passes.
//!
//! Not here: that the tables are locked, and the configuration read, for the
//! length of both halves. That is the caller's, and is why the two halves
//! speak of one configuration. Nor that the tables handed over are those of
//! the box the first half named, beyond the owner's address (c), or that
//! `published` is true: registry rows NC44 and NC45.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use crate::cohort::{CohortArm, CohortJudged, judge_cohort};
#[cfg(verus_keep_ghost)]
use crate::cohort::{cohort_judged_ok, cohort_post};
use crate::flow::{Flows, Windows};
use crate::frame::Reason;
use crate::gate::Stray;
#[cfg(verus_keep_ghost)]
use crate::ingress::seen_post;
use crate::ingress::{Heard, Seen, observe};
use crate::judge::{BoxTables, Judged, judge_row};
#[cfg(verus_keep_ghost)]
use crate::judge::{judged_ok, owned_by, owners_same, pins_same, row_post, tinv};
use crate::node::{NodeArm, NodeJudged, judge_node};
#[cfg(verus_keep_ghost)]
use crate::node::{node_judged_ok, node_post};
use crate::notes::Notes;
use crate::origin::CohortSpelling;
#[cfg(verus_keep_ghost)]
use crate::origin::Sources;
#[cfg(verus_keep_ghost)]
use crate::origin::{plan_of, rows_of, sinv, spelling_of};
use crate::pins::{Egress, Pins};
#[cfg(verus_keep_ghost)]
use crate::pins::{owner_of, pinv};
#[cfg(verus_keep_ghost)]
use crate::plan::{spec_cohort, spec_node, spec_proxy_peer};
#[cfg(verus_keep_ghost)]
use crate::policy::rules_of;
use crate::row::RowArm;
use crate::split::{Arm, Config, First};
use crate::time::{Instant, Span};

/// The sizes and windows of one box's three tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct TableLimits {
    /// The reply table's windows and how many records it holds.
    pub windows: Windows,
    pub flows_cap: usize,
    /// How long the reply table waits between sweeps at its capacity.
    pub sweep: Span,
    /// The refusal notes: how many, how many for one client, and for how
    /// long.
    pub notes_cap: usize,
    pub notes_per_client: usize,
    pub note_window: Span,
    /// The DNS tables.
    pub pins: crate::pins::Limits,
}

/// How a frame a guest sent ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Outcome {
    /// Drop: neither an IPv4 datagram nor an ARP packet, and why.
    NotAFrame(Reason),
    /// Drop: TCP or UDP on a first fragment without a whole header.
    ShortHeader,
    /// Drop: the source is no row, not the node and not the cohort.
    Refused(Stray),
    /// Drop: the row at this index may ask the resolver only about names in
    /// the zone, and this was not such a query.
    RowDns(usize),
    /// Drop: the same for the cohort.
    CohortDns,
    /// Drop: the frame was handed to a call that is not its kind's, or with
    /// tables whose owner is not the address the call decides for, or, in a
    /// row's call, with a row index the configuration does not hold. No
    /// judge was asked.
    Misrouted,
    /// The row at this index, as its judge decided.
    Row(usize, Judged),
    /// The node, as its judge decided.
    Node(NodeJudged),
    /// The cohort, as its judge decided.
    Cohort(CohortJudged),
}

#[cfg(verus_keep_ghost)]
verus! {

/// What the first half comes to when no judge is asked: its own drop, or
/// `Misrouted` for a frame some judge decides.
pub open spec fn unjudged(first: First) -> Outcome {
    match first {
        First::NotAFrame(why) => Outcome::NotAFrame(why),
        First::ShortHeader => Outcome::ShortHeader,
        First::Frame { frame: _, facts: _, with: _, arm } => match arm {
            Arm::Refused(s) => Outcome::Refused(s),
            Arm::RowDns(i) => Outcome::RowDns(i),
            Arm::CohortDns => Outcome::CohortDns,
            Arm::Row(_, _) => Outcome::Misrouted,
            Arm::Node(_) => Outcome::Misrouted,
            Arm::Cohort(_) => Outcome::Misrouted,
        },
    }
}

/// The first half names the row at `i` of this configuration, and `t` are
/// tables whose reply records belong to that row's address.
pub open spec fn rows_frame(c: Config, first: First, t: BoxTables, i: int) -> bool {
    &&& first matches First::Frame { frame: _, facts: _, with: _, arm: Arm::Row(j, _) }
    &&& j as int == i
    &&& 0 <= i < c.decls@.len()
    &&& i < rows_of(c.sources).len()
    &&& crate::flow::box_of(t.flows) == rows_of(c.sources)[i]
}

/// The address the cohort sends from: the node's under the mark, the plan's
/// cohort address otherwise.
pub open spec fn cohort_from(s: Sources) -> int {
    match spelling_of(s) {
        CohortSpelling::NodeWithMark => spec_node(plan_of(s)),
        CohortSpelling::OwnAddress => spec_cohort(plan_of(s)),
    }
}

/// `t` are tables whose reply records belong to the node's address.
pub open spec fn nodes_tables(c: Config, t: BoxTables) -> bool {
    crate::flow::box_of(t.flows) as int == spec_node(plan_of(c.sources))
}

/// `node` are tables whose reply records belong to the address the cohort
/// sends from, and so do `pins`.
pub open spec fn cohorts_tables(c: Config, node: BoxTables, pins: Pins) -> bool {
    &&& crate::flow::box_of(node.flows) as int == cohort_from(c.sources)
    &&& owner_of(pins) as int == cohort_from(c.sources)
}

/// The outcome passes the frame: a judge was asked, and its result admits.
pub open spec fn outcome_ok(o: Outcome) -> bool {
    match o {
        Outcome::NotAFrame(_) => false,
        Outcome::ShortHeader => false,
        Outcome::Refused(_) => false,
        Outcome::RowDns(_) => false,
        Outcome::CohortDns => false,
        Outcome::Misrouted => false,
        Outcome::Row(_, j) => judged_ok(j),
        Outcome::Node(j) => node_judged_ok(j),
        Outcome::Cohort(j) => cohort_judged_ok(j),
    }
}

} // verus!

/// What the first half comes to when no judge is asked.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == unjudged(first),
))]
fn dropped(first: First) -> Outcome {
    match first {
        First::NotAFrame(why) => Outcome::NotAFrame(why),
        First::ShortHeader => Outcome::ShortHeader,
        First::Frame { arm, .. } => match arm {
            Arm::Refused(s) => Outcome::Refused(s),
            Arm::RowDns(i) => Outcome::RowDns(i),
            Arm::CohortDns => Outcome::CohortDns,
            Arm::Row(_, _) => Outcome::Misrouted,
            Arm::Node(_) => Outcome::Misrouted,
            Arm::Cohort(_) => Outcome::Misrouted,
        },
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Config {
    /// Finishes the decision of a frame from a registered row. `t` are that
    /// row's tables. FN1 (a), (b), (c).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires
            sinv(self.sources),
            tinv(*old(t)),
        ensures
            tinv(*final(t)),
            owners_same(*final(t), *old(t)),
            match first {
                First::Frame { frame, facts: _, with, arm: Arm::Row(i, _) } => {
                    if rows_frame(*self, first, *old(t), i as int) {
                        &&& r matches Outcome::Row(k, j)
                        &&& k == i
                        &&& owned_by(*final(t), rows_of(self.sources)[i as int])
                        &&& row_post(plan_of(self.sources), rules_of(self.decls@[i as int].rules),
                            with.lifts, with.alias_open, *old(t), *final(t), frame.sent, now.ms, j)
                    } else {
                        *final(t) == *old(t) && r == Outcome::Misrouted
                    }
                },
                _ => *final(t) == *old(t) && r == unjudged(first),
            },
    ))]
    pub fn finish_row(&self, first: First, t: &mut BoxTables, now: Instant) -> Outcome {
        match first {
            First::Frame {
                frame,
                with,
                arm: Arm::Row(i, _),
                ..
            } => {
                if i >= self.decls.len() || i >= self.sources.len() {
                    return Outcome::Misrouted;
                }
                // `tinv` gives the three tables one owner for a caller the
                // verifier sees; the comparison holds a caller it does not
                // see to it.
                let addr = self.sources.address(i);
                if t.flows.box_addr() != addr
                    || t.notes.box_addr() != addr
                    || t.pins.owner() != addr
                {
                    return Outcome::Misrouted;
                }
                let plan = self.sources.plan();
                let j = judge_row(
                    &plan,
                    &self.decls[i].rules,
                    with.lifts,
                    with.alias_open,
                    t,
                    frame.sent,
                    now,
                );
                Outcome::Row(i, j)
            }
            _ => dropped(first),
        }
    }

    /// Finishes the decision of a frame from the node. `t` are the node's
    /// own tables. FN1 (a), (b), (c).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires
            sinv(self.sources),
            tinv(*old(t)),
        ensures
            tinv(*final(t)),
            owners_same(*final(t), *old(t)),
            match first {
                First::Frame { frame, facts: _, with, arm: Arm::Node(_) } => {
                    if nodes_tables(*self, *old(t)) {
                        &&& r matches Outcome::Node(j)
                        &&& owned_by(*final(t), crate::flow::box_of(old(t).flows))
                        &&& node_post(plan_of(self.sources), self.baseline@, with.alias_open, with.to_row,
                            *old(t), *final(t), frame.sent, now.ms, j)
                    } else {
                        *final(t) == *old(t) && r == Outcome::Misrouted
                    }
                },
                _ => *final(t) == *old(t) && r == unjudged(first),
            },
    ))]
    pub fn finish_node(&self, first: First, t: &mut BoxTables, now: Instant) -> Outcome {
        match first {
            First::Frame {
                frame,
                with,
                arm: Arm::Node(_),
                ..
            } => {
                let plan = self.sources.plan();
                let node = plan.node();
                if t.flows.box_addr() != node
                    || t.notes.box_addr() != node
                    || t.pins.owner() != node
                {
                    return Outcome::Misrouted;
                }
                let j = judge_node(
                    &plan,
                    self.baseline.as_slice(),
                    with.alias_open,
                    with.to_row,
                    t,
                    frame.sent,
                    now,
                );
                Outcome::Node(j)
            }
            _ => dropped(first),
        }
    }

    /// Finishes the decision of a frame from the cohort. `node` are the
    /// tables that hold the cohort's reply records and notes (the node's
    /// where the two share an address, the cohort's own otherwise); `pins`
    /// are the cohort's own DNS tables. FN1 (a), (b), (c).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires
            sinv(self.sources),
            tinv(*old(node)),
            pinv(*old(pins)),
        ensures
            tinv(*final(node)),
            pinv(*final(pins)),
            owners_same(*final(node), *old(node)),
            owner_of(*final(pins)) == owner_of(*old(pins)),
            match first {
                First::Frame { frame, facts: _, with, arm: Arm::Cohort(_) } => {
                    if cohorts_tables(*self, *old(node), *old(pins)) {
                        &&& r matches Outcome::Cohort(j)
                        &&& owned_by(*final(node), crate::flow::box_of(old(node).flows))
                        &&& cohort_post(plan_of(self.sources), self.members@, with.alias_open,
                            *old(node), *final(node), *old(pins), *final(pins), frame.sent, now.ms, j)
                    } else {
                        *final(node) == *old(node) && *final(pins) == *old(pins) && r == Outcome::Misrouted
                    }
                },
                _ => *final(node) == *old(node) && *final(pins) == *old(pins) && r == unjudged(first),
            },
    ))]
    pub fn finish_cohort(
        &self,
        first: First,
        node: &mut BoxTables,
        pins: &mut Pins,
        now: Instant,
    ) -> Outcome {
        match first {
            First::Frame {
                frame,
                with,
                arm: Arm::Cohort(_),
                ..
            } => {
                let plan = self.sources.plan();
                let from = match self.sources.spelling() {
                    CohortSpelling::NodeWithMark => plan.node(),
                    CohortSpelling::OwnAddress => plan.cohort(),
                };
                if node.flows.box_addr() != from
                    || node.notes.box_addr() != from
                    || pins.owner() != from
                {
                    return Outcome::Misrouted;
                }
                let j = judge_cohort(
                    &plan,
                    self.members.as_slice(),
                    with.alias_open,
                    node,
                    pins,
                    frame.sent,
                    now,
                );
                Outcome::Cohort(j)
            }
            _ => dropped(first),
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Config {
    /// Finishes a frame toward a box: `heard` is what
    /// [`Config::ingress_first`] returned for it, `t` the tables of the box
    /// it named, `published` whether a forward dials that box at the
    /// frame's destination port. `None`: the frame reaches no table. FN2.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires
            sinv(self.sources),
            tinv(*old(t)),
        ensures
            tinv(*final(t)),
            owners_same(*final(t), *old(t)),
            pins_same(final(t).pins, old(t).pins),
            match heard {
                Heard::Transport(x) => {
                    &&& r matches Some(s)
                    &&& seen_post(spec_proxy_peer(plan_of(self.sources)), *old(t), *final(t), x, published, now.ms, s)
                },
                _ => r is None && *final(t) == *old(t),
            },
    ))]
    pub fn finish_ingress(
        &self,
        heard: Heard,
        t: &mut BoxTables,
        published: bool,
        now: Instant,
    ) -> Option<Seen> {
        match heard {
            Heard::Transport(x) => {
                let plan = self.sources.plan();
                Some(observe(plan.proxy_peer(), t, x, published, now))
            }
            _ => None,
        }
    }
}

/// The three empty tables of the box at `addr`, or `None` when a limit is
/// one a table refuses. FN3.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(t) => {
                &&& tinv(t)
                &&& crate::flow::box_of(t.flows) == addr
                &&& crate::notes::box_of(t.notes) == addr
                &&& owner_of(t.pins) == addr
                &&& crate::flow::table(t.flows).len() == 0
                &&& crate::notes::table(t.notes).len() == 0
                &&& crate::pins::asked(t.pins).len() == 0
                &&& crate::pins::admitted(t.pins).len() == 0
                &&& crate::pins::flows(t.pins).len() == 0
            },
            None => true,
        },
))]
pub fn tables_for(addr: u32, l: TableLimits) -> Option<BoxTables> {
    let flows = match Flows::new(addr, l.flows_cap, l.windows, l.sweep) {
        Some(x) => x,
        None => {
            return None;
        }
    };
    let notes = match Notes::new(addr, l.notes_cap, l.notes_per_client, l.note_window) {
        Some(x) => x,
        None => {
            return None;
        }
    };
    let pins = match Pins::new(addr, l.pins) {
        Some(x) => x,
        None => {
            return None;
        }
    };
    Some(BoxTables { flows, notes, pins })
}

/// Whether an outcome passes the frame. FN4.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == outcome_ok(o),
))]
pub fn admits(o: Outcome) -> bool {
    match o {
        Outcome::NotAFrame(_) => false,
        Outcome::ShortHeader => false,
        Outcome::Refused(_) => false,
        Outcome::RowDns(_) => false,
        Outcome::CohortDns => false,
        Outcome::Misrouted => false,
        Outcome::Row(_, j) => match j {
            Judged::ReplyFlow => true,
            Judged::Refusal => true,
            Judged::AliasByName => true,
            Judged::BoxName => true,
            Judged::BoxNameRefused => false,
            Judged::Pinned(e) => match e {
                Egress::ByFlow => true,
                Egress::Retained => true,
                Egress::Window => true,
                Egress::Refused => false,
            },
            Judged::Row(arm) => match arm {
                RowArm::Arp => true,
                RowArm::LaneAdmit => true,
                RowArm::Resolver => true,
                RowArm::Rules => true,
                RowArm::ControlSurface => false,
                RowArm::InfraFixed => false,
                RowArm::InfraPlane => false,
                RowArm::InfraPrivate => false,
                RowArm::AliasClosed => false,
                RowArm::LaneRefuse => false,
                RowArm::UndeclaredProtocol => false,
                RowArm::DeniedSubnet => false,
                RowArm::UndeclaredSubnet => false,
            },
        },
        Outcome::Node(j) => match j {
            NodeJudged::ReplyFlow => true,
            NodeJudged::Refusal => true,
            NodeJudged::Pinned(e) => match e {
                Egress::ByFlow => true,
                Egress::Retained => true,
                Egress::Window => true,
                Egress::Refused => false,
            },
            NodeJudged::Node(arm) => match arm {
                NodeArm::Arp => true,
                NodeArm::AliasOpen => true,
                NodeArm::Sibling => true,
                NodeArm::Resolver => true,
                NodeArm::Baseline => true,
                NodeArm::ControlSurface => false,
                NodeArm::ProxyRefuse => false,
                NodeArm::InfraFixed => false,
                NodeArm::InfraPlane => false,
                NodeArm::InfraPrivate => false,
                NodeArm::AliasClosed => false,
                NodeArm::Unpinned => false,
            },
        },
        Outcome::Cohort(j) => match j {
            CohortJudged::ReplyFlow => true,
            CohortJudged::Refusal => true,
            CohortJudged::Pinned(e) => match e {
                Egress::ByFlow => true,
                Egress::Retained => true,
                Egress::Window => true,
                Egress::Refused => false,
            },
            CohortJudged::Cohort(arm) => match arm {
                CohortArm::Arp => true,
                CohortArm::Member => true,
                CohortArm::LaneAdmit => true,
                CohortArm::ControlSurface => false,
                CohortArm::NoMember => false,
                CohortArm::LaneRefuse => false,
                CohortArm::AliasClosed => false,
                CohortArm::Infrastructure => false,
                CohortArm::Unbounded => false,
                CohortArm::NeedsPin => false,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin::Sources;

    #[test]
    fn what_is_no_frame_is_dropped_by_every_call() {
        let first = First::ShortHeader;
        assert_eq!(dropped(first), Outcome::ShortHeader);
    }

    // 100.64.0.0/24: the node is .253.
    const NET: u32 = 0x6440_0000;
    const NODE: u32 = NET + 253;
    const OUTSIDE: u32 = 0x0808_0808;
    const APEX: &[u8] = b"\x03min\x08internal\x00";

    fn config() -> Config {
        let plan = crate::plan::Plan::new(NET, 24).unwrap();
        let sources = Sources::new(plan, Vec::new(), true, CohortSpelling::NodeWithMark).unwrap();
        Config {
            sources,
            decls: Vec::new(),
            baseline: Vec::new(),
            members: Vec::new(),
            alias: crate::alias::AliasState {
                node_ports: Vec::new(),
                held: Vec::new(),
                exposures: Vec::new(),
            },
        }
    }

    fn limits() -> TableLimits {
        TableLimits {
            windows: Windows {
                tcp_idle_ms: 300_000,
                tcp_closing_ms: 120_000,
                tcp_closed_ms: 5_000,
                udp_unreplied_ms: 30_000,
                udp_replied_ms: 300_000,
                evict_after_ms: None,
            },
            flows_cap: 4,
            sweep: Span { ms: 1_000 },
            notes_cap: 4,
            notes_per_client: 2,
            note_window: Span { ms: 5_000 },
            pins: crate::pins::Limits {
                asked_cap: 4,
                asked_per_name: 2,
                admitted_cap: 8,
                admitted_per_name: 2,
                flows_cap: 4,
                flows_per_destination: 2,
                query_ms: 30_000,
                window_ms: 300_000,
                idle_ms: 86_400_000,
            },
        }
    }

    /// An Ethernet frame carrying an empty UDP datagram from the node's
    /// address to port 443 outside, with this DSCP.
    fn from_node(dscp: u8) -> Vec<u8> {
        from(NODE, dscp)
    }

    /// The same from `src`.
    fn from(src: u32, dscp: u8) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&[0x45, dscp << 2, 0, 28]);
        f.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        f.extend_from_slice(&src.to_be_bytes());
        f.extend_from_slice(&OUTSIDE.to_be_bytes());
        f.extend_from_slice(&[0x9c, 0x40, 0x01, 0xbb, 0, 8, 0, 0]);
        f
    }

    fn arm_of(first: First) -> Arm {
        match first {
            First::Frame { arm, .. } => arm,
            other => panic!("no frame: {other:?}"),
        }
    }

    #[test]
    fn the_nodes_frame_with_tables_of_another_box_is_misrouted() {
        let c = config();
        let first = c.egress_first(&from_node(0), APEX);
        assert!(matches!(arm_of(first), Arm::Node(_)));
        let now = Instant { ms: 1_000 };
        let mut others = tables_for(NET + 7, limits()).unwrap();
        assert_eq!(c.finish_node(first, &mut others, now), Outcome::Misrouted);
        let mut own = tables_for(NODE, limits()).unwrap();
        let judged = c.finish_node(first, &mut own, now);
        assert!(matches!(judged, Outcome::Node(_)));
    }

    #[test]
    fn the_cohorts_frame_with_tables_of_another_box_is_misrouted() {
        let c = config();
        let first = c.egress_first(&from_node(crate::origin::BOX_COHORT_DSCP), APEX);
        assert!(matches!(arm_of(first), Arm::Cohort(_)));
        let now = Instant { ms: 1_000 };
        let mut own = tables_for(NODE, limits()).unwrap();
        let mut others = tables_for(NET + 7, limits()).unwrap();
        let mut pins = Pins::new(NODE, limits().pins).unwrap();
        let judged = c.finish_cohort(first, &mut others, &mut pins, now);
        assert_eq!(judged, Outcome::Misrouted);
        let judged = c.finish_cohort(first, &mut own, &mut others.pins, now);
        assert_eq!(judged, Outcome::Misrouted);
        let judged = c.finish_cohort(first, &mut own, &mut pins, now);
        assert!(matches!(judged, Outcome::Cohort(_)));
    }

    /// The tables of `addr` with the one named by `apart` (0 the reply
    /// table, 1 the notes, 2 the DNS table) taken from the tables of `other`.
    fn one_apart(addr: u32, other: u32, apart: usize) -> BoxTables {
        let own = tables_for(addr, limits()).unwrap();
        let others = tables_for(other, limits()).unwrap();
        match apart {
            0 => BoxTables {
                flows: others.flows,
                ..own
            },
            1 => BoxTables {
                notes: others.notes,
                ..own
            },
            _ => BoxTables {
                pins: others.pins,
                ..own
            },
        }
    }

    const BOX: u32 = NET + 7;

    /// [`config`] with one row at `BOX` that allows no subnet.
    fn config_with_a_row() -> Config {
        use crate::policy::{Abilities, Declared, Enforced, Section, effective};
        let d = Declared {
            allow_subnets: Section::Listed(Vec::new()),
            deny_subnets: Section::Listed(Vec::new()),
            allow_protocols: Section::Absent,
            laned: false,
            host_address: false,
        };
        let host = Abilities {
            per_box_host_address: true,
        };
        let rules = match effective(&d, &host).enforced() {
            Enforced::Whole(e) => e.rules(),
            Enforced::Part(_) => panic!("every block is kept"),
        };
        let mut c = config();
        assert!(c.sources.add(BOX));
        c.decls.push(crate::split::RowDecl {
            rules,
            resolves_names: false,
            alias_by_name: false,
            name_id: 1,
            task_row: false,
            names_boxes: Vec::new(),
        });
        c
    }

    #[test]
    fn a_rows_frame_with_any_one_table_of_another_box_is_misrouted() {
        let c = config_with_a_row();
        let first = c.egress_first(&from(BOX, 0), APEX);
        assert!(matches!(arm_of(first), Arm::Row(0, _)));
        let now = Instant { ms: 1_000 };
        for apart in 0..3 {
            let mut mixed = one_apart(BOX, NET + 9, apart);
            assert_eq!(
                c.finish_row(first, &mut mixed, now),
                Outcome::Misrouted,
                "table {apart}"
            );
        }
        let mut own = tables_for(BOX, limits()).unwrap();
        assert!(matches!(
            c.finish_row(first, &mut own, now),
            Outcome::Row(0, _)
        ));
    }

    #[test]
    fn the_nodes_frame_with_any_one_table_of_another_box_is_misrouted() {
        let c = config();
        let first = c.egress_first(&from_node(0), APEX);
        let now = Instant { ms: 1_000 };
        for apart in 0..3 {
            let mut mixed = one_apart(NODE, NET + 7, apart);
            assert_eq!(
                c.finish_node(first, &mut mixed, now),
                Outcome::Misrouted,
                "table {apart}"
            );
        }
    }

    #[test]
    fn the_cohorts_frame_with_the_nodes_notes_of_another_box_is_misrouted() {
        let c = config();
        let first = c.egress_first(&from_node(crate::origin::BOX_COHORT_DSCP), APEX);
        let now = Instant { ms: 1_000 };
        let mut mixed = one_apart(NODE, NET + 7, 1);
        let mut pins = Pins::new(NODE, limits().pins).unwrap();
        let judged = c.finish_cohort(first, &mut mixed, &mut pins, now);
        assert_eq!(judged, Outcome::Misrouted);
    }
}
