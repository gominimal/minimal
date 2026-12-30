//! Every machine of three states and two actions, with and without each
//! action, whole and within every bound: the explorer's graph is accepted, is
//! the reference's reachable set, and is judged as the reference judges for
//! every set of violating states and, whole, for every set of goal states
//! that must stay within reach.
//!
//! The Kani proofs say an accepted list is right. This says an honest one is
//! accepted, and checks the assembled result (the set of last actions, the
//! path) that the proofs take in parts.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    missing_docs
)]

use fv_cert::{check, check_within};
use fv_explore::{explore, explore_within};
use fv_model::{Machine, Of, Violation};
use std::collections::BTreeSet;

const N: usize = 3;
const K: usize = 2;

/// `next[s][a]` is the state after `a` in `s`; `N`: not enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Table {
    init: u8,
    next: [[u8; K]; N],
}

#[derive(Debug)]
struct Tab;

impl Machine for Tab {
    type Param = Table;
    type State = u8;
    type Action = u8;
    const NAME: &'static str = "tab";
    const ACTIONS: &'static [u8] = &[0, 1];

    fn init(p: &Table) -> u8 {
        p.init
    }

    fn step(p: &Table, s: &u8, a: u8) -> Option<u8> {
        let t = *p.next.get(usize::from(*s))?.get(usize::from(a))?;
        (usize::from(t) < N).then_some(t)
    }
}

/// Every table: 3 initial states, and 4 values in each of 6 cells.
fn tables() -> impl Iterator<Item = Table> {
    (0..N as u8).flat_map(|init| {
        (0..4u32.pow((N * K) as u32)).map(move |code| {
            let mut next = [[0u8; K]; N];
            let mut rest = code;
            for cell in next.iter_mut().flatten() {
                *cell = (rest % 4) as u8;
                rest /= 4;
            }
            Table { init, next }
        })
    })
}

/// Each state's shortest distance from the initial one by actions other than
/// `without`, within `bound`. `N` rounds of relaxation: no queue, no order.
fn reference(p: Table, without: Option<u8>, bound: Option<usize>) -> [Option<usize>; N] {
    let mut dist = [None; N];
    dist[usize::from(p.init)] = Some(0);
    for _ in 0..N {
        for s in 0..N {
            let Some(d) = dist[s] else { continue };
            if bound.is_some_and(|b| d >= b) {
                continue;
            }
            for (a, &t) in p.next[s].iter().enumerate() {
                if Some(a as u8) == without {
                    continue;
                }
                let t = usize::from(t);
                if t < N && dist[t].is_none_or(|e| d + 1 < e) {
                    dist[t] = Some(d + 1);
                }
            }
        }
    }
    dist
}

/// Whether `found` is what the reference says of the violating states `bad`
/// (bit `s` set: the state `s` breaks the property).
fn agrees(
    p: Table,
    without: Option<u8>,
    dist: &[Option<usize>; N],
    bad: u8,
    found: Option<&Violation<u8>>,
) -> bool {
    let broken = |s: u8| bad & (1 << s) != 0;
    let least = (0..N as u8)
        .filter(|&s| broken(s))
        .filter_map(|s| dist[usize::from(s)])
        .min();
    let (Some(v), Some(d)) = (found, least) else {
        return found.is_none() && least.is_none();
    };
    let mut vias = BTreeSet::new();
    for a in (0..K as u8).filter(|&a| Some(a) != without) {
        for s in 0..N as u8 {
            if d > 0
                && dist[usize::from(s)] == Some(d - 1)
                && Tab::step(&p, &s, a)
                    .is_some_and(|t| broken(t) && dist[usize::from(t)] == Some(d))
            {
                vias.insert(a);
            }
        }
    }
    let end = v.path.iter().try_fold(p.init, |s, &a| Tab::step(&p, &s, a));
    v.depth == d
        && v.vias == vias
        && v.path.len() == d
        && !v.path.iter().any(|&a| Some(a) == without)
        && end.is_some_and(broken)
}

#[test]
fn every_honest_graph_is_accepted_and_judged_as_the_reference_judges() {
    let mut cases = 0u32;
    let mut violations = 0u32;
    let mut traps = 0u32;
    for p in tables() {
        for without in [None, Some(0), Some(1)] {
            for bound in [None, Some(0), Some(1), Some(2), Some(3)] {
                let at = format!("{p:?} without {without:?} within {bound:?}");
                let dist = reference(p, without, bound);
                let reached = dist.iter().flatten().count();
                let deepest = dist.iter().flatten().copied().max().unwrap();
                let Some(b) = bound else {
                    let c = check(
                        Of::<Tab>(p),
                        without,
                        explore(&Of::<Tab>(p), without.as_ref()),
                    )
                    .unwrap_or_else(|e| panic!("{at}: refused, {e:?}"));
                    assert_eq!(c.states(), reached, "{at}");
                    assert_eq!(c.depth(), deepest, "{at}");
                    let taken: BTreeSet<u8> = (0..K as u8)
                        .filter(|&a| Some(a) != without)
                        .filter(|&a| {
                            (0..N as u8).any(|s| {
                                dist[usize::from(s)].is_some() && Tab::step(&p, &s, a).is_some()
                            })
                        })
                        .collect();
                    assert_eq!(c.taken(), taken, "{at}");
                    for bad in 0..8u8 {
                        let v = c.judge(|_, s| bad & (1 << s) == 0);
                        assert!(
                            agrees(p, without, &dist, bad, v.as_ref()),
                            "{at} bad {bad:03b}: {v:?}"
                        );
                        violations += u32::from(v.is_some());
                    }
                    // Bit `s` of `open`: some run from `s` reaches a goal.
                    // Three rounds close it over three states.
                    for goal in 0..8u8 {
                        let mut open = goal;
                        for _ in 0..N {
                            for s in 0..N as u8 {
                                let onward = (0..K as u8)
                                    .filter(|&a| Some(a) != without)
                                    .filter_map(|a| Tab::step(&p, &s, a))
                                    .any(|t| open & (1 << t) != 0);
                                if onward {
                                    open |= 1 << s;
                                }
                            }
                        }
                        let v = c.trap(|_, s| goal & (1 << s) != 0);
                        assert!(
                            agrees(p, without, &dist, !open & 7, v.as_ref()),
                            "{at} goal {goal:03b}: {v:?}"
                        );
                        traps += u32::from(v.is_some());
                    }
                    cases += 1;
                    continue;
                };
                let w = check_within(
                    Of::<Tab>(p),
                    without,
                    b,
                    explore_within(&Of::<Tab>(p), without.as_ref(), b),
                )
                .unwrap_or_else(|e| panic!("{at}: refused, {e:?}"));
                assert_eq!(w.states(), reached, "{at}");
                for bad in 0..8u8 {
                    let v = w.violation_within(|_, s| bad & (1 << s) == 0);
                    assert!(
                        agrees(p, without, &dist, bad, v.as_ref()),
                        "{at} bad {bad:03b}: {v:?}"
                    );
                    violations += u32::from(v.is_some());
                }
                cases += 1;
            }
        }
    }
    // 3 * 4^6 tables, 3 choices of the action left out, 5 bounds.
    assert_eq!(cases, 184_320);
    // Not vacuous: some whole graph has a trap, and some has none.
    assert!(traps > 0 && traps < 8 * 36_864, "{traps}");
    // The initial state alone breaks 4 of the 8 sets, so at least half.
    assert!(violations >= cases * 4, "{violations} violations judged");
}
