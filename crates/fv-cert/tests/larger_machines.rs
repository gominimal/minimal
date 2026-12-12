//! Sampled machines of eight states and three actions. The exhaustive test
//! covers every machine of three states; this one reaches what three states
//! cannot: a binary search over more than a handful of nodes, runs seven
//! deep, and a marking that needs more rounds than the small test has
//! states. The sample is fixed: the same tables every run.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    missing_docs
)]

use fv_cert::check;
use fv_explore::explore;
use fv_model::{Machine, Of, Violation};
use std::collections::BTreeSet;

const N: usize = 8;
const K: usize = 3;
const TABLES: u32 = 20_000;
const MASKS: u32 = 12;

/// `next[s][a]` is the state after `a` in `s`; `N`: not enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Table {
    next: [[u8; K]; N],
}

#[derive(Debug)]
struct Tab;

impl Machine for Tab {
    type Param = Table;
    type State = u8;
    type Action = u8;
    const NAME: &'static str = "tab";
    const ACTIONS: &'static [u8] = &[0, 1, 2];

    fn init(_: &Table) -> u8 {
        0
    }

    fn step(p: &Table, s: &u8, a: u8) -> Option<u8> {
        let t = *p.next.get(usize::from(*s))?.get(usize::from(a))?;
        (usize::from(t) < N).then_some(t)
    }
}

/// A fixed sequence of numbers: xorshift, from a seed that is never zero.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 11) % n
    }
}

/// Each state's shortest distance from 0 by actions other than `without`.
/// `N` rounds of relaxation: no queue, no order.
fn distances(p: &Table, without: Option<u8>) -> [Option<usize>; N] {
    let mut dist = [None; N];
    dist[0] = Some(0);
    for _ in 0..N {
        for s in 0..N {
            let Some(d) = dist[s] else { continue };
            for a in (0..K as u8).filter(|&a| Some(a) != without) {
                if let Some(t) = Tab::step(p, &(s as u8), a)
                    && dist[usize::from(t)].is_none_or(|e| d + 1 < e)
                {
                    dist[usize::from(t)] = Some(d + 1);
                }
            }
        }
    }
    dist
}

/// Whether `found` is what the reference says of the states in `bad`.
fn agrees(
    p: &Table,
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
                && Tab::step(p, &s, a).is_some_and(|t| broken(t) && dist[usize::from(t)] == Some(d))
            {
                vias.insert(a);
            }
        }
    }
    let end = v.path.iter().try_fold(0u8, |s, &a| Tab::step(p, &s, a));
    v.depth == d
        && v.vias == vias
        && v.path.len() == d
        && !v.path.iter().any(|&a| Some(a) == without)
        && end.is_some_and(broken)
}

#[test]
fn sampled_larger_graphs_are_accepted_and_judged_as_the_reference_judges() {
    let mut numbers = Numbers(0x9E37_79B9_7F4A_7C15);
    let (mut deepest, mut widest, mut traps, mut open, mut slow_marks) = (0, 0, 0u32, 0u32, 0u32);
    for _ in 0..TABLES {
        let mut p = Table { next: [[0; K]; N] };
        // Half the cells lead nowhere, so many graphs are long and thin.
        for cell in p.next.iter_mut().flatten() {
            *cell = if numbers.below(2) == 0 {
                N as u8
            } else {
                numbers.below(N as u64) as u8
            };
        }
        let without = match numbers.below(4) {
            0 => None,
            a => Some((a - 1) as u8),
        };
        let at = format!("{p:?} without {without:?}");
        let dist = distances(&p, without);
        let c = check(
            Of::<Tab>(p),
            without,
            explore(&Of::<Tab>(p), without.as_ref()),
        )
        .unwrap_or_else(|e| panic!("{at}: refused, {e:?}"));
        let reached = dist.iter().flatten().count();
        let depth = dist.iter().flatten().copied().max().unwrap();
        assert_eq!((c.states(), c.depth()), (reached, depth), "{at}");
        deepest = deepest.max(depth);
        widest = widest.max(reached);
        for _ in 0..MASKS {
            let bad = numbers.below(256) as u8;
            let v = c.judge(|_, s| bad & (1 << s) == 0);
            assert!(
                agrees(&p, without, &dist, bad, v.as_ref()),
                "{at} bad {bad:08b}: {v:?}"
            );

            // Bit `s` of `within`: some run from `s` reaches a goal.
            // `N` rounds close it over `N` states.
            let goal = (numbers.below(256) & numbers.below(256)) as u8;
            let mut within = goal;
            let mut rounds = 0;
            for _ in 0..N {
                let before = within;
                for s in 0..N as u8 {
                    let onward = (0..K as u8)
                        .filter(|&a| Some(a) != without)
                        .filter_map(|a| Tab::step(&p, &s, a))
                        .any(|t| before & (1 << t) != 0);
                    if onward {
                        within |= 1 << s;
                    }
                }
                rounds += u32::from(within != before);
            }
            let v = c.trap(|_, s| goal & (1 << s) != 0);
            assert!(
                agrees(&p, without, &dist, !within, v.as_ref()),
                "{at} goal {goal:08b}: {v:?}"
            );
            traps += u32::from(v.is_some());
            open += u32::from(v.is_none());
            slow_marks += u32::from(rounds > 3);
        }
    }
    // The sample reaches what it is for.
    assert_eq!((deepest, widest), (N - 1, N), "a run through every state");
    assert!(
        traps > 1_000 && open > 1_000,
        "{traps} with a trap, {open} with none"
    );
    assert!(
        slow_marks > 100,
        "{slow_marks} markings of more than three rounds"
    );
}
