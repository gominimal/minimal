//! A model compared with a specification through a view: a counter against
//! a light, with the answers worked out by hand, and then every model of
//! three states against every specification of two under every view, with
//! the answer and what it is claimed to mean both taken from a reference
//! that shares no code with the checker.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    missing_docs
)]

use fv_cert::{Departure, check};
use fv_explore::explore;
use fv_model::{Machine, Of};

const N: usize = 3;
const K: usize = 2;
/// A cell that enables nothing.
const X: u8 = 3;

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

fn departure(model: Table, spec: Table, view: [u8; N]) -> Option<Departure<u8>> {
    let m = Of::<Tab>(model);
    let c = check(m, None, explore(&m, None)).unwrap();
    c.departure(&Of::<Tab>(spec), |s| view[usize::from(*s)])
}

/// Counts 0 to 2. Action 0 adds one; action 1 clears from above 0.
const COUNTER: Table = Table {
    init: 0,
    next: [[1, X], [2, 0], [X, 0]],
};
/// Off (0) or on (1). Action 0 turns it on, action 1 off.
const LIGHT: Table = Table {
    init: 0,
    next: [[1, X], [X, 0], [X, X]],
};
/// A light that never goes off.
const LATCH: Table = Table {
    init: 0,
    next: [[1, X], [X, X], [X, X]],
};
/// On when the count is above 0.
const LIT: [u8; N] = [0, 1, 1];

#[test]
fn a_counter_is_a_light_that_is_on_above_zero() {
    // 1 to 2 changes nothing the view shows.
    assert_eq!(departure(COUNTER, LIGHT, LIT), None);
}

#[test]
fn a_counter_is_not_a_latch() {
    // After one step up, the clear turns the latch off.
    let Some(Departure::Step(found)) = departure(COUNTER, LATCH, LIT) else {
        panic!("the counter is taken for a latch");
    };
    assert_eq!((found.depth, found.path.as_slice()), (1, [0].as_slice()));
}

#[test]
fn a_counter_that_never_clears_is_a_latch_and_a_light() {
    let up_only = Table {
        init: 0,
        next: [[1, X], [2, X], [X, X]],
    };
    assert_eq!(departure(up_only, LATCH, LIT), None);
    assert_eq!(departure(up_only, LIGHT, LIT), None);
}

#[test]
fn a_view_that_starts_the_light_on_is_refused_at_the_start() {
    assert_eq!(departure(COUNTER, LIGHT, [1, 0, 0]), Some(Departure::Init));
}

#[test]
fn a_model_is_itself_under_the_view_that_changes_nothing() {
    assert_eq!(departure(COUNTER, COUNTER, [0, 1, 2]), None);
}

/// The states `p` reaches, with the least number of steps to each.
fn reach(p: Table) -> [Option<usize>; N] {
    let mut dist = [None; N];
    dist[usize::from(p.init)] = Some(0);
    for _ in 0..N {
        for s in 0..N {
            let Some(d) = dist[s] else { continue };
            for &t in &p.next[s] {
                let t = usize::from(t);
                if t < N && dist[t].is_none_or(|e| d + 1 < e) {
                    dist[t] = Some(d + 1);
                }
            }
        }
    }
    dist
}

/// Whether `s` has a step in `p` that the view shows and `q` does not take.
fn outside(p: Table, q: Table, view: [u8; N], s: usize) -> bool {
    (0..K).any(|a| {
        let t = usize::from(p.next[s][a]);
        t < N && view[s] != view[t] && (0..K).all(|b| q.next[usize::from(view[s])][b] != view[t])
    })
}

#[test]
fn every_small_model_against_every_small_specification() {
    // Models: every table of three states that starts in state 0.
    // Specifications: every table of two states (the third enables nothing).
    // Views: every way to send three states to two.
    let (mut same, mut init, mut step) = (0u32, 0u32, 0u32);
    for code in 0..4u32.pow((N * K) as u32) {
        let mut next = [[0u8; K]; N];
        let mut rest = code;
        for cell in next.iter_mut().flatten() {
            *cell = (rest % 4) as u8;
            rest /= 4;
        }
        let p = Table { init: 0, next };
        let m = Of::<Tab>(p);
        let c = check(m, None, explore(&m, None)).unwrap();
        let reached = reach(p);
        for spec_code in 0..2 * 3u32.pow(4) {
            let mut rest = spec_code / 2;
            let mut next = [[X; K]; N];
            for cell in next.iter_mut().take(2).flatten() {
                *cell = [0, 1, X][(rest % 3) as usize];
                rest /= 3;
            }
            let q = Table {
                init: (spec_code % 2) as u8,
                next,
            };
            let spec_reached = reach(q);
            for view_code in 0..8u8 {
                let view = [view_code & 1, (view_code >> 1) & 1, (view_code >> 2) & 1];
                let said = c.departure(&Of::<Tab>(q), |s| view[usize::from(*s)]);
                let least = (0..N)
                    .filter(|s| outside(p, q, view, *s))
                    .filter_map(|s| reached[s])
                    .min();
                match (&said, view[0] != q.init, least) {
                    (Some(Departure::Init), true, _) => init += 1,
                    (Some(Departure::Step(found)), false, Some(depth)) => {
                        assert_eq!(found.depth, depth, "{p:?} {q:?} {view:?}");
                        let end = found
                            .path
                            .iter()
                            .fold(0usize, |s, a| usize::from(p.next[s][usize::from(*a)]));
                        assert!(outside(p, q, view, end), "{p:?} {q:?} {view:?}");
                        step += 1;
                    }
                    (None, false, None) => {
                        // What the answer is claimed to mean.
                        for s in 0..N {
                            if reached[s].is_some() {
                                assert!(
                                    spec_reached[usize::from(view[s])].is_some(),
                                    "{p:?} {q:?} {view:?}: state {s}"
                                );
                            }
                        }
                        same += 1;
                    }
                    _ => panic!("{p:?} {q:?} {view:?}: said {said:?}, least {least:?}"),
                }
            }
        }
    }
    assert_eq!(same + init + step, 4096 * 162 * 8);
    // The view sends state 0 to the specification's initial state half the time.
    assert_eq!(init, 4096 * 162 * 4);
    assert!(same > 0 && step > 0);
}
