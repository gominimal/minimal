//! Bounded proofs of the checker, for every machine of `N` states and `K`
//! actions and every list of at most `L` nodes.
//!
//! The machine is data: a transition table Kani chooses. The list is any
//! bytes at all: nothing is assumed about what an explorer wrote. The
//! specification, [`reference`], shares no code with the checker.
#![allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    missing_docs
)]

use crate::{check_nodes, is_last, least_broken, mark_round, path_to, starts_apart, steps_outside};
use fv_model::{Machine, Node, Of};

const N: usize = 3;
const K: usize = 2;
/// Room for every state and one node more.
const L: usize = N + 1;

/// `next[s][a]` is the state after `a` in `s`; `N` or above: not enabled.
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

fn any_table() -> Table {
    let t = Table {
        init: kani::any(),
        next: kani::any(),
    };
    kani::assume(usize::from(t.init) < N);
    t
}

fn any_nodes() -> ([Node<u8, u8>; L], usize) {
    let nodes = core::array::from_fn(|_| Node {
        state: kani::any(),
        parent: if kani::any() {
            Some((kani::any(), kani::any()))
        } else {
            None
        },
        depth: kani::any(),
    });
    let len: usize = kani::any();
    kani::assume(len <= L);
    (nodes, len)
}

/// Each state's shortest distance from the initial one by actions other than
/// `without`, within `bound`. `N` rounds of relaxation: no queue, no order.
fn reference(p: &Table, without: Option<u8>, bound: Option<usize>) -> [Option<usize>; N] {
    let mut dist = [None; N];
    dist[usize::from(p.init)] = Some(0);
    for _ in 0..N {
        for s in 0..N {
            let Some(d) = dist[s] else { continue };
            if bound.is_some_and(|b| d >= b) {
                continue;
            }
            for a in 0..K {
                if Some(a as u8) == without {
                    continue;
                }
                let t = usize::from(p.next[s][a]);
                if t < N && dist[t].is_none_or(|e| d + 1 < e) {
                    dist[t] = Some(d + 1);
                }
            }
        }
    }
    dist
}

/// C1: an accepted list is exactly the states reachable within the caller's
/// bound, each once, at its shortest depth.
#[kani::proof]
#[kani::unwind(6)]
fn an_accepted_list_is_the_reachable_set() {
    let p = any_table();
    let without: Option<u8> = kani::any();
    let bound: Option<usize> = kani::any();
    let (all, len) = any_nodes();
    let nodes = &all[..len];
    if check_nodes(&Of::<Tab>(p), without.as_ref(), bound, nodes).is_err() {
        return;
    }
    let dist = reference(&p, without, bound);
    for n in nodes {
        let s = usize::from(n.state);
        assert!(s < N, "a node that is no state");
        assert!(dist[s] == Some(n.depth), "reachable, at its shortest depth");
    }
    for (i, x) in nodes.iter().enumerate() {
        for y in nodes.iter().skip(i + 1) {
            assert!(x.state != y.state, "no state twice");
        }
    }
    let reached = dist.iter().filter(|d| d.is_some()).count();
    assert!(nodes.len() == reached, "no reachable state missing");
    kani::cover!(nodes.len() == N, "every state accepted");
    kani::cover!(nodes.iter().any(|n| n.depth >= 2), "two levels deep");
    kani::cover!(
        bound.is_some() && reached < N,
        "a bound or the table cuts the set"
    );
}

/// The least depth at which the reference reaches a state in `bad`.
fn least_bad(dist: &[Option<usize>; N], broken: impl Fn(u8) -> bool) -> Option<usize> {
    let mut least: Option<usize> = None;
    for s in 0..N {
        if let Some(d) = dist[s]
            && broken(s as u8)
            && least.is_none_or(|l| d < l)
        {
            least = Some(d);
        }
    }
    least
}

/// C2: on an accepted list, the judge's depth is the least depth of a
/// violating state, and its last actions are the last action of every
/// shortest violating run and no other.
#[kani::proof]
#[kani::unwind(6)]
fn the_judge_names_the_least_depth_and_every_last_action() {
    let p = any_table();
    let without: Option<u8> = kani::any();
    let bound: Option<usize> = kani::any();
    let (all, len) = any_nodes();
    let nodes = &all[..len];
    if check_nodes(&Of::<Tab>(p), without.as_ref(), bound, nodes).is_err() {
        return;
    }
    // Bit `s` set: the state `s` breaks the property.
    let bad: u8 = kani::any();
    let broken = |s: u8| s < 8 && bad & (1 << s) != 0;
    let dist = reference(&p, without, bound);
    let least = least_bad(&dist, broken);
    let found = least_broken::<Of<Tab>>(nodes, &|s: &u8| broken(*s));
    assert!(found == least, "the least depth, or none");
    kani::cover!(least.is_none() && len == N, "nothing reachable breaks it");
    let Some(d) = least else { return };
    for a in 0..K as u8 {
        let mut last = false;
        if d > 0 && Some(a) != without {
            for s in 0..N {
                if dist[s] == Some(d - 1)
                    && let Some(t) = Tab::step(&p, &(s as u8), a)
                    && broken(t)
                    && dist[usize::from(t)] == Some(d)
                {
                    last = true;
                }
            }
        }
        let said = is_last(&Of::<Tab>(p), without.as_ref(), nodes, d, &a, &|s: &u8| {
            broken(*s)
        });
        assert!(said == last, "every last action, and no other");
        kani::cover!(a == 1 && said && d == 2, "the second action, two deep");
    }
    kani::cover!(d == 0, "the initial state breaks it");
}

/// C3: on an accepted list, the judge's path has the least depth's length
/// and replays from the initial state to a violating state.
#[kani::proof]
#[kani::unwind(6)]
fn the_judges_path_replays_to_a_violation() {
    let p = any_table();
    let without: Option<u8> = kani::any();
    let bound: Option<usize> = kani::any();
    let (all, len) = any_nodes();
    let nodes = &all[..len];
    if check_nodes(&Of::<Tab>(p), without.as_ref(), bound, nodes).is_err() {
        return;
    }
    let bad: u8 = kani::any();
    let broken = |s: u8| s < 8 && bad & (1 << s) != 0;
    let Some(d) = least_broken::<Of<Tab>>(nodes, &|s: &u8| broken(*s)) else {
        return;
    };
    let path = path_to(&Of::<Tab>(p), nodes, d, &|s: &u8| broken(*s));
    assert!(path.len() == d, "a path of that length");
    let mut end = Some(p.init);
    for &a in &path {
        assert!(Some(a) != without, "never the action left out");
        end = end.and_then(|s| Tab::step(&p, &s, a));
    }
    assert!(end.is_some_and(broken), "the path replays to a violation");
    kani::cover!(d == 2, "a violation two deep");
}

/// C4: on an accepted whole list, one round of marking gives each node a
/// mark exactly when it had one or some state one step from it, by an action
/// other than the one left out, had one; and it says a node joined exactly
/// when one did. The marks it starts from are any at all.
#[kani::proof]
#[kani::unwind(6)]
fn a_round_marks_exactly_the_nodes_one_step_from_a_mark() {
    let p = any_table();
    let without: Option<u8> = kani::any();
    let (all, len) = any_nodes();
    let nodes = &all[..len];
    if check_nodes(&Of::<Tab>(p), without.as_ref(), None, nodes).is_err() {
        return;
    }
    let marked: [bool; L] = kani::any();
    let mut next = [false; L];
    let joined = mark_round(
        &Of::<Tab>(p),
        without.as_ref(),
        nodes,
        &marked[..len],
        &mut next[..len],
    );
    let mut any_joined = false;
    for (i, n) in nodes.iter().enumerate() {
        // The reference: a scan of the list for each successor's node.
        let mut steps_in = false;
        for a in 0..K as u8 {
            if Some(a) != without
                && let Some(t) = Tab::step(&p, &n.state, a)
            {
                for (j, to) in nodes.iter().enumerate() {
                    steps_in |= to.state == t && marked[j];
                }
            }
        }
        assert!(
            next[i] == (marked[i] || steps_in),
            "marked exactly when it was or is one step from a mark"
        );
        any_joined |= next[i] && !marked[i];
        kani::cover!(!marked[i] && steps_in, "a node joins");
        kani::cover!(!marked[i] && !steps_in && len == N, "a node stays out");
    }
    assert!(joined == any_joined, "says whether a node joined");
    kani::cover!(len == N && !joined, "a round in which none joins");
}

/// C5: a state is said to step outside the specification exactly when some
/// action enabled in it, other than the one left out, changes the view and
/// is not a step of the specification from the one view to the other; and
/// the two are said to start apart exactly when the view of the one's
/// initial state is not the other's. The model, the specification and the
/// view are any at all.
#[kani::proof]
#[kani::unwind(6)]
fn a_state_steps_outside_exactly_when_a_step_is_not_the_specifications() {
    let p = any_table();
    let q = any_table();
    let without: Option<u8> = kani::any();
    let seen: [u8; N] = kani::any();
    kani::assume(seen.iter().all(|v| usize::from(*v) < N));
    let view = |s: &u8| seen[usize::from(*s)];
    let s: u8 = kani::any();
    kani::assume(usize::from(s) < N);
    let mut outside = false;
    for a in 0..K as u8 {
        if Some(a) == without {
            continue;
        }
        let Some(t) = Tab::step(&p, &s, a) else {
            continue;
        };
        let (from, to) = (seen[usize::from(s)], seen[usize::from(t)]);
        let mut matched = from == to;
        for b in 0..K as u8 {
            matched |= Tab::step(&q, &from, b) == Some(to);
        }
        outside |= !matched;
        kani::cover!(from != to && matched, "a step of the specification");
        kani::cover!(from == to && s != t, "a step the view does not show");
    }
    let said = steps_outside(&Of::<Tab>(p), without.as_ref(), &Of::<Tab>(q), &view, &s);
    assert!(
        said == outside,
        "outside exactly when a step is neither hidden by the view nor the specification's"
    );
    let apart = starts_apart(&Of::<Tab>(p), &Of::<Tab>(q), &view);
    assert!(
        apart == (seen[usize::from(p.init)] != q.init),
        "apart exactly when the initial states differ under the view"
    );
    kani::cover!(said, "a step outside");
    kani::cover!(
        !said && without.is_some(),
        "the only step outside is left out"
    );
    kani::cover!(apart, "the initial states differ");
}
