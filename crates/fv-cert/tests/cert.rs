//! The checker accepts an honest exploration and refuses each way a graph
//! can differ from the reachable set, by a named error.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use fv_cert::{CertError, check, check_within};
use fv_explore::{explore, explore_within};
use fv_model::{Graph, Machine, Model, Node, Of};
use std::cmp::Ordering;
use std::collections::BTreeSet;

/// A counter below `Param`: add one, or double when not zero. A graph of it
/// is in the order of its states, so below 20 node `n` holds the state `n`.
#[derive(Debug)]
struct Counter;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Act {
    Inc,
    Double,
}

fn counter_step(top: u32, s: u32, a: Act) -> Option<u32> {
    let next = match a {
        Act::Inc => s + 1,
        Act::Double if s > 0 => s * 2,
        Act::Double => return None,
    };
    (next < top).then_some(next)
}

impl Machine for Counter {
    type Param = u32;
    type State = u32;
    type Action = Act;
    const NAME: &'static str = "counter";
    const ACTIONS: &'static [Act] = &[Act::Inc, Act::Double];

    fn init(_: &u32) -> u32 {
        0
    }

    fn step(top: &u32, s: &u32, a: Act) -> Option<u32> {
        counter_step(*top, *s, a)
    }
}

const TOP: u32 = 20;

fn whole() -> Graph<u32, Act> {
    explore(&Of::<Counter>(TOP), None)
}

fn refused(g: Graph<u32, Act>) -> Option<CertError<Act>> {
    check(Of::<Counter>(TOP), None, g).err()
}

#[test]
fn an_honest_exploration_is_certified_and_judged() {
    let c = check(Of::<Counter>(TOP), None, whole()).unwrap();
    assert_eq!((c.states(), c.without(), c.model().0), (20, None, TOP));
    assert_eq!(format!("{:?}", c.model()), format!("counter({TOP})"));
    // The deepest are 15 and 19: 1, 2, 3, 6, 7, 14, 15 and 1, 2, 4, 8, 9, 18, 19.
    assert_eq!(c.depth(), 7);
    assert_eq!(c.taken(), BTreeSet::from([Act::Inc, Act::Double]));
    assert_eq!(c.judge(|_, _| true), None);
    // 2 is reached from 1 by either action: both end a shortest breaking run.
    let v = c.judge(|_, s| *s != 2).unwrap();
    assert_eq!(
        (v.depth, v.vias),
        (2, BTreeSet::from([Act::Inc, Act::Double]))
    );
    let end = v.path.iter().try_fold(0, |s, &a| counter_step(TOP, s, a));
    assert_eq!((v.path.len(), end), (2, Some(2)));
    let at_start = c.judge(|_, s| *s != 0).unwrap();
    assert_eq!(
        (at_start.depth, at_start.vias.len(), at_start.path.len()),
        (0, 0, 0)
    );
}

/// 3 and 4 are both three actions deep and both follow 2. Only the edge into
/// the breaking one is a via, and the path ends there.
#[test]
fn only_the_edges_into_a_breaking_state_are_its_vias() {
    let c = check(Of::<Counter>(TOP), None, whole()).unwrap();
    let v = c.judge(|_, s| *s != 4).unwrap();
    assert_eq!((v.depth, v.vias), (3, BTreeSet::from([Act::Double])));
    let end = v.path.iter().try_fold(0, |s, &a| counter_step(TOP, s, a));
    assert_eq!((v.path.len(), end), (3, Some(4)));
}

/// Below 1 the counter cannot move, and below 2 it can only add one: every
/// action that may be taken and never is gets reported, an excluded one not.
#[test]
fn an_action_no_state_enables_is_reported() {
    let c = check(Of::<Counter>(1), None, explore(&Of::<Counter>(1), None)).unwrap();
    assert_eq!(c.taken(), BTreeSet::new());
    let without = Some(Act::Double);
    let c = check(
        Of::<Counter>(1),
        without,
        explore(&Of::<Counter>(1), without.as_ref()),
    )
    .unwrap();
    assert_eq!(c.taken(), BTreeSet::new());
    let c = check(Of::<Counter>(2), None, explore(&Of::<Counter>(2), None)).unwrap();
    assert_eq!(c.taken(), BTreeSet::from([Act::Inc]));
}

#[test]
fn an_excluded_action_is_never_taken() {
    let without = Some(Act::Double);
    let c = check(
        Of::<Counter>(TOP),
        without,
        explore(&Of::<Counter>(TOP), without.as_ref()),
    )
    .unwrap();
    assert_eq!(
        (c.states(), c.depth(), c.without()),
        (20, 19, without.as_ref())
    );
    let v = c.judge(|_, s| *s != 2).unwrap();
    assert_eq!(v.vias, BTreeSet::from([Act::Inc]));
    // A graph that took the excluded action is refused: 4 was doubled from 2.
    assert_eq!(
        check(Of::<Counter>(TOP), without, whole()).err(),
        Some(CertError::ParentAction { node: 4 })
    );
}

/// A bounded result shows a violation within its bound, and says nothing of
/// what lies past it.
#[test]
fn a_bounded_exploration_is_certified_to_the_callers_bound() {
    let g = explore_within(&Of::<Counter>(TOP), None, 3);
    let w = check_within(Of::<Counter>(TOP), None, 3, g).unwrap();
    // Within three actions: 0, 1, 2, 3, and 4 by doubling 2.
    assert_eq!((w.states(), w.bound()), (5, 3));
    assert_eq!(w.violation_within(|_, s| *s != 4).unwrap().depth, 3);
    assert_eq!(w.violation_within(|_, s| *s != 5), None);
    let without = Some(Act::Double);
    let g = explore_within(&Of::<Counter>(TOP), without.as_ref(), 3);
    let w = check_within(Of::<Counter>(TOP), without, 3, g).unwrap();
    assert_eq!(w.states(), 4);
}

/// The caller names the bound, not the graph: a search that stopped at three
/// actions is neither the whole set nor the set within four, and it reaches
/// past a bound of two.
#[test]
fn a_search_that_stopped_early_is_refused() {
    let short = || explore_within(&Of::<Counter>(TOP), None, 3);
    assert!(matches!(
        refused(short()),
        Some(CertError::NotClosed { .. })
    ));
    assert!(matches!(
        check_within(Of::<Counter>(TOP), None, 4, short()).err(),
        Some(CertError::NotClosed { .. })
    ));
    assert!(matches!(
        check_within(Of::<Counter>(TOP), None, 2, short()).err(),
        Some(CertError::PastBound { .. })
    ));
    // Only the initial state, the smallest graph a bound of 0 would pass.
    let lone = Graph {
        nodes: vec![Node {
            state: 0,
            parent: None,
            depth: 0,
        }],
    };
    assert_eq!(
        refused(lone),
        Some(CertError::NotClosed {
            node: 0,
            action: Act::Inc
        })
    );
}

#[test]
fn a_dropped_state_is_refused() {
    let mut g = whole();
    g.nodes.pop();
    assert_eq!(
        refused(g),
        Some(CertError::NotClosed {
            node: 18,
            action: Act::Inc
        })
    );
    let mut g = whole();
    g.nodes.remove(0);
    assert_eq!(refused(g), Some(CertError::BadInit));
}

#[test]
fn an_added_state_is_refused() {
    let with = |n: Node<u32, Act>| {
        let mut g = whole();
        g.nodes.push(n);
        refused(g)
    };
    let (parent, depth) = (Some((0, Act::Inc)), 1);
    assert_eq!(
        with(Node {
            state: 99,
            parent,
            depth
        }),
        Some(CertError::ParentReplay { node: 20 })
    );
    assert_eq!(
        with(Node {
            state: 99,
            parent: None,
            depth: 0
        }),
        Some(CertError::SecondRoot { node: 20 })
    );
    assert_eq!(
        with(Node {
            state: 99,
            parent: Some((99, Act::Inc)),
            depth
        }),
        Some(CertError::ParentMissing { node: 20 })
    );
    assert_eq!(
        with(Node {
            state: 3,
            parent,
            depth
        }),
        Some(CertError::NotSorted { node: 20 })
    );
    let mut g = whole();
    g.nodes.insert(4, g.nodes[3]);
    assert_eq!(refused(g), Some(CertError::Duplicate { node: 4 }));
}

#[test]
fn a_wrong_depth_is_refused() {
    let mut g = whole();
    g.nodes[6].depth += 1;
    assert_eq!(refused(g), Some(CertError::ParentDepth { node: 6 }));
    let mut g = whole();
    g.nodes[1].depth = 0;
    assert_eq!(refused(g), Some(CertError::ParentDepth { node: 1 }));
    // A parent that replays but is not a shortest way in: 4 from 3, not by
    // doubling 2. Below 5 nothing follows 4, so only the closing check sees it.
    let mut g = explore(&Of::<Counter>(5), None);
    g.nodes[4].parent = Some((3, Act::Inc));
    g.nodes[4].depth = g.nodes[3].depth + 1;
    assert_eq!(
        check(Of::<Counter>(5), None, g).err(),
        Some(CertError::NotShortest {
            node: 2,
            action: Act::Double
        })
    );
}

#[test]
fn a_wrong_initial_state_is_refused() {
    let mut g = whole();
    g.nodes[0].parent = Some((1, Act::Inc));
    assert_eq!(refused(g), Some(CertError::BadInit));
    let mut g = whole();
    g.nodes[0].depth = 1;
    assert_eq!(refused(g), Some(CertError::BadInit));
    assert_eq!(
        refused(Graph { nodes: Vec::new() }),
        Some(CertError::BadInit)
    );
}

/// The counter as a model that lists what it is told to.
#[derive(Clone, Debug)]
struct Listing(&'static [Act]);

impl Model for Listing {
    type State = u32;
    type Action = Act;

    fn init(&self) -> u32 {
        0
    }

    fn actions(&self, _: &u32, actions: &mut Vec<Act>) {
        actions.extend_from_slice(self.0);
    }

    fn step(&self, s: &u32, a: &Act) -> Option<u32> {
        counter_step(TOP, *s, *a)
    }
}

/// With no action every property of the initial state would pass. A list
/// that repeats an action, or is in another order, is the same model.
#[test]
fn a_model_that_lists_no_action_is_refused() {
    let none = Listing(&[]);
    assert_eq!(
        check(none.clone(), None, explore(&none, None)).err(),
        Some(CertError::Actions)
    );
    for list in [
        &[Act::Inc, Act::Inc, Act::Double][..],
        &[Act::Double, Act::Inc],
    ] {
        let model = Listing(list);
        let c = check(model.clone(), None, explore(&model, None)).unwrap();
        assert_eq!((c.states(), c.depth()), (20, 7));
        assert_eq!(c.judge(|_, s| *s != 4).unwrap().depth, 3);
    }
}

/// A state whose order ignores a field its equality compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Flagged {
    n: u8,
    flag: bool,
}

impl Ord for Flagged {
    fn cmp(&self, other: &Self) -> Ordering {
        self.n.cmp(&other.n)
    }
}

impl PartialOrd for Flagged {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Raise {
    Plain,
    WithFlag,
}

/// From 0, one action reaches 1 and the other reaches 1 with the flag set.
#[derive(Debug)]
struct Ghost;

impl Machine for Ghost {
    type Param = ();
    type State = Flagged;
    type Action = Raise;
    const NAME: &'static str = "ghost";
    const ACTIONS: &'static [Raise] = &[Raise::Plain, Raise::WithFlag];

    fn init((): &()) -> Flagged {
        Flagged { n: 0, flag: false }
    }

    fn step((): &(), s: &Flagged, a: Raise) -> Option<Flagged> {
        (s.n == 0).then_some(Flagged {
            n: 1,
            flag: a == Raise::WithFlag,
        })
    }
}

/// An order that calls two different states equal cannot hide one of them: a
/// graph without the flagged state is not closed, and the honest graph, which
/// holds both, is refused as unsorted.
#[test]
fn an_order_that_disagrees_with_equality_is_refused() {
    let plain = |n, parent, depth| Node {
        state: Flagged { n, flag: false },
        parent,
        depth,
    };
    let forged = Graph {
        nodes: vec![plain(0, None, 0), plain(1, Some((0, Raise::Plain)), 1)],
    };
    assert_eq!(
        check(Of::<Ghost>(()), None, forged).err(),
        Some(CertError::NotClosed {
            node: 0,
            action: Raise::WithFlag
        })
    );
    let honest = explore(&Of::<Ghost>(()), None);
    assert_eq!(honest.nodes.len(), 3);
    assert_eq!(
        check(Of::<Ghost>(()), None, honest).err(),
        Some(CertError::NotSorted { node: 2 })
    );
}

/// An action whose equality ignores a field `step` reads.
#[derive(Clone, Copy, Debug)]
struct Masked {
    hidden: bool,
}

impl PartialEq for Masked {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Masked {}

impl PartialOrd for Masked {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Masked {
    fn cmp(&self, _: &Self) -> Ordering {
        Ordering::Equal
    }
}

/// From 0, the listed action gives 1 and its hidden twin gives 2.
#[derive(Debug)]
struct Twin;

impl Machine for Twin {
    type Param = ();
    type State = u8;
    type Action = Masked;
    const NAME: &'static str = "twin";
    const ACTIONS: &'static [Masked] = &[Masked { hidden: false }];

    fn init((): &()) -> u8 {
        0
    }

    fn step((): &(), s: &u8, a: Masked) -> Option<u8> {
        (*s == 0).then_some(if a.hidden { 2 } else { 1 })
    }
}

/// A graph cannot bring a step the model's list does not take, even by an
/// action that compares equal to a listed one: the replay is of the listed
/// action, so the state only the hidden twin reaches is refused.
#[test]
fn an_action_equal_to_a_listed_one_is_replayed_as_the_listed_one() {
    let node = |state, hidden| Node {
        state,
        parent: (state != 0).then_some((0, Masked { hidden })),
        depth: usize::from(state != 0),
    };
    let forged = Graph {
        nodes: vec![node(0, false), node(1, false), node(2, true)],
    };
    assert_eq!(
        check(Of::<Twin>(()), None, forged).err(),
        Some(CertError::ParentReplay { node: 2 })
    );
    let honest = check(Of::<Twin>(()), None, explore(&Of::<Twin>(()), None)).unwrap();
    assert_eq!(honest.states(), 2);
}
