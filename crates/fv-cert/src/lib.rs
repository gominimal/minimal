//! The certificate checker: is an explorer's graph exactly the reachable set?
//!
//! THEOREM (intended): if [`check`] returns `Ok(c)`, the states of `c` are
//! exactly the states reachable from the model's `init` by its `step` without the
//! action `without`, each once, and each state's depth is the length of the
//! shortest run to it. If [`check_within`] returns `Ok(w)` for a bound `d`,
//! the same holds of the states within `d` actions.
//!
//! [`Certified::trap`] marks, on a whole set only, the states from which a
//! goal is in reach, and judges the rest as violations: a state within a
//! bound may have successors the set does not hold. One round of the marking
//! has a bounded Kani harness (`proofs.rs`); the loop around it is four lines,
//! argued where it stands and compared with a reference for every small
//! machine.
//!
//! [`Certified::departure`] compares the model with a second one, a
//! specification, through a view of its states, on a whole set only: is
//! every step either no change to the view or a step of the specification
//! between the two views. The test of one state has a bounded Kani harness;
//! it is put together with the judge and compared with a reference for every
//! small machine.
//!
//! The harnesses of `proofs.rs` are for machines of three states and two
//! actions. No CI lane of this repository runs them: `cargo kani -p fv-cert`
//! does.
//!
//! The caller names the bound. A graph cannot choose one for itself, and only
//! a complete result ([`Certified`]) can say that a property holds.
//!
//! Why the checks give it, with "level k" for the states whose shortest run
//! takes k actions:
//! - *Nothing extra, and no depth too small.* Every node but the initial one
//!   has a parent exactly one level shallower whose step replays to it, and
//!   only the initial state is at depth 0. Following parents is a real run
//!   from the initial state, as long as the node's depth. So every node is
//!   reachable, and its recorded depth is at least its shortest.
//! - *Nothing missing, and no depth too large.* By induction on k: every
//!   state of level k (within the bound) is a node, recorded at depth k. The
//!   initial state is. A state of level k + 1 follows some state of level k,
//!   which is a node at depth k below the bound, so the closing check finds
//!   the successor among the nodes, at depth at most k + 1. By the first
//!   point its depth is at least k + 1.
//!
//! The nodes must be in strictly increasing order of state, so a state is
//! found by binary search, and every find is confirmed with `==`.
//!
//! What no check here can see, and [`fv_model::Model`] therefore requires:
//! `init`, `actions` and `step` are functions of their arguments alone; `Eq`
//! on the state compares every field; `Ord` on the state is total and
//! transitive; `actions` leaves out no action `step` takes. Under a lawful
//! `Ord` the strict order makes every node a different state. With an action
//! missing from `actions` every result is of the model that has only the
//! listed ones.

use fv_model::{Expectation, Graph, Model, NodeOf, Violation};
use std::collections::BTreeSet;

#[cfg(kani)]
mod proofs;

/// Why a graph is not the reachable set. `node` is an index into the graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    missing_docs,
    reason = "each variant's own line says what its fields name"
)]
pub enum CertError<A> {
    /// The model lists no action in its initial state.
    Actions,
    /// The node's state is the same as the one before it.
    Duplicate { node: usize },
    /// The node's state does not come after the one before it.
    NotSorted { node: usize },
    /// The initial state is not a node at depth 0 with no parent.
    BadInit,
    /// A node other than the initial state has no parent.
    SecondRoot { node: usize },
    /// The parent index names no node.
    ParentMissing { node: usize },
    /// The parent is not exactly one level shallower.
    ParentDepth { node: usize },
    /// The parent's action is the excluded one, or not one the model lists
    /// in the parent's state.
    ParentAction { node: usize },
    /// The parent's step by that action does not give this state.
    ParentReplay { node: usize },
    /// A node lies deeper than the bound.
    PastBound { node: usize },
    /// A successor of `node` by `action` is not in the graph.
    NotClosed { node: usize, action: A },
    /// A successor of `node` by `action` is recorded more than one level
    /// below it.
    NotShortest { node: usize, action: A },
}

type Nodes<M> = [NodeOf<M>];

/// The node holding `s`, found by order and confirmed by equality.
fn find<'a, M: Model>(nodes: &'a Nodes<M>, s: &M::State) -> Option<(usize, &'a NodeOf<M>)> {
    let at = nodes.binary_search_by(|n| n.state.cmp(s)).ok()?;
    nodes.get(at).filter(|n| n.state == *s).map(|n| (at, n))
}

/// Every check, for a complete graph (`bound` is `None`) or a bounded one.
fn check_nodes<M: Model>(
    m: &M,
    without: Option<&M::Action>,
    bound: Option<usize>,
    nodes: &Nodes<M>,
) -> Result<(), CertError<M::Action>> {
    let mut actions = Vec::new();
    for (before, (a, b)) in nodes.iter().zip(nodes.iter().skip(1)).enumerate() {
        let node = before + 1;
        if a.state == b.state {
            return Err(CertError::Duplicate { node });
        }
        if a.state >= b.state {
            return Err(CertError::NotSorted { node });
        }
    }
    let start = m.init();
    m.actions(&start, &mut actions);
    if actions.is_empty() {
        return Err(CertError::Actions);
    }
    let Some((root, _)) = find::<M>(nodes, &start) else {
        return Err(CertError::BadInit);
    };
    for (node, n) in nodes.iter().enumerate() {
        if bound.is_some_and(|b| n.depth > b) {
            return Err(CertError::PastBound { node });
        }
        if node == root {
            if n.parent.is_some() || n.depth != 0 {
                return Err(CertError::BadInit);
            }
            continue;
        }
        let Some((from, a)) = &n.parent else {
            return Err(CertError::SecondRoot { node });
        };
        let Some(parent) = nodes.get(*from) else {
            return Err(CertError::ParentMissing { node });
        };
        if parent.depth.checked_add(1) != Some(n.depth) {
            return Err(CertError::ParentDepth { node });
        }
        // The replay is of the listed action, never of the graph's own
        // value: a graph cannot bring a step the model does not list.
        actions.clear();
        m.actions(&parent.state, &mut actions);
        let listed = actions.iter().find(|x| *x == a);
        let Some(listed) = listed.filter(|_| Some(a) != without) else {
            return Err(CertError::ParentAction { node });
        };
        if m.step(&parent.state, listed).as_ref() != Some(&n.state) {
            return Err(CertError::ParentReplay { node });
        }
    }
    for (node, n) in nodes.iter().enumerate() {
        if bound.is_some_and(|b| n.depth >= b) {
            continue;
        }
        actions.clear();
        m.actions(&n.state, &mut actions);
        for action in &actions {
            if Some(action) == without {
                continue;
            }
            let Some(next) = m.step(&n.state, action) else {
                continue;
            };
            let action = action.clone();
            let Some((_, found)) = find::<M>(nodes, &next) else {
                return Err(CertError::NotClosed { node, action });
            };
            if found.depth > n.depth.saturating_add(1) {
                return Err(CertError::NotShortest { node, action });
            }
        }
    }
    Ok(())
}

/// The least depth of a node whose state is `broken`.
fn least_broken<M: Model>(nodes: &Nodes<M>, broken: &impl Fn(&M::State) -> bool) -> Option<usize> {
    let mut least: Option<usize> = None;
    for n in nodes {
        if broken(&n.state) && least.is_none_or(|l| n.depth < l) {
            least = Some(n.depth);
        }
    }
    least
}

/// Whether `a`, taken in some node one level above `depth`, gives a `broken`
/// node at `depth`.
fn is_last<M: Model>(
    m: &M,
    without: Option<&M::Action>,
    nodes: &Nodes<M>,
    depth: usize,
    a: &M::Action,
    broken: &impl Fn(&M::State) -> bool,
) -> bool {
    if Some(a) == without {
        return false;
    }
    for n in nodes {
        if n.depth.checked_add(1) != Some(depth) {
            continue;
        }
        let hit = m
            .step(&n.state, a)
            .and_then(|next| find::<M>(nodes, &next))
            .is_some_and(|(_, next)| next.depth == depth && broken(&next.state));
        if hit {
            return true;
        }
    }
    false
}

/// The run the parents record to the first `broken` node at `depth`.
fn path_to<M: Model>(
    m: &M,
    nodes: &Nodes<M>,
    depth: usize,
    broken: &impl Fn(&M::State) -> bool,
) -> Vec<M::Action> {
    let mut path = Vec::new();
    let mut actions = Vec::new();
    let mut at = nodes.iter().find(|n| n.depth == depth && broken(&n.state));
    while let Some((from, a)) = at.and_then(|n| n.parent.as_ref()) {
        at = nodes.get(*from);
        // The listed action, as the replay in `check_nodes` took it.
        actions.clear();
        if let Some(parent) = at {
            m.actions(&parent.state, &mut actions);
        }
        path.push(actions.iter().find(|x| *x == a).unwrap_or(a).clone());
    }
    path.reverse();
    path
}

/// The shortest runs in `nodes` to a state where `holds` is false: the three
/// functions above, put together. The proofs are of those three.
fn violation<M: Model>(
    m: &M,
    without: Option<&M::Action>,
    nodes: &Nodes<M>,
    holds: impl Fn(&M, &M::State) -> bool,
) -> Option<Violation<M::Action>> {
    let broken = |s: &M::State| !holds(m, s);
    let depth = least_broken::<M>(nodes, &broken)?;
    // Every action some state lists is a candidate for a last action.
    let mut listed = Vec::new();
    for n in nodes {
        m.actions(&n.state, &mut listed);
    }
    let vias: BTreeSet<M::Action> = listed
        .into_iter()
        .collect::<BTreeSet<M::Action>>()
        .into_iter()
        .filter(|a| is_last::<M>(m, without, nodes, depth, a, &broken))
        .collect();
    let path = path_to::<M>(m, nodes, depth, &broken);
    Some(Violation { depth, vias, path })
}

/// One round of marking. `next` gets, for each node, whether `marked` holds
/// it already or holds a node one step from it by an action other than
/// `without`. Answers whether a node joined. `nodes` must be a whole
/// reachable set: every successor is then a node.
fn mark_round<M: Model>(
    m: &M,
    without: Option<&M::Action>,
    nodes: &Nodes<M>,
    marked: &[bool],
    next: &mut [bool],
) -> bool {
    let mut actions = Vec::new();
    let mut joined = false;
    for ((n, &was), slot) in nodes.iter().zip(marked).zip(next.iter_mut()) {
        actions.clear();
        m.actions(&n.state, &mut actions);
        let steps_in = actions.iter().any(|a| {
            Some(a) != without
                && m.step(&n.state, a)
                    .and_then(|after| find::<M>(nodes, &after))
                    .is_some_and(|(to, _)| marked.get(to).copied().unwrap_or(false))
        });
        *slot = was || steps_in;
        joined |= !was && steps_in;
    }
    joined
}

/// For each node, whether some run from it reaches a state that is a `goal`.
///
/// The goals are marked, then [`mark_round`] runs until no node joins.
/// After k rounds the marked nodes are exactly those with a run of at most
/// k actions to a goal: a round adds exactly the nodes one step from a
/// marked one. A round in which none joins leaves a set that no further
/// round changes, so it holds every node with a run of any length. Each
/// round but the last adds a node, so there are at most as many rounds as
/// nodes and one more.
fn can_reach<M: Model>(
    m: &M,
    without: Option<&M::Action>,
    nodes: &Nodes<M>,
    goal: &impl Fn(&M::State) -> bool,
) -> Vec<bool> {
    let mut marked: Vec<bool> = nodes.iter().map(|n| goal(&n.state)).collect();
    let mut next = vec![false; nodes.len()];
    while mark_round::<M>(m, without, nodes, &marked, &mut next) {
        core::mem::swap(&mut marked, &mut next);
    }
    marked
}

/// Whether the view of the model's initial state is not the specification's
/// initial state.
fn starts_apart<M: Model, S: Model>(
    m: &M,
    spec: &S,
    view: &impl Fn(&M::State) -> S::State,
) -> bool {
    view(&m.init()) != spec.init()
}

/// Whether `s` takes a step `spec` does not: an action listed in `s`, other
/// than `without`, whose step changes the view and is not a step of `spec`
/// from the one view to the other by an action `spec` lists there.
fn steps_outside<M: Model, S: Model>(
    m: &M,
    without: Option<&M::Action>,
    spec: &S,
    view: &impl Fn(&M::State) -> S::State,
    s: &M::State,
) -> bool {
    let from = view(s);
    let mut offered = Vec::new();
    spec.actions(&from, &mut offered);
    let mut actions = Vec::new();
    m.actions(s, &mut actions);
    for a in &actions {
        if Some(a) == without {
            continue;
        }
        let Some(after) = m.step(s, a) else {
            continue;
        };
        let to = view(&after);
        if to == from {
            continue;
        }
        if !offered
            .iter()
            .any(|b| spec.step(&from, b).as_ref() == Some(&to))
        {
            return true;
        }
    }
    false
}

/// How a model departs from a specification it is compared with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Departure<A: Ord> {
    /// The view of the model's initial state is not the specification's
    /// initial state.
    Init,
    /// The shortest runs to a state that takes a step the specification
    /// does not.
    Step(Violation<A>),
}

/// A property of the model that its reachable states do not bear out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure<A: Ord> {
    /// The property's name.
    pub name: &'static str,
    /// For an `always`, the shortest runs that break it; for an
    /// `always_can`, the shortest runs into a state it can no longer be
    /// reached from. `None`: a `sometimes` that no reachable state meets.
    pub violation: Option<Violation<A>>,
}

/// Every property of `m` that `nodes` does not bear out.
fn failures<M: Model>(
    m: &M,
    without: Option<&M::Action>,
    nodes: &Nodes<M>,
) -> Vec<Failure<M::Action>> {
    let mut failed = Vec::new();
    for property in m.properties() {
        let (name, condition) = (property.name, property.condition);
        match property.expectation {
            Expectation::Always => {
                if let Some(found) = violation::<M>(m, without, nodes, condition) {
                    failed.push(Failure {
                        name,
                        violation: Some(found),
                    });
                }
            }
            Expectation::Sometimes => {
                if !nodes.iter().any(|n| condition(m, &n.state)) {
                    failed.push(Failure {
                        name,
                        violation: None,
                    });
                }
            }
            Expectation::AlwaysCan => {
                let can = can_reach::<M>(m, without, nodes, &|s| condition(m, s));
                let open = |_: &M, s: &M::State| {
                    find::<M>(nodes, s)
                        .is_some_and(|(node, _)| can.get(node).copied().unwrap_or(false))
                };
                if let Some(found) = violation::<M>(m, without, nodes, open) {
                    failed.push(Failure {
                        name,
                        violation: Some(found),
                    });
                }
            }
        }
    }
    failed
}

/// A graph [`check`] accepted: every reachable state.
#[derive(Debug)]
pub struct Certified<M: Model> {
    model: M,
    without: Option<M::Action>,
    nodes: Vec<NodeOf<M>>,
}

/// A graph [`check_within`] accepted: every state within a bound. It can
/// show a violation and can never show that a property holds.
#[derive(Debug)]
pub struct Within<M: Model> {
    bound: usize,
    model: M,
    without: Option<M::Action>,
    nodes: Vec<NodeOf<M>>,
}

/// Checks that `g` is exactly what `model` reaches without `without`.
///
/// # Errors
/// The first way `g` fails to be that set.
pub fn check<M: Model>(
    model: M,
    without: Option<M::Action>,
    g: Graph<M::State, M::Action>,
) -> Result<Certified<M>, CertError<M::Action>> {
    check_nodes::<M>(&model, without.as_ref(), None, &g.nodes)?;
    Ok(Certified {
        model,
        without,
        nodes: g.nodes,
    })
}

/// Checks that `g` is exactly what `model` reaches without `without` in at
/// most `bound` actions.
///
/// # Errors
/// The first way `g` fails to be that set.
pub fn check_within<M: Model>(
    model: M,
    without: Option<M::Action>,
    bound: usize,
    g: Graph<M::State, M::Action>,
) -> Result<Within<M>, CertError<M::Action>> {
    check_nodes::<M>(&model, without.as_ref(), Some(bound), &g.nodes)?;
    Ok(Within {
        bound,
        model,
        without,
        nodes: g.nodes,
    })
}

impl<M: Model> Certified<M> {
    /// The model the set is of.
    #[must_use]
    pub fn model(&self) -> &M {
        &self.model
    }

    /// The action the set was reached without, if any.
    #[must_use]
    pub fn without(&self) -> Option<&M::Action> {
        self.without.as_ref()
    }

    /// The number of distinct states, the initial one included.
    #[must_use]
    pub fn states(&self) -> usize {
        self.nodes.len()
    }

    /// The states, in increasing order, each with the node it was first
    /// reached from and its depth: the graph that was accepted, to be
    /// written down.
    #[must_use]
    pub fn nodes(&self) -> &[NodeOf<M>] {
        &self.nodes
    }

    /// The deepest any state is, in actions.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.nodes.iter().map(|n| n.depth).max().unwrap_or(0)
    }

    /// The shortest runs that reach a state where `holds` is false. `None`:
    /// `holds` is true of every state reachable without [`Self::without`].
    /// `holds` must be a function of its arguments alone: it is asked about
    /// a state more than once.
    ///
    /// `vias` is the last action of every such run: every edge from a state
    /// one level above into a violating state at the least violating depth,
    /// whether or not the state records its last action.
    #[must_use]
    pub fn judge(&self, holds: impl Fn(&M, &M::State) -> bool) -> Option<Violation<M::Action>> {
        violation::<M>(&self.model, self.without.as_ref(), &self.nodes, holds)
    }

    /// The shortest runs into a trap: a state from which no run reaches a
    /// state where `goal` is true. `None`: from every reachable state, such
    /// a state can still be reached. `goal` must be a function of its
    /// arguments alone.
    ///
    /// This is not "every run reaches it": a run may go round for ever and
    /// never take the way that is open to it.
    #[must_use]
    pub fn trap(&self, goal: impl Fn(&M, &M::State) -> bool) -> Option<Violation<M::Action>> {
        let without = self.without.as_ref();
        let can = can_reach::<M>(&self.model, without, &self.nodes, &|s| goal(&self.model, s));
        violation::<M>(&self.model, without, &self.nodes, |_, s| {
            find::<M>(&self.nodes, s)
                .is_some_and(|(node, _)| can.get(node).copied().unwrap_or(false))
        })
    }

    /// Where the model first departs from `spec`, its states seen through
    /// `view`. `None`: the view of the initial state is `spec`'s initial
    /// state, and every step from a reachable state either leaves the view
    /// as it was or is a step of `spec` from the one view to the other.
    ///
    /// Then every run of the model, seen through `view`, is a run of `spec`
    /// in which a state may repeat. So the view of every reachable state of
    /// the model is a reachable state of `spec`, and whatever holds of all
    /// of those holds of it. Nothing follows the other way: the model may do
    /// less than `spec`, so a `sometimes` or an `always_can` of `spec` says
    /// nothing of the model.
    ///
    /// `view` must be a function of its argument alone, and `spec` a model
    /// as [`fv_model::Model`] requires. `spec` is asked only for its initial
    /// state and for steps from views of the model's states; its own
    /// reachable set is not needed.
    #[must_use]
    pub fn departure<S: Model>(
        &self,
        spec: &S,
        view: impl Fn(&M::State) -> S::State,
    ) -> Option<Departure<M::Action>> {
        if starts_apart(&self.model, spec, &view) {
            return Some(Departure::Init);
        }
        let without = self.without.as_ref();
        violation::<M>(&self.model, without, &self.nodes, |m, s| {
            !steps_outside(m, without, spec, &view, s)
        })
        .map(Departure::Step)
    }

    /// Every property the model declares that does not hold: an `always`
    /// with the shortest runs that break it, an `always_can` with the
    /// shortest runs into a trap, a `sometimes` that no state meets. Empty
    /// also for a model that declares none.
    #[must_use]
    pub fn failures(&self) -> Vec<Failure<M::Action>> {
        failures::<M>(&self.model, self.without.as_ref(), &self.nodes)
    }

    /// The actions some reachable state takes.
    #[must_use]
    pub fn taken(&self) -> BTreeSet<M::Action> {
        let mut taken = BTreeSet::new();
        let mut actions = Vec::new();
        for n in &self.nodes {
            actions.clear();
            self.model.actions(&n.state, &mut actions);
            for a in &actions {
                if Some(a) != self.without.as_ref() && self.model.step(&n.state, a).is_some() {
                    taken.insert(a.clone());
                }
            }
        }
        taken
    }
}

impl<M: Model> Within<M> {
    /// The bound the caller asked for.
    #[must_use]
    pub fn bound(&self) -> usize {
        self.bound
    }

    /// The number of distinct states within the bound.
    #[must_use]
    pub fn states(&self) -> usize {
        self.nodes.len()
    }

    /// The shortest runs, of at most the bound, that reach a state where
    /// `holds` is false. `None` says only that no run that short breaks it.
    #[must_use]
    pub fn violation_within(
        &self,
        holds: impl Fn(&M, &M::State) -> bool,
    ) -> Option<Violation<M::Action>> {
        violation::<M>(&self.model, self.without.as_ref(), &self.nodes, holds)
    }
}
