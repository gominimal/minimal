//! The explorer: every state reachable from the initial one, breadth first.
//!
//! Its output is not trusted. It writes a [`Graph`], and `fv-cert` checks
//! that the graph is exactly the reachable set before anything is judged on
//! it. A faster search can replace this one without new trust.
//!
//! The nodes are written in the order of their states, so two explorers that
//! find the same set write the same graph, and the checker needs no map.

use fv_model::{Graph, GraphOf, Model, Node, NodeOf};
use std::collections::HashMap;
use std::collections::hash_map::Entry;

/// Explores every state of `m` reachable without the action `without`.
#[must_use]
pub fn explore<M: Model>(m: &M, without: Option<&M::Action>) -> GraphOf<M> {
    search(m, without, None)
}

/// Explores the states of `m` reachable without the action `without` in at
/// most `bound` actions.
#[must_use]
pub fn explore_within<M: Model>(m: &M, without: Option<&M::Action>, bound: usize) -> GraphOf<M> {
    search(m, without, Some(bound))
}

fn search<M: Model>(m: &M, without: Option<&M::Action>, bound: Option<usize>) -> GraphOf<M> {
    let start = m.init();
    let mut found = vec![Node {
        state: start.clone(),
        parent: None,
        depth: 0,
    }];
    let mut seen: HashMap<M::State, usize> = HashMap::from([(start, 0)]);
    let mut actions = Vec::new();
    // Nodes are appended in breadth-first order, so one cursor is the queue.
    let mut at = 0;
    while let Some(node) = found.get(at) {
        let (state, depth) = (node.state.clone(), node.depth);
        if bound.is_none_or(|b| depth < b) {
            actions.clear();
            m.actions(&state, &mut actions);
            for a in &actions {
                if Some(a) == without {
                    continue;
                }
                let Some(next) = m.step(&state, a) else {
                    continue;
                };
                if let Entry::Vacant(new) = seen.entry(next.clone()) {
                    new.insert(found.len());
                    found.push(Node {
                        state: next,
                        parent: Some((at, a.clone())),
                        depth: depth + 1,
                    });
                }
            }
        }
        at += 1;
    }
    // Into the order of the states, with each parent renumbered to match.
    let mut tagged: Vec<(usize, NodeOf<M>)> = found.into_iter().enumerate().collect();
    tagged.sort_by(|(_, a), (_, b)| a.state.cmp(&b.state));
    let mut place = vec![0; tagged.len()];
    for (new, (old, _)) in tagged.iter().enumerate() {
        if let Some(slot) = place.get_mut(*old) {
            *slot = new;
        }
    }
    let nodes = tagged
        .into_iter()
        .map(|(_, mut n)| {
            n.parent = n
                .parent
                .map(|(from, a)| (place.get(from).copied().unwrap_or(from), a));
            n
        })
        .collect();
    Graph { nodes }
}
