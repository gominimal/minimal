//! An explicit-state explorer of our own: every state reachable from
//! [`init`] by [`step`], breadth first, one depth at a time.
//!
//! Every row of the table is answered from a certified graph and again by
//! this explorer, and the two must agree, so it is small enough to read in
//! one sitting and has no option that stops a search before its bound:
//!
//! - **Complete.** Every reachable state is visited (within `max_depth` when
//!   one is given, which only the `~x` rows use), and the count of distinct
//!   states is exact. States are told apart by `Eq`, not by a hash, so two
//!   states can never be merged by a collision.
//! - **Every shortest violation.** The property is checked on each state when
//!   it is first reached. Breadth first, that is at its least depth, so the
//!   first depth with a violating state is the length of the shortest run that
//!   breaks the property, and every violating state at that depth is kept,
//!   with every action that reached it from the depth before: two shortest
//!   runs that end differently are both reported, whether or not the state
//!   records its last action.
//! - **A path back.** For the first violating state found, the actions of one
//!   shortest run to it.

use crate::design::Design;
use crate::launch::{Act, S, init, step};
use std::collections::{BTreeSet, HashMap, HashSet};

/// The shortest runs that break a property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// How many actions the shortest breaking run takes.
    pub depth: usize,
    /// The last action of every shortest breaking run.
    pub vias: BTreeSet<Act>,
    /// The actions of one shortest breaking run, in order.
    pub path: Vec<Act>,
}

/// What exploring one property of one design found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The number of distinct reachable states, the initial one included.
    pub states: usize,
    /// The deepest any explored state is, in actions.
    pub depth: usize,
    /// The shortest runs that break the property, if any run does.
    pub violation: Option<Violation>,
}

/// Explores every state of `d` reachable without `without`, to `max_depth`
/// actions when given, checking `holds` on each.
#[must_use]
pub fn explore(
    d: &Design,
    holds: &dyn Fn(&Design, &S) -> bool,
    without: Option<Act>,
    max_depth: Option<usize>,
) -> Outcome {
    let start = init(d);
    // Each state's parent and the action from it: one shortest run back.
    let mut parent: HashMap<S, (S, Act)> = HashMap::new();
    let mut seen: HashSet<S> = HashSet::from([start]);
    let mut frontier = vec![start];
    // The depth of `frontier`'s states, and the deepest depth any state has.
    let mut depth = 0;
    let mut deepest = 0;
    let mut violation = (!holds(d, &start)).then(|| Violation {
        depth: 0,
        vias: BTreeSet::new(),
        path: Vec::new(),
    });

    while !frontier.is_empty() && max_depth.is_none_or(|m| depth < m) {
        let mut next = Vec::new();
        let mut broken_here: Vec<(S, Act)> = Vec::new();
        // The violating states first reached at this depth: a later edge into
        // one of them is another shortest breaking run.
        let mut broken_states: HashSet<S> = HashSet::new();
        for s in &frontier {
            for a in Act::ALL {
                if Some(a) == without {
                    continue;
                }
                let Some(n) = step(d, s, a) else { continue };
                if seen.insert(n) {
                    parent.insert(n, (*s, a));
                    if violation.is_none() && !holds(d, &n) {
                        broken_here.push((n, a));
                        broken_states.insert(n);
                    }
                    next.push(n);
                } else if broken_states.contains(&n) {
                    broken_here.push((n, a));
                }
            }
        }
        depth += 1;
        if !next.is_empty() {
            deepest = depth;
        }
        if let Some(&(first, _)) = broken_here.first() {
            violation = Some(Violation {
                depth,
                vias: broken_here.iter().map(|&(_, a)| a).collect(),
                path: path_to(&parent, first),
            });
        }
        frontier = next;
    }
    Outcome {
        states: seen.len(),
        depth: deepest,
        violation,
    }
}

/// The actions of the shortest run the parent links record to `s`.
fn path_to(parent: &HashMap<S, (S, Act)>, s: S) -> Vec<Act> {
    let mut path = Vec::new();
    let mut at = s;
    while let Some(&(from, a)) = parent.get(&at) {
        path.push(a);
        at = from;
    }
    path.reverse();
    path
}

#[cfg(test)]
mod tests {
    use super::explore;
    use crate::design::instance;
    use crate::launch::{Act, init, step};
    use crate::props;

    /// The path the explorer reports is a real run: replayed through `step`
    /// from the initial state, it reaches a state that breaks the property,
    /// in exactly the reported number of actions.
    #[test]
    fn a_reported_path_replays_to_a_violation() {
        let d = instance("launchOutsideNoRearm").unwrap_or_else(|| panic!("instance"));
        let out = explore(&d, &props::core, None, None);
        let v = out.violation.unwrap_or_else(|| panic!("a violation"));
        assert_eq!(v.path.len(), v.depth);
        let mut s = init(&d);
        for &a in &v.path {
            s = step(&d, &s, a)
                .unwrap_or_else(|| panic!("{a:?} is not enabled on the reported path"));
        }
        assert!(!props::core(&d, &s));
        assert!(v.vias.contains(&Act::ChildExecs));
    }

    /// A property that always holds reports no violation and visits every
    /// state; the same search bounded at depth 0 visits only the initial one.
    #[test]
    fn a_search_is_complete_unless_bounded() {
        let d = instance("launchOutside").unwrap_or_else(|| panic!("instance"));
        let whole = explore(&d, &|_, _| true, None, None);
        assert_eq!(whole.violation, None);
        assert_eq!(whole.states, 2180);
        assert_eq!(explore(&d, &|_, _| true, None, Some(0)).states, 1);
    }
}
