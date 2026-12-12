//! A model in the general form: a state on the heap, actions that carry
//! data and are listed per state, and properties the model declares.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use fv_cert::{CertError, check};
use fv_explore::explore;
use fv_model::{Model, Property};
use std::collections::BTreeSet;

/// A queue of at most `room` bytes below `values`: push any value, or pop
/// the oldest. `leaky` lets a pop of a full queue drop two.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Queue {
    room: usize,
    values: u8,
    leaky: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Act {
    Push(u8),
    Pop,
}

impl Model for Queue {
    type State = Vec<u8>;
    type Action = Act;

    fn init(&self) -> Vec<u8> {
        Vec::new()
    }

    fn actions(&self, state: &Vec<u8>, actions: &mut Vec<Act>) {
        if state.len() < self.room {
            actions.extend((0..self.values).map(Act::Push));
        }
        if !state.is_empty() {
            actions.push(Act::Pop);
        }
    }

    fn step(&self, state: &Vec<u8>, action: &Act) -> Option<Vec<u8>> {
        let mut next = state.clone();
        match action {
            Act::Push(v) if state.len() < self.room && *v < self.values => next.push(*v),
            Act::Pop if self.leaky && state.len() == self.room && state.len() >= 2 => {
                next.drain(..2);
            }
            Act::Pop if !state.is_empty() => {
                next.remove(0);
            }
            Act::Push(_) | Act::Pop => return None,
        }
        Some(next)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("within its room", |m, s| s.len() <= m.room),
            Property::<Self>::always("a pop takes one", |_, s| s.as_slice() != [1]),
            Property::<Self>::sometimes("full", |m, s| s.len() == m.room),
            Property::<Self>::sometimes("past its room", |m, s| s.len() > m.room),
            Property::<Self>::always_can("emptied", |_, s| s.is_empty()),
            Property::<Self>::always_can("two ones", |_, s| s.as_slice() == [1, 1]),
        ]
    }
}

fn certified(model: &Queue) -> fv_cert::Certified<Queue> {
    check(model.clone(), None, explore(model, None)).unwrap()
}

#[test]
fn a_model_with_heap_states_and_actions_that_carry_data_is_certified() {
    let model = Queue {
        room: 2,
        values: 2,
        leaky: false,
    };
    let c = certified(&model);
    // The empty queue, 2 of one byte and 4 of two.
    assert_eq!((c.states(), c.depth()), (7, 2));
    assert_eq!(
        c.taken(),
        BTreeSet::from([Act::Push(0), Act::Push(1), Act::Pop])
    );
    let v = c.judge(|_, s| s.as_slice() != [1, 0]).unwrap();
    assert_eq!(
        (v.depth, v.path.clone()),
        (2, vec![Act::Push(1), Act::Push(0)])
    );
    assert_eq!(v.vias, BTreeSet::from([Act::Push(0)]));
    // Without pushing a 1, no state holds one.
    let without = Some(Act::Push(1));
    let c = check(
        model.clone(),
        without.clone(),
        explore(&model, without.as_ref()),
    )
    .unwrap();
    assert_eq!(c.states(), 3);
    assert_eq!(c.judge(|_, s| !s.contains(&1)), None);
}

#[test]
fn the_properties_a_model_declares_are_judged_by_their_kind() {
    let model = Queue {
        room: 2,
        values: 2,
        leaky: false,
    };
    let failed = certified(&model).failures();
    // [1] is reached by pushing a 1, and by a pop of [0, 1] or [1, 1]: the
    // first is the shortest.
    let names: Vec<_> = failed.iter().map(|f| f.name).collect();
    assert_eq!(names, ["a pop takes one", "past its room"]);
    let broken = failed[0].violation.as_ref().unwrap();
    assert_eq!((broken.depth, &broken.path), (1, &vec![Act::Push(1)]));
    assert_eq!(failed[1].violation, None);
    // Every state can be emptied, and can be refilled with two ones.
    assert_eq!(failed.len(), 2);
}

#[test]
fn a_state_with_no_way_back_is_a_trap() {
    // A queue of one value: from every state it can be emptied, and can be
    // brought to hold one byte.
    let model = Queue {
        room: 2,
        values: 1,
        leaky: true,
    };
    let c = certified(&model);
    assert_eq!(c.states(), 3);
    assert_eq!(c.trap(|_, s| s.is_empty()), None);
    assert_eq!(c.trap(|_, s| s.len() == 1), None);
    // Without the push there is only the start, and nothing fills it.
    let c = check(
        model.clone(),
        Some(Act::Push(0)),
        explore(&model, Some(&Act::Push(0))),
    )
    .unwrap();
    let stuck = c.trap(|_, s| s.len() == 2).unwrap();
    assert_eq!((c.states(), stuck.depth, stuck.path.len()), (1, 0, 0));
    // A one-way door: once at two, the counter never sees one again.
    let c = check(Latch, None, explore(&Latch, None)).unwrap();
    let shut = c.trap(|_, s| *s == 1).unwrap();
    assert_eq!((shut.depth, shut.path.clone()), (2, vec![Up, Up]));
    assert_eq!(shut.vias, BTreeSet::from([Up]));
    let failed = c.failures();
    assert_eq!((failed.len(), failed[0].name), (1, "back at one"));
}

/// Counts 0, 1, 2, 3 and stays; from 1 it may also go back to 0.
#[derive(Clone, Debug)]
struct Latch;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Up,
    Back,
}
use Step::{Back, Up};

impl Model for Latch {
    type State = u8;
    type Action = Step;

    fn init(&self) -> u8 {
        0
    }

    fn actions(&self, _: &u8, actions: &mut Vec<Step>) {
        actions.extend([Up, Back]);
    }

    fn step(&self, s: &u8, a: &Step) -> Option<u8> {
        match (s, a) {
            (0..=2, Up) => Some(s + 1),
            (1, Back) => Some(0),
            _ => None,
        }
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always_can("back at one", |_, s| *s == 1),
            Property::<Self>::always_can("at the top", |_, s| *s == 3),
        ]
    }
}

#[test]
fn a_graph_of_another_model_is_refused() {
    let honest = Queue {
        room: 2,
        values: 2,
        leaky: false,
    };
    let leaky = Queue {
        leaky: true,
        ..honest.clone()
    };
    // The leaky queue pops a full queue to the empty one. It reaches the
    // same seven states by other edges.
    assert_eq!(certified(&leaky).states(), 7);
    // A graph with a state the model cannot reach is not its graph.
    let wider = Queue {
        values: 3,
        ..honest.clone()
    };
    let refused = check(honest, None, explore(&wider, None)).err();
    assert!(
        matches!(refused, Some(CertError::ParentAction { .. })),
        "{refused:?}"
    );
}
