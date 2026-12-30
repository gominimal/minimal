//! What a protocol model is: a value with an initial state and one
//! transition function.
//!
//! A model is an ordinary Rust type that implements [`Model`]. Every checker
//! reads the same [`Model::step`]: the explorer walks it, the certificate
//! checker replays it, and bounded and inductive proofs call it. A model
//! built on a kernel's real functions is therefore checked as shipped.
//!
//! [`Machine`] is the narrower form for a model that a bounded prover also
//! reads: its states are `Copy` and its actions a fixed list. [`Of`] makes
//! any machine a model.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::hash::Hash;

/// A finite model. The value is one instance of it: what `self` holds tells
/// one instance from another.
///
/// What an implementation must keep, because no checker can see it:
/// - [`Model::init`], [`Model::actions`] and [`Model::step`] are functions of
///   their arguments alone: no statics with interior mutability,
///   thread-locals, environment, clock or I/O.
/// - `Eq` on `State` compares every field: derive it.
/// - `Ord` on `State` is total and transitive, and calls two states equal
///   only when `Eq` does: derive it, or write it and `Hash` from one key.
/// - `Eq` and `Ord` on `Action` compare every field: derive them.
/// - [`Model::actions`] leaves out no action that [`Model::step`] takes in
///   that state. It may list one that `step` refuses, or one twice.
///
/// The certificate checker cannot see a missing action: every result is then
/// of the model that has only the listed ones. A state whose order and
/// equality disagree shows as a refused graph, never a passed one.
pub trait Model {
    /// A whole state. `Ord` lets a checker index states with no hash.
    type State: Clone + Eq + Ord + Hash + Debug;
    /// One action of any participant. It may carry data.
    type Action: Clone + Eq + Ord + Debug;

    /// The one initial state.
    fn init(&self) -> Self::State;
    /// Adds to `actions` every action that may be taken in `state`.
    fn actions(&self, state: &Self::State, actions: &mut Vec<Self::Action>);
    /// The state after `action`, or `None` when it is not enabled in `state`.
    fn step(&self, state: &Self::State, action: &Self::Action) -> Option<Self::State>;
    /// What the model claims of itself, for a check that has no table.
    fn properties(&self) -> Vec<Property<Self>> {
        Vec::new()
    }
}

/// A condition on one state of the model `M`.
pub type Condition<M> = fn(&M, &<M as Model>::State) -> bool;

/// What a property says of its condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expectation {
    /// The condition holds in every reachable state.
    Always,
    /// The condition holds in some reachable state.
    Sometimes,
    /// From every reachable state, a state where the condition holds can
    /// still be reached. It does not say every run gets there.
    AlwaysCan,
}

/// A named claim about a model's reachable states.
pub struct Property<M: Model + ?Sized> {
    /// What the claim says of the condition.
    pub expectation: Expectation,
    /// The claim's name in reports.
    pub name: &'static str,
    /// The condition.
    pub condition: fn(&M, &M::State) -> bool,
}

impl<M: Model + ?Sized> Clone for Property<M> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M: Model + ?Sized> Copy for Property<M> {}

impl<M: Model + ?Sized> Property<M> {
    /// `condition` holds in every reachable state.
    #[must_use]
    pub fn always(name: &'static str, condition: fn(&M, &M::State) -> bool) -> Self {
        Self {
            expectation: Expectation::Always,
            name,
            condition,
        }
    }

    /// From every reachable state, a state where `condition` holds can
    /// still be reached: nothing the model does closes the way for good.
    #[must_use]
    pub fn always_can(name: &'static str, condition: fn(&M, &M::State) -> bool) -> Self {
        Self {
            expectation: Expectation::AlwaysCan,
            name,
            condition,
        }
    }

    /// `condition` holds in some reachable state.
    #[must_use]
    pub fn sometimes(name: &'static str, condition: fn(&M, &M::State) -> bool) -> Self {
        Self {
            expectation: Expectation::Sometimes,
            name,
            condition,
        }
    }
}

/// A model in the form a bounded prover reads cheaply: a `Copy` state, a
/// fixed list of actions, and no `self`.
///
/// It keeps what [`Model`] keeps, and `ACTIONS` lists every action.
pub trait Machine: 'static {
    /// What tells one instance of the model from another.
    type Param: Copy + Eq + Debug;
    /// A whole state.
    type State: Copy + Eq + Ord + Hash + Debug;
    /// One action of any participant.
    type Action: Copy + Eq + Ord + Debug + 'static;

    /// The model's name in records and spans.
    const NAME: &'static str;
    /// Every action, in the order a search tries them.
    const ACTIONS: &'static [Self::Action];

    /// The one initial state.
    fn init(p: &Self::Param) -> Self::State;
    /// The state after `a`, or `None` when `a` is not enabled in `s`.
    fn step(p: &Self::Param, s: &Self::State, a: Self::Action) -> Option<Self::State>;
}

/// The instance `.0` of the machine `M`, as a [`Model`].
pub struct Of<M: Machine>(pub M::Param);

impl<M: Machine> Clone for Of<M> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<M: Machine> Copy for Of<M> {}

impl<M: Machine> Debug for Of<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple(M::NAME).field(&self.0).finish()
    }
}

impl<M: Machine> Model for Of<M> {
    type State = M::State;
    type Action = M::Action;

    fn init(&self) -> M::State {
        M::init(&self.0)
    }

    fn actions(&self, _: &M::State, actions: &mut Vec<M::Action>) {
        actions.extend_from_slice(M::ACTIONS);
    }

    fn step(&self, state: &M::State, action: &M::Action) -> Option<M::State> {
        M::step(&self.0, state, *action)
    }
}

/// One reached state and how it was first reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Node<S, A> {
    /// The state.
    pub state: S,
    /// The node it was first reached from, and by which action. `None` only
    /// for the initial state.
    pub parent: Option<(usize, A)>,
    /// How many actions the shortest run to it takes.
    pub depth: usize,
}

/// What an exploration claims: the reachable states, each with a parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Graph<S, A> {
    /// The states, in increasing order.
    pub nodes: Vec<Node<S, A>>,
}

/// The graph of the model `M`.
pub type GraphOf<M> = Graph<<M as Model>::State, <M as Model>::Action>;

/// A node of the model `M`.
pub type NodeOf<M> = Node<<M as Model>::State, <M as Model>::Action>;

/// The shortest runs that break a property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation<A: Ord> {
    /// How many actions the shortest breaking run takes.
    pub depth: usize,
    /// The last action of every shortest breaking run.
    pub vias: BTreeSet<A>,
    /// The actions of one shortest breaking run, in order.
    pub path: Vec<A>,
}
