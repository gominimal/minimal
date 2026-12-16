//! The launch protocol model of minimal's `boxplan-model`, as a [`Machine`].
//!
//! Nothing of the model is restated here: the state, the actions and the
//! transition are the model's own, which are built on the kernel's.

use boxplan_model::{Act, Design, S};
use fv_model::Machine;

/// The launch protocol between the daemon, the launcher and the box.
#[derive(Debug)]
pub enum Launch {}

impl Machine for Launch {
    type Param = Design;
    type State = S;
    type Action = Act;
    const NAME: &'static str = "launch";
    const ACTIONS: &'static [Act] = &Act::ALL;

    fn init(d: &Design) -> S {
        boxplan_model::init(d)
    }

    fn step(d: &Design, s: &S, a: Act) -> Option<S> {
        boxplan_model::step(d, s, a)
    }
}

/// How a box ends, and whether the lock of its id slot outlasts it
/// (`boxplan_model::ends`).
#[derive(Debug)]
pub enum Ends {}

impl Machine for Ends {
    type Param = boxplan_model::ends::EndsDesign;
    type State = boxplan_model::ends::E;
    type Action = boxplan_model::ends::EndAct;
    const NAME: &'static str = "ends";
    const ACTIONS: &'static [boxplan_model::ends::EndAct] = &boxplan_model::ends::EndAct::ALL;

    fn init(d: &Self::Param) -> Self::State {
        boxplan_model::ends::init(d)
    }

    fn step(d: &Self::Param, s: &Self::State, a: Self::Action) -> Option<Self::State> {
        boxplan_model::ends::step(d, s, a)
    }
}
