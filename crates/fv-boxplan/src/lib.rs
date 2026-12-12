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
