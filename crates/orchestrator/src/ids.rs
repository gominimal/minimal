//! Identifiers shared by the `state` and `traits` modules, which this module imports neither of.

use generational_arena::Index;

/// A reference to a [`Deliverable`](crate::Deliverable) within
/// [`State`](crate::State).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliverableRef(Index);

impl DeliverableRef {
    /// Wraps an arena index. Only `state` builds one, from its own arena.
    pub(crate) fn new(idx: Index) -> Self {
        Self(idx)
    }

    pub(crate) fn index(self) -> Index {
        self.0
    }

    pub(crate) fn inner_idx(&self) -> usize {
        self.0.into_raw_parts().0
    }
}
