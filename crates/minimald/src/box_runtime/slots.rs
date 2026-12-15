//! The id slots of the daemon's boxes. Under the box launcher, a daemon
//! whose boxes cannot be mapped onto its own ids gives each box the range of
//! ids of its slot (`boxplan::ids::range_of_slot`). A box holds its slot from
//! before its plan until its launch is dropped, and no two live boxes hold
//! the same one (`boxplan::ids::free_slot`). The slots are the sandbox
//! layer's, so a run that takes one for itself takes it among the same.

pub(crate) use sandbox::config::take_id_slot;
