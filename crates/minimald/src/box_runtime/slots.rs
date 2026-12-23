//! The id slots of the daemon's boxes. Under the box launcher, a daemon
//! whose boxes cannot be mapped onto its own ids gives each box the range of
//! ids of its slot (`boxplan::ids::range_of_slot`). A box holds its slot from
//! before its plan until its launch is dropped, and no two live boxes hold
//! the same one (`boxplan::ids::free_slot`).

use std::sync::{Arc, Mutex, PoisonError};

use sandbox::config::IdSlot;

/// The slots the daemon's live boxes hold.
static HELD: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// A slot, held: dropping it frees the slot.
#[derive(Debug)]
struct Held {
    number: u32,
    among: &'static Mutex<Vec<u32>>,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.among
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|number| *number != self.number);
    }
}

/// The lowest slot no live box holds, held for a new box. `None` when
/// every slot is held, which leaves a box that needs one refused by its
/// plan.
pub(crate) fn take_id_slot() -> Option<IdSlot> {
    take_among(&HELD)
}

/// As [`take_id_slot`], among the slots `among` names.
fn take_among(among: &'static Mutex<Vec<u32>>) -> Option<IdSlot> {
    let mut held = among.lock().unwrap_or_else(PoisonError::into_inner);
    let number = boxplan::ids::free_slot(&held)?;
    held.push(number);
    Some(IdSlot::new(number, Arc::new(Held { number, among })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each box gets the lowest slot no other holds, and a slot is free
    /// again only when its last holder is dropped.
    #[test]
    fn a_slot_is_held_until_its_last_holder_drops_it() {
        static AMONG: Mutex<Vec<u32>> = Mutex::new(Vec::new());
        let first = take_among(&AMONG).unwrap();
        let second = take_among(&AMONG).unwrap();
        assert_eq!((first.number(), second.number()), (0, 1));
        let kept_by_a_launch = first.clone();
        drop(first);
        let third = take_among(&AMONG).unwrap();
        assert_eq!(third.number(), 2);
        drop(kept_by_a_launch);
        assert_eq!(take_among(&AMONG).unwrap().number(), 0);
        drop(second);
        assert_eq!(take_among(&AMONG).unwrap().number(), 0);
        assert_eq!(*AMONG.lock().unwrap(), [2]);
    }
}
