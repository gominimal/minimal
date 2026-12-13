//! What a stop sends the first process of a box.
//!
//! The kernel shields the first process of a PID namespace: a signal sent
//! from outside the namespace is delivered to it only where it has a handler
//! for the signal, `SIGKILL` and `SIGSTOP` excepted (A53). A process that is
//! not the first has no such shield: a signal it has left at its default,
//! and does not block, does what the default says. The launcher runs no
//! process of its own in a box, so a program a box's spec names is the box's
//! first process, and a stop reaches it from outside. This module says what
//! a stop sends it, so that it ends when it would have ended had it not been
//! first: where the signal would have ended it, a `SIGKILL` goes in the
//! signal's place, and its end is recorded as the signal's.
//!
//! What is not stated: a signal the first process sends itself, or is sent
//! from inside its namespace, which the kernel drops too where the action is
//! the default; and a signal that was blocked when the stop sent it, which
//! the kernel holds and, for a first process with no handler, drops once it
//! is let through.

// Checked by Verus against this file as compiled; see `src/ids.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Whether a signal ends a process that is not the first of its namespace:
/// one whose default ends a process, left at the default and not blocked.
pub open spec fn ends_another(ends_by_default: bool, standing: Standing) -> bool {
    ends_by_default && standing.disposition == Disposition::Default && !standing.blocked
}

/// Whether a signal runs a process's handler: the same for a first process
/// and for any other (A53).
pub open spec fn runs_a_handler(standing: Standing) -> bool {
    standing.disposition == Disposition::Handled && !standing.blocked
}

/// Whether what a stop sent ends a first process that has no handler for
/// the signal: the kill does (A11), and the signal itself does not (A53).
pub open spec fn ends_the_first(sent: Sent) -> bool {
    sent == Sent::AKillInItsPlace
}

/// Whether what a stop sent runs the first process's handler.
pub open spec fn runs_the_firsts_handler(sent: Sent, standing: Standing) -> bool {
    sent == Sent::TheSignal && runs_a_handler(standing)
}

/// [`recorded_signal`], as a specification.
pub open spec fn recorded(ended_by: i32, in_place_of: Option<i32>) -> i32 {
    match in_place_of {
        Some(signal) => if ended_by == KILL { signal } else { ended_by },
        None => ended_by,
    }
}

} // verus!

/// `SIGKILL`'s number, the same on every architecture Linux runs on.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const KILL: i32 = 9;

/// What a process has set for one signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Disposition {
    /// The signal's default action.
    Default,
    /// The signal is ignored.
    Ignored,
    /// The process has a handler for it.
    Handled,
}

/// A process as one signal finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Standing {
    /// What the process has set for the signal.
    pub disposition: Disposition,
    /// Whether every thread of the process blocks the signal.
    pub blocked: bool,
}

/// What a stop sends a box's first process for one of its signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Sent {
    /// The signal, as every other process of the box is sent it.
    TheSignal,
    /// `SIGKILL`, and the end it brings is the signal's.
    AKillInItsPlace,
}

/// What a stop sends a box's first process for a signal, given how the
/// process stands for it and whether the signal's default ends a process.
///
/// THEOREM T1: the first process is ended exactly when the signal would
/// have ended it had it not been first: the kill goes in the signal's place
/// only for a signal whose default ends a process, left at the default and
/// not blocked.
///
/// THEOREM T2: a handler that would have run, runs: the signal itself is
/// sent wherever the process handles it.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // T1.
        ends_the_first(result) == ends_another(ends_by_default, standing),
        // T2.
        runs_the_firsts_handler(result, standing) == runs_a_handler(standing),
))]
pub fn send_the_first(ends_by_default: bool, standing: Standing) -> Sent {
    match standing.disposition {
        Disposition::Default => {
            if ends_by_default && !standing.blocked {
                Sent::AKillInItsPlace
            } else {
                Sent::TheSignal
            }
        }
        Disposition::Ignored => Sent::TheSignal,
        Disposition::Handled => Sent::TheSignal,
    }
}

/// The signal a first process's end is recorded with: `ended_by`, the
/// signal the kernel says ended it, and `in_place_of`, the signal a stop
/// sent a kill in the place of, if it sent one.
///
/// THEOREM T3: an end by the kill that stood for a signal is recorded as
/// that signal's, and every other end as the kernel says it.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result == recorded(ended_by, in_place_of),
        in_place_of is None ==> result == ended_by,
        ended_by != KILL ==> result == ended_by,
))]
pub fn recorded_signal(ended_by: i32, in_place_of: Option<i32>) -> i32 {
    match in_place_of {
        Some(signal) => {
            if ended_by == KILL {
                signal
            } else {
                ended_by
            }
        }
        None => ended_by,
    }
}

#[cfg(test)]
mod tests {
    use super::{Disposition, KILL, Sent, Standing, recorded_signal, send_the_first};

    const DISPOSITIONS: [Disposition; 3] = [
        Disposition::Default,
        Disposition::Ignored,
        Disposition::Handled,
    ];

    #[test]
    fn the_kill_stands_only_for_a_signal_that_would_have_ended_the_process() {
        for disposition in DISPOSITIONS {
            for blocked in [false, true] {
                for ends_by_default in [false, true] {
                    let sent = send_the_first(
                        ends_by_default,
                        Standing {
                            disposition,
                            blocked,
                        },
                    );
                    let ends = ends_by_default && disposition == Disposition::Default && !blocked;
                    assert_eq!(
                        sent == Sent::AKillInItsPlace,
                        ends,
                        "{disposition:?} blocked={blocked} ends_by_default={ends_by_default}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_stand_in_is_recorded_as_the_signal_it_stood_for() {
        assert_eq!(recorded_signal(KILL, Some(15)), 15);
        assert_eq!(recorded_signal(KILL, None), KILL);
        assert_eq!(recorded_signal(11, Some(15)), 11);
        assert_eq!(recorded_signal(15, Some(1)), 15);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{Disposition, KILL, Sent, Standing, recorded_signal, send_the_first};

    fn any_standing() -> Standing {
        let kind: u8 = kani::any();
        kani::assume(kind < 3);
        let disposition = if kind == 0 {
            Disposition::Default
        } else if kind == 1 {
            Disposition::Ignored
        } else {
            Disposition::Handled
        };
        Standing {
            disposition,
            blocked: kani::any(),
        }
    }

    /// T1 and T2 over every standing: the kill is sent exactly where the
    /// signal would have ended a process that is not first, and never where
    /// the process handles the signal.
    #[kani::proof]
    fn the_kill_stands_exactly_where_the_signal_would_have_ended() {
        let ends_by_default: bool = kani::any();
        let standing = any_standing();
        let sent = send_the_first(ends_by_default, standing);
        let would_end =
            ends_by_default && standing.disposition == Disposition::Default && !standing.blocked;
        assert!((sent == Sent::AKillInItsPlace) == would_end);
        if standing.disposition == Disposition::Handled {
            assert!(sent == Sent::TheSignal);
        }
        kani::cover!(
            sent == Sent::AKillInItsPlace,
            "a standing the kill is sent for is among those checked"
        );
        kani::cover!(
            sent == Sent::TheSignal && standing.disposition == Disposition::Default,
            "a default the signal itself is sent for is among those checked"
        );
    }

    /// T3 over every pair of signals: only an end by the kill is recorded
    /// as another signal's, and then as the one the kill stood for.
    #[kani::proof]
    fn only_a_stand_in_is_recorded_as_another_signal() {
        let ended_by: i32 = kani::any();
        let in_place_of: Option<i32> = kani::any();
        let recorded = recorded_signal(ended_by, in_place_of);
        match in_place_of {
            Some(signal) if ended_by == KILL => assert!(recorded == signal),
            _ => assert!(recorded == ended_by),
        }
        kani::cover!(
            recorded != ended_by,
            "an end recorded as the signal the kill stood for is among those checked"
        );
    }
}
