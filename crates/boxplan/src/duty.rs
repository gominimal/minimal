//! What the daemon owes a launch, and when.
//!
//! A launch waits on the daemon up to five times: four that follow, and one
//! more for a box with a terminal. It waits for its id maps,
//! which only the daemon can write. A box with an address of its own hands
//! the daemon the descriptor of its tap, and the daemon must take it. The
//! launch of a box with a range of ids waits for its binds: the daemon
//! clones each source itself and sends the clones, because the launch has
//! not the daemon's authority over the host's files. And it waits at its gate, which
//! the daemon opens when the box may run its program. Each is owed at one
//! moment and once. An early gate runs a program whose network nobody
//! polices yet; a gate that is never opened, or binds that are never sent,
//! is a launch that hangs for ever.
//!
//! A box with a terminal hands the daemon one more descriptor: the master
//! of the terminal the launch made inside the box. The daemon owes both in
//! one step, and takes it before it opens the gate: that order is the
//! shell's, so that a program never runs on a terminal whose other side
//! nobody holds.
//!
//! This module is that bookkeeping. [`Daemon`] is what the daemon knows: its
//! reading of the launch, where the tap is, where the binds are, where the
//! terminal is, and what it has already done.
//! [`advance`] takes one thing that happened ([`DaemonStep`]) and says what
//! is owed now ([`Owed`]). The shell does what is owed and nothing else.
//! An act that fails ends the launch: the shell does not step a launch
//! again after a failed act.

use crate::status::{Event, Launch, Stage, observe};
#[cfg(verus_keep_ghost)]
use crate::status::{observed, stage_tag};
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// The stage a reading stands at, for readings that name one: the stage
/// awaited, the stage that failed, or the stage awaited when the stream went
/// wrong.
pub open spec fn stands_at(reading: Launch) -> Option<Stage> {
    match reading {
        Launch::Expecting(stage) => Some(stage),
        Launch::Failed { stage, .. } => Some(stage),
        Launch::Broken { expecting } => expecting,
        Launch::Ready => None,
        Launch::Started => None,
    }
}

/// The launch has reported every stage before `stage` as done: the reading
/// stands at `stage` or later, or past the last stage.
pub open spec fn has_reached(reading: Launch, stage: Stage) -> bool {
    match stands_at(reading) {
        Some(at) => stage_tag(at) >= stage_tag(stage),
        None => true,
    }
}

/// The tap is no obstacle to the gate: the box has none, or the daemon is
/// attached to it.
pub open spec fn tap_allows_the_gate(handover: Handover) -> bool {
    handover is Unneeded || handover is Attached
}

/// The terminal is no obstacle to the gate: the box has none, or the daemon
/// holds its master.
pub open spec fn terminal_allows_the_gate(terminal: Terminal) -> bool {
    terminal is Unneeded || terminal is Held
}

/// The daemon's own word is no obstacle to the gate: it holds no gate of
/// this launch, or it has released the one it held.
pub open spec fn hold_allows_the_gate(hold: Hold) -> bool {
    hold is Unneeded || hold is Released
}

/// The daemon has the tap's descriptor, or had it.
pub open spec fn tap_was_taken(handover: Handover) -> bool {
    handover is Held || handover is Taken || handover is Attached
}

/// What G1 and G2 say of one state. [`advance`] keeps it; so every state
/// reached by any number of steps has it.
pub open spec fn daemon_is_sound(daemon: Daemon) -> bool {
    // G1: the gate is open only for a launch that has reported every stage
    // before its gate, for a box with a tap only once the daemon is
    // attached to it, and for a box with a terminal only once the daemon
    // holds its master. G4: and for a launch whose gate the daemon holds,
    // only once the daemon has released it.
    &&& (daemon.gate_opened ==> has_reached(daemon.reading, Stage::GateOpen)
        && tap_allows_the_gate(daemon.handover)
        && terminal_allows_the_gate(daemon.terminal)
        && hold_allows_the_gate(daemon.hold))
    // G1 for the terminal: its master is taken only from a launch that has
    // reported its pivot, which made it inside the box's own root.
    &&& (daemon.terminal is Held ==> has_reached(daemon.reading, Stage::GateOpen))
    // G1 for the other two: the maps are announced only to a launch that
    // exists, and a tap is taken only from a launch that has reported its
    // network.
    &&& (daemon.maps_announced ==> has_reached(daemon.reading, Stage::Mapped))
    &&& (tap_was_taken(daemon.handover) ==> has_reached(daemon.reading, Stage::Mounted))
    // G1 for the binds: they are sent only to a launch that has reported
    // its network, which is the launch that waits for them.
    &&& (daemon.binds is Sent ==> has_reached(daemon.reading, Stage::Mounted))
    // G2: nothing owed is left undone. A launch waiting for its maps has
    // them announced; a launch past its network stage has had its tap
    // taken; a launch at its gate with nothing in the way has its gate open.
    &&& (daemon.reading == Launch::Expecting(Stage::Mapped) ==> daemon.maps_announced)
    &&& (daemon.handover is Awaited ==> !has_reached(daemon.reading, Stage::Mounted))
    &&& (daemon.binds is Awaited ==> !has_reached(daemon.reading, Stage::Mounted))
    &&& (daemon.terminal is Awaited ==> !has_reached(daemon.reading, Stage::GateOpen))
    &&& (daemon.reading == Launch::Expecting(Stage::GateOpen)
        && tap_allows_the_gate(daemon.handover)
        && hold_allows_the_gate(daemon.hold) ==> daemon.gate_opened)
}

/// [`Daemon::start`], as a specification.
pub open spec fn daemon_at_the_start(has_tap: bool, sends_binds: bool, has_terminal: bool) -> Daemon {
    Daemon {
        reading: Launch::Expecting(Stage::Cloned),
        handover: if has_tap { Handover::Awaited } else { Handover::Unneeded },
        binds: if sends_binds { Binds::Awaited } else { Binds::Unneeded },
        terminal: if has_terminal { Terminal::Awaited } else { Terminal::Unneeded },
        hold: Hold::Unneeded,
        maps_announced: false,
        gate_opened: false,
    }
}

/// What [`advance`] did with a step is what the step is, before anything
/// owed is settled: the reading moved by the table, or the tap moved one
/// place along.
pub open spec fn stepped(daemon: Daemon, step: DaemonStep) -> Daemon {
    match step {
        DaemonStep::Read(event) => Daemon { reading: observed(daemon.reading, event), ..daemon },
        DaemonStep::TakeTap => if daemon.handover is Held {
            Daemon { handover: Handover::Taken, ..daemon }
        } else {
            daemon
        },
        DaemonStep::Attach => if daemon.handover is Taken {
            Daemon { handover: Handover::Attached, ..daemon }
        } else {
            daemon
        },
        DaemonStep::Release => if daemon.hold is Held {
            Daemon { hold: Hold::Released, ..daemon }
        } else {
            daemon
        },
    }
}

/// The reading after every step of `steps`, in order: each read moves it by
/// the table, and no other step touches it.
pub open spec fn read_through(reading: Launch, steps: Seq<DaemonStep>) -> Launch
    decreases steps.len(),
{
    if steps.len() == 0 {
        reading
    } else {
        read_through(
            match steps[0] {
                DaemonStep::Read(event) => observed(reading, event),
                DaemonStep::TakeTap | DaemonStep::Attach | DaemonStep::Release => reading,
            },
            steps.skip(1),
        )
    }
}

} // verus!

/// Where the tap of a box with an address of its own is, as the daemon
/// knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Handover {
    /// The box has no tap.
    Unneeded,
    /// The launch has not reported its network yet.
    Awaited,
    /// The daemon holds the descriptor the launch sent, and nothing reads
    /// the tap.
    Held,
    /// The descriptor was taken to be attached to.
    Taken,
    /// The daemon is attached to the tap: what the box sends is read.
    Attached,
}

/// Where the clones of a box's binds are, for a daemon that makes them
/// itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Binds {
    /// The launch clones its binds itself: the daemon sends none.
    Unneeded,
    /// The launch has not reported its network yet.
    Awaited,
    /// The daemon made the clones and sent them to the launch.
    Sent,
}

/// Where the master of a box's terminal is, for a box that has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Terminal {
    /// The box's standard streams are not a terminal.
    Unneeded,
    /// The launch has not reported its pivot yet: it makes the terminal
    /// inside the box's own root.
    Awaited,
    /// The daemon holds the master the launch sent.
    Held,
}

/// The daemon's own word on a launch's gate, for a launch the daemon wants
/// to stand complete at its gate until it says so: its root built, its
/// network up, its program not started. Commands that join the box meanwhile
/// find the box the program will find.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Hold {
    /// The gate opens as soon as nothing owed is in its way.
    Unneeded,
    /// The daemon holds the gate.
    Held,
    /// The daemon held the gate and has released it.
    Released,
}

/// What the daemon knows of one launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Daemon {
    /// Its reading of the launch's records.
    pub reading: Launch,
    /// Where the box's tap is.
    pub handover: Handover,
    /// Where the clones of the box's binds are.
    pub binds: Binds,
    /// Where the master of the box's terminal is.
    pub terminal: Terminal,
    /// The daemon's own word on the gate.
    pub hold: Hold,
    /// The id maps were written and announced.
    pub maps_announced: bool,
    /// The gate was opened.
    pub gate_opened: bool,
}

/// One thing that happens to the daemon's knowledge of a launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum DaemonStep {
    /// The status pipe gave this.
    Read(Event),
    /// The tap's descriptor is asked for, to be attached to.
    TakeTap,
    /// The daemon is attached to the tap it took.
    Attach,
    /// The daemon releases the gate it holds.
    Release,
}

/// What the daemon owes the launch after a step. Each is owed at most once
/// in a launch's life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Owed {
    /// Write the launch's id maps and announce them.
    pub maps: bool,
    /// Take the tap's descriptor the launch sent.
    pub tap: bool,
    /// Clone each of the box's binds and send the clones to the launch.
    pub binds: bool,
    /// Take the master of the terminal the launch sent.
    pub terminal: bool,
    /// Open the gate.
    pub gate: bool,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Daemon {
    /// What the daemon knows before anything arrived, for a box with a tap
    /// or without one, for a daemon that sends the launch its binds
    /// (`sends_binds`) or leaves the launch to clone them, and for a box
    /// whose standard streams are a terminal of its own or are not.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == daemon_at_the_start(has_tap, sends_binds, has_terminal),
            daemon_is_sound(result),
    ))]
    pub fn start(has_tap: bool, sends_binds: bool, has_terminal: bool) -> Daemon {
        Daemon {
            reading: Launch::START,
            handover: if has_tap {
                Handover::Awaited
            } else {
                Handover::Unneeded
            },
            binds: if sends_binds {
                Binds::Awaited
            } else {
                Binds::Unneeded
            },
            terminal: if has_terminal {
                Terminal::Awaited
            } else {
                Terminal::Unneeded
            },
            hold: Hold::Unneeded,
            maps_announced: false,
            gate_opened: false,
        }
    }

    /// The same daemon, holding the launch's gate: the gate opens only
    /// after [`DaemonStep::Release`], whatever else is settled. A daemon
    /// whose gate is already open is returned as it is, since there is
    /// nothing left to hold, and so is one whose hold was released: a
    /// release is not taken back.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == if self.gate_opened || self.hold is Released {
                self
            } else {
                Daemon { hold: Hold::Held, ..self }
            },
            daemon_is_sound(self) ==> daemon_is_sound(result),
    ))]
    pub fn holding_the_gate(self) -> Daemon {
        if self.gate_opened || matches!(self.hold, Hold::Released) {
            self
        } else {
            Daemon {
                hold: Hold::Held,
                ..self
            }
        }
    }
}

/// What the daemon knows after one more `step`, and what it owes the launch
/// now.
///
/// THEOREM G1: whatever steps are taken, in whatever order, the gate is open
/// only for a launch that has reported every stage before its gate, for a
/// box with a tap only once the daemon is attached to it, and for a box with
/// a terminal no earlier than the step that owes the daemon its master: the
/// shell takes the master first and opens the gate second, in one step. The
/// maps are announced
/// only once the launch's first record was read, a tap is taken only from a
/// launch that has reported its network, which is also the only launch its
/// binds are sent to, and a terminal's master only from a launch that has
/// reported its pivot.
///
/// THEOREM G2: nothing owed is left unordered. In every state reached, for
/// a launch waiting for its maps the step that writes them was given, for a
/// launch past its network stage the steps that take its tap and send its
/// binds were given, for a launch past its pivot the step that takes its
/// terminal's master was given, and a launch at its gate, with no tap or
/// with the daemon attached to it, and with no hold or with the hold
/// released, has the step that opens it. That the shell carries out a step
/// it is given is tested, not proved.
///
/// THEOREM G3: each is owed once, the binds and the terminal too. A thing is
/// owed by exactly the step that first makes it done, and what is done stays
/// done.
///
/// THEOREM G4: a gate the daemon holds opens only on the daemon's word. In
/// every state reached, a held gate that is open was released; only a
/// [`DaemonStep::Release`] releases one; a release of a launch already
/// waiting at its gate opens it in that step; and a launch whose gate is not
/// held is never held later by a step. [`Daemon::holding_the_gate`] holds
/// only a launch whose gate is not open and has not been released.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // G1 and G2, one step.
        daemon_is_sound(daemon) ==> daemon_is_sound(result.0),
        // G3: owed by exactly the step that makes it done.
        result.1.maps == (result.0.maps_announced && !daemon.maps_announced),
        result.1.tap == (result.0.handover is Held && daemon.handover is Awaited),
        result.1.binds == (result.0.binds is Sent && daemon.binds is Awaited),
        result.1.terminal == (result.0.terminal is Held && daemon.terminal is Awaited),
        result.1.gate == (result.0.gate_opened && !daemon.gate_opened),
        // G1: the gate is owed only to a launch that waits at it.
        result.1.gate ==> result.0.reading == Launch::Expecting(Stage::GateOpen),
        // G3: done stays done, and a tap never appears or vanishes.
        daemon.maps_announced ==> result.0.maps_announced,
        daemon.gate_opened ==> result.0.gate_opened,
        (daemon.handover is Unneeded) == (result.0.handover is Unneeded),
        daemon.handover is Attached ==> result.0.handover is Attached,
        !(daemon.handover is Awaited) ==> !(result.0.handover is Awaited),
        // G1: a tap moves one place at a time, by its own step.
        result.0.handover is Taken && !(daemon.handover is Taken) ==> step is TakeTap
            && daemon.handover is Held,
        result.0.handover is Attached && !(daemon.handover is Attached) ==> step is Attach
            && daemon.handover is Taken,
        // G3: binds are sent once, and only by a daemon that sends them.
        (daemon.binds is Unneeded) == (result.0.binds is Unneeded),
        daemon.binds is Sent ==> result.0.binds is Sent,
        // G3: a terminal's master is taken once, and only for a box that
        // has a terminal.
        (daemon.terminal is Unneeded) == (result.0.terminal is Unneeded),
        daemon.terminal is Held ==> result.0.terminal is Held,
        // G4: a hold is the daemon's alone to release, and is never made
        // or forgotten on the way.
        (daemon.hold is Unneeded) == (result.0.hold is Unneeded),
        daemon.hold is Released ==> result.0.hold is Released,
        result.0.hold is Released && daemon.hold is Held ==> step is Release,
        result.0.hold == stepped(daemon, step).hold,
        // The step itself is the table's and nothing more.
        result.0.reading == stepped(daemon, step).reading,
))]
pub fn advance(daemon: Daemon, step: DaemonStep) -> (Daemon, Owed) {
    // The step itself, as `stepped` writes it.
    let next = match step {
        DaemonStep::Read(event) => Daemon {
            reading: observe(daemon.reading, event),
            ..daemon
        },
        DaemonStep::TakeTap => {
            if matches!(daemon.handover, Handover::Held) {
                Daemon {
                    handover: Handover::Taken,
                    ..daemon
                }
            } else {
                daemon
            }
        }
        DaemonStep::Attach => {
            if matches!(daemon.handover, Handover::Taken) {
                Daemon {
                    handover: Handover::Attached,
                    ..daemon
                }
            } else {
                daemon
            }
        }
        DaemonStep::Release => {
            if matches!(daemon.hold, Hold::Held) {
                Daemon {
                    hold: Hold::Released,
                    ..daemon
                }
            } else {
                daemon
            }
        }
    };
    // What the step makes due is read from the state it left, and the state
    // returned is written once from those answers.
    let owe_maps = !next.maps_announced && matches!(next.reading, Launch::Expecting(Stage::Mapped));
    // The launch sends its tap before the record of its network stage, so
    // the descriptor is there once the next stage is awaited.
    let owe_tap = matches!(next.handover, Handover::Awaited)
        && matches!(next.reading, Launch::Expecting(Stage::Mounted));
    // The launch asks for its binds once its network is reported: the
    // mounts are its next stage.
    let owe_binds = matches!(next.binds, Binds::Awaited)
        && matches!(next.reading, Launch::Expecting(Stage::Mounted));
    // The launch sends its terminal's master before the record of its
    // pivot, so the descriptor is there once the gate is awaited.
    let owe_terminal = matches!(next.terminal, Terminal::Awaited)
        && matches!(next.reading, Launch::Expecting(Stage::GateOpen));
    let handover = if owe_tap {
        Handover::Held
    } else {
        next.handover
    };
    let binds = if owe_binds { Binds::Sent } else { next.binds };
    let terminal = if owe_terminal {
        Terminal::Held
    } else {
        next.terminal
    };
    let owe_gate = !next.gate_opened
        && matches!(next.reading, Launch::Expecting(Stage::GateOpen))
        && matches!(handover, Handover::Unneeded | Handover::Attached)
        && matches!(terminal, Terminal::Unneeded | Terminal::Held)
        && matches!(next.hold, Hold::Unneeded | Hold::Released);
    (
        Daemon {
            reading: next.reading,
            handover,
            binds,
            terminal,
            hold: next.hold,
            maps_announced: next.maps_announced || owe_maps,
            gate_opened: next.gate_opened || owe_gate,
        },
        Owed {
            maps: owe_maps,
            tap: owe_tap,
            binds: owe_binds,
            terminal: owe_terminal,
            gate: owe_gate,
        },
    )
}

/// Takes every step of `steps` from `daemon` and returns what the daemon
/// knows at the end. What was owed on the way is the caller's to do as it
/// goes; this is the form G1 and G2 are stated in for runs of any length.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    requires
        daemon_is_sound(daemon),
    ensures
        // G1 and G2 for runs of any length.
        daemon_is_sound(result),
        (daemon.handover is Unneeded) == (result.handover is Unneeded),
        (daemon.binds is Unneeded) == (result.binds is Unneeded),
        (daemon.terminal is Unneeded) == (result.terminal is Unneeded),
        (daemon.hold is Unneeded) == (result.hold is Unneeded),
        daemon.hold is Released ==> result.hold is Released,
        daemon.gate_opened ==> result.gate_opened,
        daemon.maps_announced ==> result.maps_announced,
        // G3 for the tap: once not awaited, never awaited again.
        !(daemon.handover is Awaited) ==> !(result.handover is Awaited),
        // Every step is taken, in order: the reading is the one the reads
        // of the whole run leave.
        result.reading == read_through(daemon.reading, steps@),
))]
pub fn run(daemon: Daemon, steps: &[DaemonStep]) -> Daemon {
    let mut current = daemon;
    let mut index = 0;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(steps@.skip(0) =~= steps@);
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= steps.len(),
            read_through(daemon.reading, steps@)
                == read_through(current.reading, steps@.skip(index as int)),
            daemon_is_sound(current),
            (daemon.handover is Unneeded) == (current.handover is Unneeded),
            (daemon.binds is Unneeded) == (current.binds is Unneeded),
            (daemon.terminal is Unneeded) == (current.terminal is Unneeded),
            (daemon.hold is Unneeded) == (current.hold is Unneeded),
            daemon.hold is Released ==> current.hold is Released,
            daemon.gate_opened ==> current.gate_opened,
            daemon.maps_announced ==> current.maps_announced,
            !(daemon.handover is Awaited) ==> !(current.handover is Awaited),
        decreases
            steps.len() - index,
    ))]
    while index < steps.len() {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(steps@.skip(index as int).skip(1) =~= steps@.skip(index as int + 1));
        }
        let (next, _owed) = advance(current, steps[index]);
        current = next;
        index += 1;
    }
    current
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Binds, Daemon, DaemonStep, Handover, Hold, Owed, Terminal, advance, run};
    use crate::status::{Event, Launch, Stage, StatusRecord};

    const NOTHING: Owed = Owed {
        maps: false,
        tap: false,
        binds: false,
        terminal: false,
        gate: false,
    };

    fn done(stage: Stage) -> DaemonStep {
        DaemonStep::Read(Event::Record(StatusRecord { stage, errno: 0 }))
    }

    /// Takes `steps` and returns the end with what each step owed.
    fn walk(start: Daemon, steps: &[DaemonStep]) -> (Daemon, Vec<Owed>) {
        let mut daemon = start;
        let mut owed = Vec::new();
        for step in steps {
            let (next, now) = advance(daemon, *step);
            daemon = next;
            owed.push(now);
        }
        (daemon, owed)
    }

    /// A box without a tap: the maps after the first record, the gate once
    /// the last stage before it is read, nothing else, and nothing twice.
    #[test]
    fn a_box_without_a_tap_is_owed_its_maps_and_its_gate() {
        let steps = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            done(Stage::Mounted),
            done(Stage::Pivoted),
            done(Stage::GateOpen),
            done(Stage::Dropped),
            DaemonStep::Read(Event::Closed),
        ];
        let (end, owed) = walk(Daemon::start(false, false, false), &steps);
        let maps = Owed {
            maps: true,
            ..NOTHING
        };
        let gate = Owed {
            gate: true,
            ..NOTHING
        };
        assert_eq!(
            owed,
            [
                maps, NOTHING, NOTHING, NOTHING, gate, NOTHING, NOTHING, NOTHING
            ]
        );
        assert_eq!(end.reading, Launch::Started);
        assert_eq!(end.handover, Handover::Unneeded);
        assert_eq!(end.binds, Binds::Unneeded);
        assert!(end.maps_announced && end.gate_opened);
    }

    /// A daemon that sends the binds owes them when the network stage is
    /// read, once, with the tap when there is one; the gate comes at its
    /// usual moment.
    #[test]
    fn a_daemon_that_sends_the_binds_owes_them_before_the_mounts() {
        let steps = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            done(Stage::Mounted),
            done(Stage::Pivoted),
        ];
        for has_tap in [false, true] {
            let (end, owed) = walk(Daemon::start(has_tap, true, false), &steps);
            assert!(owed[2].binds && owed[2].tap == has_tap && !owed[2].gate);
            assert_eq!(owed.iter().filter(|now| now.binds).count(), 1);
            assert_eq!(end.binds, Binds::Sent);
            assert_eq!(owed[4].gate, !has_tap);
        }
    }

    /// A launch that fails before its mounts is sent no bind.
    #[test]
    fn a_launch_that_fails_its_network_is_sent_no_bind() {
        let failed = DaemonStep::Read(Event::Record(StatusRecord {
            stage: Stage::NetworkReady,
            errno: 101,
        }));
        let steps = [done(Stage::Cloned), done(Stage::Mapped), failed];
        let (end, owed) = walk(Daemon::start(false, true, false), &steps);
        assert_eq!(end.binds, Binds::Awaited);
        assert!(owed.iter().all(|now| !now.binds));
    }

    /// A box with a tap, attached to as soon as it arrives: the tap is owed
    /// when the network stage is read, and the gate at the usual moment.
    #[test]
    fn a_tap_attached_early_does_not_delay_the_gate() {
        let steps = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            DaemonStep::TakeTap,
            DaemonStep::Attach,
            done(Stage::Mounted),
            done(Stage::Pivoted),
        ];
        let (end, owed) = walk(Daemon::start(true, false, false), &steps);
        assert!(owed[2].tap && !owed[2].gate);
        assert_eq!(owed[3], NOTHING);
        assert_eq!(owed[4], NOTHING);
        assert!(owed[6].gate);
        assert_eq!(end.handover, Handover::Attached);
        assert_eq!(owed.iter().filter(|now| now.tap).count(), 1);
        assert_eq!(owed.iter().filter(|now| now.gate).count(), 1);
    }

    /// A box whose tap is attached to late: the launch reaches its gate and
    /// the gate stays shut, whether the tap is held or taken, until the
    /// daemon is attached. The attach then opens it.
    #[test]
    fn the_gate_waits_for_the_attach() {
        let to_the_gate = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            done(Stage::Mounted),
            done(Stage::Pivoted),
        ];
        let (held, owed) = walk(Daemon::start(true, false, false), &to_the_gate);
        assert_eq!(held.reading, Launch::Expecting(Stage::GateOpen));
        assert_eq!(held.handover, Handover::Held);
        assert!(!held.gate_opened && owed.iter().all(|now| !now.gate));

        // An attach that was never preceded by a take does nothing.
        let (still, now) = advance(held, DaemonStep::Attach);
        assert_eq!((still, now), (held, NOTHING));

        let (taken, now) = advance(held, DaemonStep::TakeTap);
        assert_eq!(taken.handover, Handover::Taken);
        assert_eq!(now, NOTHING);
        assert!(!taken.gate_opened);

        let (attached, now) = advance(taken, DaemonStep::Attach);
        assert_eq!(attached.handover, Handover::Attached);
        assert!(now.gate && attached.gate_opened);
        // Once, and never again.
        let (after, now) = advance(attached, DaemonStep::Attach);
        assert_eq!((after, now), (attached, NOTHING));
    }

    /// A launch that fails its network stage hands over nothing: the tap is
    /// never owed, and neither is the gate.
    #[test]
    fn a_failed_network_stage_owes_no_tap() {
        let failed = DaemonStep::Read(Event::Record(StatusRecord {
            stage: Stage::NetworkReady,
            errno: 101,
        }));
        let steps = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            failed,
            DaemonStep::TakeTap,
            DaemonStep::Attach,
        ];
        let (end, owed) = walk(Daemon::start(true, false, false), &steps);
        assert_eq!(end.handover, Handover::Awaited);
        assert!(owed.iter().all(|now| !now.tap && !now.gate));
        assert!(!end.gate_opened);
    }

    /// A box with a terminal: its master is owed when the pivot is read,
    /// once, in the step that also opens the gate when nothing else is in
    /// the way; a tap that is not attached yet keeps the gate shut and not
    /// the terminal waiting; and a launch that fails before its pivot hands
    /// over no terminal.
    #[test]
    fn a_terminal_is_taken_before_the_gate_opens() {
        let to_the_gate = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            done(Stage::Mounted),
            done(Stage::Pivoted),
        ];
        let (end, owed) = walk(Daemon::start(false, false, true), &to_the_gate);
        assert!(owed[..4].iter().all(|now| !now.terminal && !now.gate));
        assert!(owed[4].terminal && owed[4].gate);
        assert_eq!(end.terminal, Terminal::Held);
        let (after, now) = advance(end, done(Stage::GateOpen));
        assert_eq!(now, NOTHING);
        assert_eq!(after.terminal, Terminal::Held);

        let (held, owed) = walk(Daemon::start(true, false, true), &to_the_gate);
        assert!(owed[4].terminal && !owed[4].gate);
        assert_eq!(held.terminal, Terminal::Held);
        let (taken, _) = advance(held, DaemonStep::TakeTap);
        let (attached, now) = advance(taken, DaemonStep::Attach);
        assert!(now.gate && !now.terminal && attached.gate_opened);

        let failed = DaemonStep::Read(Event::Record(StatusRecord {
            stage: Stage::Pivoted,
            errno: 5,
        }));
        let steps = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            done(Stage::Mounted),
            failed,
        ];
        let (end, owed) = walk(Daemon::start(false, false, true), &steps);
        assert_eq!(end.terminal, Terminal::Awaited);
        assert!(owed.iter().all(|now| !now.terminal && !now.gate));
    }

    fn any_step() -> impl Strategy<Value = DaemonStep> {
        let stage = prop_oneof![
            Just(Stage::Cloned),
            Just(Stage::Mapped),
            Just(Stage::NetworkReady),
            Just(Stage::Mounted),
            Just(Stage::Pivoted),
            Just(Stage::GateOpen),
            Just(Stage::Dropped),
            Just(Stage::Exec),
        ];
        let record = (stage, prop_oneof![4 => Just(0), 1 => 1..200_i32])
            .prop_map(|(stage, errno)| Event::Record(StatusRecord { stage, errno }));
        prop_oneof![
            6 => record.prop_map(DaemonStep::Read),
            1 => Just(DaemonStep::Read(Event::Closed)),
            1 => Just(DaemonStep::Read(Event::Malformed)),
            2 => Just(DaemonStep::TakeTap),
            2 => Just(DaemonStep::Attach),
            1 => Just(DaemonStep::Release),
        ]
    }

    /// G4. A launch whose gate the daemon holds stands at its gate, with
    /// everything else settled, for as long as the daemon says nothing: no
    /// record and no other step opens it. The daemon's word opens it, in
    /// that step, once.
    #[test]
    fn a_held_gate_opens_on_the_daemons_word_and_not_before() {
        let to_the_gate = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            done(Stage::Mounted),
            done(Stage::Pivoted),
        ];
        let held = Daemon::start(false, false, true).holding_the_gate();
        assert_eq!(held.hold, Hold::Held);
        let (waiting, owed) = walk(held, &to_the_gate);
        assert_eq!(waiting.reading, Launch::Expecting(Stage::GateOpen));
        assert!(!waiting.gate_opened && owed.iter().all(|owed| !owed.gate));
        // The terminal's master was taken all the same: the hold is on the
        // gate alone.
        assert_eq!(waiting.terminal, Terminal::Held);
        for step in [DaemonStep::TakeTap, DaemonStep::Attach] {
            let (still, now) = advance(waiting, step);
            assert_eq!((still, now), (waiting, NOTHING));
        }
        let (released, now) = advance(waiting, DaemonStep::Release);
        assert_eq!(released.hold, Hold::Released);
        assert!(released.gate_opened && now.gate);
        let (again, now) = advance(released, DaemonStep::Release);
        assert_eq!((again, now), (released, NOTHING));
    }

    /// A release may come before the launch is at its gate: the gate then
    /// opens when the launch gets there, as an unheld one does.
    #[test]
    fn a_gate_released_early_opens_when_the_launch_reaches_it() {
        let held = Daemon::start(false, false, false).holding_the_gate();
        let (early, now) = advance(held, DaemonStep::Release);
        assert_eq!((early.hold, now), (Hold::Released, NOTHING));
        // A release is not taken back: the gate is not held again.
        assert_eq!(early.holding_the_gate(), early);
        let steps = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            done(Stage::Mounted),
            done(Stage::Pivoted),
        ];
        let (end, owed) = walk(early, &steps);
        assert!(end.gate_opened);
        assert_eq!(owed.iter().filter(|owed| owed.gate).count(), 1);
        assert!(owed[4].gate);
    }

    /// A launch that is not held is not held by a release, and a daemon
    /// whose gate is open has nothing left to hold.
    #[test]
    fn only_a_held_gate_is_released() {
        let plain = Daemon::start(false, false, false);
        let (same, now) = advance(plain, DaemonStep::Release);
        assert_eq!((same, now), (plain, NOTHING));
        let steps = [
            done(Stage::Cloned),
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            done(Stage::Mounted),
            done(Stage::Pivoted),
        ];
        let (open, _) = walk(plain, &steps);
        assert!(open.gate_opened);
        assert_eq!(open.holding_the_gate(), open);
    }

    proptest! {
        /// G1 to G3 on the compiled code, for sampled runs: the gate opens
        /// at most once, never before the launch stands at its gate and
        /// never with a tap that is not attached; the tap is owed at most
        /// once and only to a box that has one, the binds at most once and
        /// only by a daemon that sends them, and a terminal's master at
        /// most once, only for a box with a terminal, and never after the
        /// gate; a held gate opens only once it was released (G4); and
        /// `run` ends where the same steps taken one by one end.
        #[test]
        fn no_run_opens_the_gate_early_or_twice(
            has_tap in any::<bool>(),
            sends_binds in any::<bool>(),
            has_terminal in any::<bool>(),
            held in any::<bool>(),
            steps in proptest::collection::vec(any_step(), 0..24),
        ) {
            let start = || {
                let daemon = Daemon::start(has_tap, sends_binds, has_terminal);
                if held { daemon.holding_the_gate() } else { daemon }
            };
            let mut daemon = start();
            let mut released = false;
            let (mut gates, mut taps, mut maps, mut binds, mut terminals) = (0, 0, 0, 0, 0);
            for step in &steps {
                let (next, owed) = advance(daemon, *step);
                released |= matches!(step, DaemonStep::Release);
                prop_assert_eq!(next.hold == Hold::Unneeded, !held);
                prop_assert_eq!(next.hold == Hold::Released, held && released);
                if owed.gate {
                    gates += 1;
                    prop_assert!(!held || released);
                    prop_assert_eq!(next.reading, Launch::Expecting(Stage::GateOpen));
                    prop_assert!(matches!(next.handover, Handover::Unneeded | Handover::Attached));
                    prop_assert!(matches!(next.terminal, Terminal::Unneeded | Terminal::Held));
                }
                if owed.terminal {
                    terminals += 1;
                    prop_assert!(has_terminal && !daemon.gate_opened);
                    prop_assert_eq!(next.reading, Launch::Expecting(Stage::GateOpen));
                }
                if owed.tap {
                    taps += 1;
                    prop_assert!(has_tap);
                    prop_assert_eq!(next.reading, Launch::Expecting(Stage::Mounted));
                }
                if owed.binds {
                    binds += 1;
                    prop_assert!(sends_binds);
                    prop_assert_eq!(next.reading, Launch::Expecting(Stage::Mounted));
                }
                maps += u32::from(owed.maps);
                prop_assert_eq!(next.handover == Handover::Unneeded, !has_tap);
                prop_assert_eq!(next.binds == Binds::Unneeded, !sends_binds);
                prop_assert_eq!(next.terminal == Terminal::Unneeded, !has_terminal);
                daemon = next;
            }
            prop_assert!(gates <= 1 && taps <= 1 && maps <= 1 && binds <= 1 && terminals <= 1);
            prop_assert_eq!(run(start(), &steps), daemon);
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{Daemon, DaemonStep, Handover, advance};
    use crate::status::{Event, Launch, Stage, StatusRecord};

    fn done(stage: Stage) -> DaemonStep {
        DaemonStep::Read(Event::Record(StatusRecord { stage, errno: 0 }))
    }

    /// G2 and G3 on the compiled code, for the launch that goes well: with a
    /// tap or without, with the binds sent by the daemon or not, with a
    /// terminal or without, and with the tap attached to as it arrives or
    /// only when the launch is already at its gate, with the gate held by
    /// the daemon and released before the launch gets there or not held at
    /// all, the maps, the tap, the binds, the terminal and the gate are each
    /// owed exactly once, and the launch is read as started.
    #[kani::proof]
    #[kani::unwind(13)]
    fn a_good_launch_is_owed_each_thing_once() {
        let has_tap: bool = kani::any();
        let sends_binds: bool = kani::any();
        let has_terminal: bool = kani::any();
        let attach_late: bool = kani::any();
        let held: bool = kani::any();
        let early = [DaemonStep::TakeTap, DaemonStep::Attach];
        let order = [
            done(Stage::Cloned),
            // A release where no gate is held changes nothing.
            DaemonStep::Release,
            done(Stage::Mapped),
            done(Stage::NetworkReady),
            if attach_late {
                done(Stage::Mounted)
            } else {
                early[0]
            },
            if attach_late {
                done(Stage::Pivoted)
            } else {
                early[1]
            },
            if attach_late {
                early[0]
            } else {
                done(Stage::Mounted)
            },
            if attach_late {
                early[1]
            } else {
                done(Stage::Pivoted)
            },
            done(Stage::GateOpen),
            done(Stage::Dropped),
            DaemonStep::Read(Event::Closed),
        ];
        let mut daemon = Daemon::start(has_tap, sends_binds, has_terminal);
        if held {
            daemon = daemon.holding_the_gate();
        }
        let (mut maps, mut taps, mut gates, mut binds) = (0_u8, 0_u8, 0_u8, 0_u8);
        let mut terminals = 0_u8;
        let mut index = 0;
        while index < order.len() {
            let (next, owed) = advance(daemon, order[index]);
            maps += u8::from(owed.maps);
            taps += u8::from(owed.tap);
            binds += u8::from(owed.binds);
            terminals += u8::from(owed.terminal);
            gates += u8::from(owed.gate);
            daemon = next;
            index += 1;
        }
        assert!(maps == 1 && gates == 1);
        assert!(taps == u8::from(has_tap));
        assert!(binds == u8::from(sends_binds));
        assert!(terminals == u8::from(has_terminal));
        assert!(matches!(daemon.reading, Launch::Started));
        assert!(matches!(
            daemon.handover,
            Handover::Unneeded | Handover::Attached
        ));
        kani::cover!(
            has_tap && sends_binds && has_terminal && attach_late && held,
            "the launch owed everything, attached to late and held, ends started"
        );
        kani::cover!(
            !has_tap && !sends_binds && !has_terminal && !held,
            "the launch owed nothing but its maps and its gate ends started"
        );
    }
}
