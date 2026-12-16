//! How a box ends, and whether the lock of its id slot outlasts it.
//!
//! The launch model ends a box in the step its daemon dies in. In a launch
//! that is three moves: the supervisor reads the end of its lifeline, sends
//! the box's first process the kill, and leaves; and the box's processes
//! are gone a moment after the kill. This model is of those moves alone,
//! and of one question: is the box's id slot free while a process of the
//! box can still run?
//!
//! Who holds the lock is the kernel's answer, the table the planned order
//! of descriptors leaves (`fds`, D8). Who is alive is the model's.

use boxplan::fds::{self, FdState};

/// The broken variants, one defect each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndsMut {
    None,
    /// The supervisor leaves when it has sent the kill, without waiting for
    /// the box to be gone.
    LeavesEarly,
    /// The lock is the daemon's alone: the supervisor holds no copy.
    DaemonsLockAlone,
}

/// One instance: the mutant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndsDesign {
    pub mutant: EndsMut,
}

/// The instances, by name.
pub const ENDS_INSTANCES: [(&str, EndsDesign); 3] = [
    (
        "endsHonest",
        EndsDesign {
            mutant: EndsMut::None,
        },
    ),
    (
        "endsMutLeavesEarly",
        EndsDesign {
            mutant: EndsMut::LeavesEarly,
        },
    ),
    (
        "endsMutDaemonsLockAlone",
        EndsDesign {
            mutant: EndsMut::DaemonsLockAlone,
        },
    ),
];

/// The actions of [`step`], in the order they are offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EndAct {
    DaemonDies,
    SupervisorKillsTheBox,
    BoxIsGone,
    SupervisorLeaves,
    SupervisorIsKilled,
}

impl EndAct {
    /// Every action.
    pub const ALL: [EndAct; 5] = [
        EndAct::DaemonDies,
        EndAct::SupervisorKillsTheBox,
        EndAct::BoxIsGone,
        EndAct::SupervisorLeaves,
        EndAct::SupervisorIsKilled,
    ];
}

/// The model's state: who is alive, and what has been done to end the box.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct E {
    pub daemon_alive: bool,
    pub supervisor_alive: bool,
    /// Some process of the box can still run.
    pub box_alive: bool,
    pub kill_sent: bool,
    /// The supervisor was killed, and did not leave by itself.
    pub sup_killed: bool,
}

/// The state every run starts in: a box that runs, its daemon and its
/// supervisor alive.
#[must_use]
pub fn init(_: &EndsDesign) -> E {
    E {
        daemon_alive: true,
        supervisor_alive: true,
        box_alive: true,
        kill_sent: false,
        sup_killed: false,
    }
}

/// The table of a launch that reached its exec, for a daemon that holds
/// the lock of the box's slot: the kernel's own planned order, run by the
/// kernel. A refused step is a model bug, so it panics.
fn table() -> FdState {
    fds::run(FdState::initial(false, true), fds::fd_plan(false, false))
        .unwrap_or_else(|v| panic!("the planned order is refused: {v:?}"))
}

/// Whether the slot is locked: some process that is alive holds the lock
/// (A54). The `DaemonsLockAlone` mutant is D8 taken to be false: the
/// kernel's table gives the supervisor a copy, so the copy is written off
/// here, not stepped.
#[must_use]
pub fn locked(d: &EndsDesign, s: &E) -> bool {
    let held = table();
    (s.daemon_alive && held.daemon.slot_lock)
        || (s.supervisor_alive
            && held.supervisor.slot_lock
            && d.mutant != EndsMut::DaemonsLockAlone)
        || (s.box_alive && held.launch.slot_lock)
}

/// The transition relation: `None` when `a` is not enabled in `s`.
#[must_use]
pub fn step(d: &EndsDesign, s: &E, a: EndAct) -> Option<E> {
    let mut n = *s;
    let enabled = match a {
        EndAct::DaemonDies => {
            n.daemon_alive = false;
            s.daemon_alive
        }
        // The supervisor reads its lifeline's end and sends the kill.
        EndAct::SupervisorKillsTheBox => {
            n.kill_sent = true;
            s.supervisor_alive && !s.daemon_alive && s.box_alive && !s.kill_sent
        }
        // The kill has landed, or the program ended by itself.
        EndAct::BoxIsGone => {
            n.box_alive = false;
            s.box_alive
        }
        EndAct::SupervisorLeaves => {
            n.supervisor_alive = false;
            s.supervisor_alive
                && (!s.box_alive || (d.mutant == EndsMut::LeavesEarly && s.kill_sent))
        }
        // A program that disarmed its own signal outlives a supervisor that
        // was killed (the launch model's orphan rows).
        EndAct::SupervisorIsKilled => {
            n.supervisor_alive = false;
            n.sup_killed = true;
            s.supervisor_alive
        }
    };
    enabled.then_some(n)
}

/// A property: true in a state that keeps it.
pub type EndsPred = fn(&EndsDesign, &E) -> bool;

/// The slot is locked while a process of its box can run.
#[must_use]
pub fn slot_held_while_the_box_runs(d: &EndsDesign, s: &E) -> bool {
    !s.box_alive || locked(d, s)
}

/// The slot of a box that can still run is free only where its supervisor
/// was killed.
#[must_use]
pub fn free_slot_needs_supervisor_killed(d: &EndsDesign, s: &E) -> bool {
    slot_held_while_the_box_runs(d, s) || s.sup_killed
}

/// The slot is free: the goal no run may be cut off from.
#[must_use]
pub fn slot_is_free(d: &EndsDesign, s: &E) -> bool {
    !locked(d, s)
}

/// The properties, by name.
pub const ENDS_PROPERTIES: &[(&str, EndsPred)] = &[
    ("slotHeldWhileTheBoxRuns", slot_held_while_the_box_runs),
    (
        "freeSlotNeedsSupervisorKilled",
        free_slot_needs_supervisor_killed,
    ),
];
