//! Who holds which descriptor of a launch.
//!
//! A launch is read through closes. The daemon reads the status pipe's end
//! of file as "the program was exec'd, or the launch died". The supervisor
//! reads its lifeline's end of file as "the daemon is gone". The launch reads
//! a hang-up on a pipe as "my supervisor is gone". Each of these is true only
//! while the pipe's write end is held by exactly the process whose death it
//! stands for: one copy too many, in any process, and the close never comes.
//! And a box must inherit nothing: every descriptor of the daemon's that
//! reaches the program is something the box was never given.
//!
//! One kind of descriptor is made to cross. For a box with a range of ids
//! the daemon clones each of the box's binds itself and sends the clones to
//! the launch, which attaches them. A clone is a way into a directory of the host's, so it is held by
//! as few as can be: the daemon until it is sent, the launch until it is
//! attached, and the supervisor never.
//!
//! And one kind is meant to arrive: the program's standard streams. They
//! are the three descriptors the daemon gives the box, and never the three
//! the daemon runs with itself. A process that held the daemon's own
//! terminal could type into it. The supervisor puts the box's streams in
//! place of the daemon's as its first act, so the box's first process is
//! born with the right three and never holds the others.
//!
//! A box whose streams are a terminal makes that terminal itself, inside
//! its own root, and its launch sends the terminal's master to the daemon.
//! The master is close-on-exec and the hang-up of a terminal is the close
//! of its last master: it is the launch's until it is sent, the daemon's
//! alone from then on, and never the supervisor's or the program's.
//!
//! One descriptor of the daemon's own stays with the supervisor: the lock
//! of the box's id slot, where the daemon holds one. The slot's range is
//! the box's for as long as a process of the box can run, and the
//! supervisor is there for that long, so it keeps the lock it was born
//! with. The launch closes its copy and the program never has one.
//!
//! This module holds the table. [`Held`] is what one process holds, [`FdState`]
//! is the three processes of a launch, and [`apply`] is the kernel's rules for
//! the steps that open, copy and close descriptors: a clone copies the whole
//! table of the parent, a close drops one process's copy, and an exec drops
//! what is close-on-exec. [`fd_plan`] is the order the shell follows. The
//! shell closes what this module says and nothing else.
//!
//! The table is of one launch: its daemon, its supervisor and its first
//! process. "Alone" and "never" in the theorems below are said of those
//! three. Everything else the daemon holds is one entry (`other`), the
//! descriptors of its other launches among them, and what a launch born
//! meanwhile holds of this one is the shell's to close, and is not proved
//! here.

// Checked by Verus against this file as compiled; see `src/ids.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// The table of a process that holds no descriptor of a launch, nor any
/// other the daemon had open.
pub open spec fn nothing_held() -> Held {
    Held {
        slot_lock: false,
        status_read: false,
        status_write: false,
        control_read: false,
        control_write: false,
        lifeline_read: false,
        lifeline_write: false,
        info_read: false,
        info_write: false,
        alive_read: false,
        alive_write: false,
        supervisor_pidfd: false,
        launch_pidfd: false,
        binds: false,
        daemon_streams: false,
        box_streams: false,
        terminal_master: false,
        other: false,
    }
}

/// A process that holds nothing.
pub open spec fn holds_nothing(held: Held) -> bool {
    held == nothing_held()
}

/// A process that holds the box's standard streams and nothing else: what
/// a program starts with.
pub open spec fn holds_only_its_streams(held: Held) -> bool {
    held == Held { box_streams: true, ..nothing_held() }
}

/// What may be copied into the box's first process: nothing that is the
/// daemon's own (its ends of the four pipes, its descriptor for the
/// supervisor, its standard streams, anything else it had open), and no
/// descriptor for the box's first process itself.
pub open spec fn fit_for_the_box(held: Held) -> bool {
    &&& !held.status_read
    &&& !held.control_write
    &&& !held.lifeline_write
    &&& !held.info_read
    &&& !held.supervisor_pidfd
    &&& !held.launch_pidfd
    &&& !held.daemon_streams
    &&& !held.other
}

/// The lifeline's write end is held by the daemon and by nobody else, so its
/// close is the daemon's end and nothing else's.
pub open spec fn lifeline_is_the_daemons_alone(state: FdState) -> bool {
    &&& state.daemon.lifeline_write
    &&& !state.supervisor.lifeline_write
    &&& !state.launch.lifeline_write
}

/// The write end of the pipe the launch looks at is held by the supervisor
/// and by nobody else, so a hang-up on it is the supervisor's end.
pub open spec fn alive_is_the_supervisors_alone(state: FdState) -> bool {
    &&& state.supervisor.alive_write
    &&& !state.daemon.alive_write
    &&& !state.launch.alive_write
}

/// What D2 to D8 say of one state. [`apply`] keeps it; so every state
/// reached by any number of steps has it.
pub open spec fn descriptors_are_sound(state: FdState) -> bool {
    // D2: nothing of the daemon's own is in the box's first process.
    &&& fit_for_the_box(state.launch)
    // D3: a supervisor that waits on its lifeline is one that exists, and
    // the lifeline is then the daemon's alone.
    &&& (state.waiting ==> state.supervisor_exists && lifeline_is_the_daemons_alone(state))
    // D4: a process that does not exist holds nothing, and one that has
    // become the program holds its standard streams and nothing else (D6).
    &&& (!state.launch_exists ==> holds_nothing(state.launch))
    &&& (state.executed ==> holds_only_its_streams(state.launch))
    // D5: the supervisor holds no clone of a bind, and the daemon makes
    // none before the supervisor exists, so no clone of a process copies
    // one.
    &&& !state.supervisor.binds
    &&& (state.daemon.binds ==> state.supervisor_exists)
    // D7: the same for the master of the box's terminal, which the daemon
    // is sent by a launch.
    &&& !state.supervisor.terminal_master
    &&& (state.daemon.terminal_master ==> state.supervisor_exists)
    // D8: a supervisor holds the lock of the box's id slot where the daemon
    // does.
    &&& (state.supervisor_exists ==> state.supervisor.slot_lock == state.daemon.slot_lock)
}

/// The table when a launch has reached its exec and its supervisor waits,
/// for a box whose streams are a terminal of its own (`has_terminal`) or
/// are not: [`FdState::as_planned`], as a specification.
pub open spec fn descriptors_as_planned(state: FdState, has_terminal: bool) -> bool {
    &&& state.executed
    &&& state.waiting
    &&& holds_only_its_streams(state.launch)
    // The supervisor: its lifeline, the write end the launch looked at, the
    // box's first process, and the lock of the box's slot where the daemon
    // holds one.
    &&& state.supervisor == Held {
        slot_lock: state.daemon.slot_lock,
        lifeline_read: true,
        alive_write: true,
        launch_pidfd: true,
        ..nothing_held()
    }
    // The daemon: its ends of the four pipes, its supervisor, its own
    // standard streams, the master of the box's terminal when the box has
    // one and no such master when it has none, and whatever else it had
    // open before. Its copies of the box's streams are closed.
    &&& state.daemon == Held {
        status_read: true,
        control_write: true,
        lifeline_write: true,
        info_read: true,
        supervisor_pidfd: true,
        daemon_streams: true,
        terminal_master: has_terminal,
        slot_lock: state.daemon.slot_lock,
        other: state.daemon.other,
        ..nothing_held()
    }
}

/// What one accepted step keeps of the table, and what it relies on: D2 to
/// D8 for the one step from `state` to `next`. [`apply`] and the function of
/// each step promise it.
pub open spec fn step_keeps_the_table(state: FdState, step: FdStep, next: FdState) -> bool {
    // D2 to D8 as [`descriptors_are_sound`] says them.
    &&& (descriptors_are_sound(state) ==> descriptors_are_sound(next))
    // D3, where the signal is relied on.
    &&& (step is Look ==> alive_is_the_supervisors_alone(state) && state.launch.alive_read)
    &&& (step is Wait ==> lifeline_is_the_daemons_alone(state) && state.supervisor.lifeline_read)
    // D4.
    &&& (step is Exec ==> next.executed && holds_only_its_streams(next.launch))
    &&& (state.executed ==> next.executed && next.launch == state.launch)
    // D6: a program has the box's streams, and had them as the launch.
    &&& (step is Exec ==> state.launch.box_streams)
    // D7: the daemon comes by a terminal's master only when a launch that
    // holds it sends it, and a launch that holds one does not become the
    // program.
    &&& (next.daemon.terminal_master && !state.daemon.terminal_master
        ==> step is SendTerminal && state.launch.terminal_master)
    &&& (step is Exec ==> !state.launch.terminal_master)
    // D7: a master the daemon holds stays the daemon's, and a launch's
    // leaves it only by the send.
    &&& (state.daemon.terminal_master ==> next.daemon.terminal_master)
    &&& (descriptors_are_sound(state) && state.launch.terminal_master && !next.launch.terminal_master
        ==> step is SendTerminal)
    // D5: the launch comes by a clone of a bind only when the daemon,
    // holding it, sends it.
    &&& (descriptors_are_sound(state) && next.launch.binds && !state.launch.binds
        ==> step is SendBinds && state.daemon.binds)
    // A descriptor crosses the control socket only between its two ends:
    // the daemon's and the launch's, both held.
    &&& (step is SendBinds || step is SendTerminal
        ==> state.daemon.control_write && state.launch.control_read)
    // D8: the lock of the box's slot stays the daemon's, and a supervisor's
    // from its birth.
    &&& next.daemon.slot_lock == state.daemon.slot_lock
    &&& (state.supervisor_exists ==> next.supervisor.slot_lock == state.supervisor.slot_lock)
    // What the daemon had open before stays the daemon's to keep, its own
    // streams included.
    &&& next.daemon.other == state.daemon.other
    &&& next.daemon.daemon_streams == state.daemon.daemon_streams
}


/// What [`apply`] returns: the step's own function of the table.
pub closed spec fn step_result(state: FdState, step: FdStep) -> Result<FdState, FdViolation> {
    match step {
        FdStep::OpenPipes => open_pipes(state),
        FdStep::CloneSupervisor => clone_supervisor(state),
        FdStep::DaemonClosesChildEnds => daemon_closes_child_ends(state),
        FdStep::SupervisorClosesStrays => supervisor_closes_strays(state),
        FdStep::OpenAlive => open_alive(state),
        FdStep::CloneLaunch => clone_launch(state),
        FdStep::LaunchClosesSupervisorEnds => launch_closes_supervisor_ends(state),
        FdStep::SupervisorClosesLaunchEnds => supervisor_closes_launch_ends(state),
        FdStep::Look => look(state),
        FdStep::Wait => wait(state),
        FdStep::MakeBinds => make_binds(state),
        FdStep::SendBinds => send_binds(state),
        FdStep::DaemonClosesBinds => daemon_closes_binds(state),
        FdStep::AttachBinds => attach_binds(state),
        FdStep::MakeTerminal => make_terminal(state),
        FdStep::SendTerminal => send_terminal(state),
        FdStep::Exec => exec(state),
    }
}

/// What [`run`] returns: the steps taken in order from `state`, up to the
/// first that is refused.
pub open spec fn run_result(state: FdState, steps: Seq<FdStep>) -> Result<FdState, FdViolation>
    decreases steps.len(),
{
    if steps.len() == 0 {
        Ok(state)
    } else {
        match step_result(state, steps[0]) {
            Err(violation) => Err(violation),
            Ok(next) => run_result(next, steps.skip(1)),
        }
    }
}

/// The table before anything is opened: the daemon holds its own standard
/// streams, the three it is to give the box, the lock of the box's id slot
/// where it holds one, and whatever else it had open.
pub open spec fn initial_state(daemon_holds_others: bool, holds_slot_lock: bool) -> FdState {
    FdState {
        daemon: Held {
            daemon_streams: true,
            box_streams: true,
            slot_lock: holds_slot_lock,
            other: daemon_holds_others,
            ..nothing_held()
        },
        supervisor: nothing_held(),
        launch: nothing_held(),
        pipes_open: false,
        supervisor_exists: false,
        alive_open: false,
        launch_exists: false,
        waiting: false,
        executed: false,
    }
}

/// The steps of a launch, in order.
pub open spec fn planned_descriptors(sends_binds: bool, has_terminal: bool) -> Seq<FdStep> {
    match (sends_binds, has_terminal) {
        (true, true) => Seq::empty()
            .push(FdStep::OpenPipes)
            .push(FdStep::CloneSupervisor)
            .push(FdStep::DaemonClosesChildEnds)
            .push(FdStep::SupervisorClosesStrays)
            .push(FdStep::OpenAlive)
            .push(FdStep::CloneLaunch)
            .push(FdStep::LaunchClosesSupervisorEnds)
            .push(FdStep::Look)
            .push(FdStep::SupervisorClosesLaunchEnds)
            .push(FdStep::Wait)
            .push(FdStep::MakeBinds)
            .push(FdStep::SendBinds)
            .push(FdStep::DaemonClosesBinds)
            .push(FdStep::AttachBinds)
            .push(FdStep::MakeTerminal)
            .push(FdStep::SendTerminal)
            .push(FdStep::Look)
            .push(FdStep::Exec)
        ,
        (true, false) => Seq::empty()
            .push(FdStep::OpenPipes)
            .push(FdStep::CloneSupervisor)
            .push(FdStep::DaemonClosesChildEnds)
            .push(FdStep::SupervisorClosesStrays)
            .push(FdStep::OpenAlive)
            .push(FdStep::CloneLaunch)
            .push(FdStep::LaunchClosesSupervisorEnds)
            .push(FdStep::Look)
            .push(FdStep::SupervisorClosesLaunchEnds)
            .push(FdStep::Wait)
            .push(FdStep::MakeBinds)
            .push(FdStep::SendBinds)
            .push(FdStep::DaemonClosesBinds)
            .push(FdStep::AttachBinds)
            .push(FdStep::Look)
            .push(FdStep::Exec)
        ,
        (false, true) => Seq::empty()
            .push(FdStep::OpenPipes)
            .push(FdStep::CloneSupervisor)
            .push(FdStep::DaemonClosesChildEnds)
            .push(FdStep::SupervisorClosesStrays)
            .push(FdStep::OpenAlive)
            .push(FdStep::CloneLaunch)
            .push(FdStep::LaunchClosesSupervisorEnds)
            .push(FdStep::Look)
            .push(FdStep::SupervisorClosesLaunchEnds)
            .push(FdStep::Wait)
            .push(FdStep::MakeTerminal)
            .push(FdStep::SendTerminal)
            .push(FdStep::Look)
            .push(FdStep::Exec)
        ,
        (false, false) => Seq::empty()
            .push(FdStep::OpenPipes)
            .push(FdStep::CloneSupervisor)
            .push(FdStep::DaemonClosesChildEnds)
            .push(FdStep::SupervisorClosesStrays)
            .push(FdStep::OpenAlive)
            .push(FdStep::CloneLaunch)
            .push(FdStep::LaunchClosesSupervisorEnds)
            .push(FdStep::Look)
            .push(FdStep::SupervisorClosesLaunchEnds)
            .push(FdStep::Wait)
            .push(FdStep::Look)
            .push(FdStep::Exec)
        ,
    }
}

/// D1: run from the initial table, every step of each plan is accepted and
/// the table at the end is as planned.
pub proof fn lemma_the_planned_order_leaves_the_planned_table(
    daemon_holds_others: bool,
    holds_slot_lock: bool,
    sends_binds: bool,
    has_terminal: bool,
)
    ensures
        run_result(
            initial_state(daemon_holds_others, holds_slot_lock),
            planned_descriptors(sends_binds, has_terminal),
        ) is Ok,
        descriptors_as_planned(
            run_result(
                initial_state(daemon_holds_others, holds_slot_lock),
                planned_descriptors(sends_binds, has_terminal),
            )->Ok_0,
            has_terminal,
        ),
{
    match (daemon_holds_others, holds_slot_lock, sends_binds, has_terminal) {
        (false, false, false, false) => {
            assert(run_result(initial_state(false, false), planned_descriptors(false, false)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(false, false), planned_descriptors(false, false))->Ok_0,
                false,
            )) by (compute);
        },
        (false, false, false, true) => {
            assert(run_result(initial_state(false, false), planned_descriptors(false, true)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(false, false), planned_descriptors(false, true))->Ok_0,
                true,
            )) by (compute);
        },
        (false, false, true, false) => {
            assert(run_result(initial_state(false, false), planned_descriptors(true, false)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(false, false), planned_descriptors(true, false))->Ok_0,
                false,
            )) by (compute);
        },
        (false, false, true, true) => {
            assert(run_result(initial_state(false, false), planned_descriptors(true, true)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(false, false), planned_descriptors(true, true))->Ok_0,
                true,
            )) by (compute);
        },
        (false, true, false, false) => {
            assert(run_result(initial_state(false, true), planned_descriptors(false, false)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(false, true), planned_descriptors(false, false))->Ok_0,
                false,
            )) by (compute);
        },
        (false, true, false, true) => {
            assert(run_result(initial_state(false, true), planned_descriptors(false, true)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(false, true), planned_descriptors(false, true))->Ok_0,
                true,
            )) by (compute);
        },
        (false, true, true, false) => {
            assert(run_result(initial_state(false, true), planned_descriptors(true, false)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(false, true), planned_descriptors(true, false))->Ok_0,
                false,
            )) by (compute);
        },
        (false, true, true, true) => {
            assert(run_result(initial_state(false, true), planned_descriptors(true, true)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(false, true), planned_descriptors(true, true))->Ok_0,
                true,
            )) by (compute);
        },
        (true, false, false, false) => {
            assert(run_result(initial_state(true, false), planned_descriptors(false, false)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(true, false), planned_descriptors(false, false))->Ok_0,
                false,
            )) by (compute);
        },
        (true, false, false, true) => {
            assert(run_result(initial_state(true, false), planned_descriptors(false, true)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(true, false), planned_descriptors(false, true))->Ok_0,
                true,
            )) by (compute);
        },
        (true, false, true, false) => {
            assert(run_result(initial_state(true, false), planned_descriptors(true, false)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(true, false), planned_descriptors(true, false))->Ok_0,
                false,
            )) by (compute);
        },
        (true, false, true, true) => {
            assert(run_result(initial_state(true, false), planned_descriptors(true, true)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(true, false), planned_descriptors(true, true))->Ok_0,
                true,
            )) by (compute);
        },
        (true, true, false, false) => {
            assert(run_result(initial_state(true, true), planned_descriptors(false, false)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(true, true), planned_descriptors(false, false))->Ok_0,
                false,
            )) by (compute);
        },
        (true, true, false, true) => {
            assert(run_result(initial_state(true, true), planned_descriptors(false, true)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(true, true), planned_descriptors(false, true))->Ok_0,
                true,
            )) by (compute);
        },
        (true, true, true, false) => {
            assert(run_result(initial_state(true, true), planned_descriptors(true, false)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(true, true), planned_descriptors(true, false))->Ok_0,
                false,
            )) by (compute);
        },
        (true, true, true, true) => {
            assert(run_result(initial_state(true, true), planned_descriptors(true, true)) is Ok
                && descriptors_as_planned(
                run_result(initial_state(true, true), planned_descriptors(true, true))->Ok_0,
                true,
            )) by (compute);
        },
    }
}

} // verus!

/// What one process holds: for each descriptor of a launch, whether this
/// process has a copy of it open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify, derive(Structural))]
pub struct Held {
    /// The status pipe's read end: the daemon reads the launch's records.
    pub status_read: bool,
    /// The status pipe's write end. Its last close is the program's exec, or
    /// the launch's death.
    pub status_write: bool,
    /// The control pipe's read end: the supervisor, then the launch, wait on
    /// it.
    pub control_read: bool,
    /// The control pipe's write end: the daemon's "maps written" and "gate
    /// open".
    pub control_write: bool,
    /// The lifeline's read end: the supervisor waits on it.
    pub lifeline_read: bool,
    /// The lifeline's write end. Its last close is the daemon's end.
    pub lifeline_write: bool,
    /// The read end of the pipe on which the supervisor names the box's first
    /// process.
    pub info_read: bool,
    /// That pipe's write end.
    pub info_write: bool,
    /// The read end of the pipe the launch looks at.
    pub alive_read: bool,
    /// That pipe's write end. Its last close is the supervisor's end.
    pub alive_write: bool,
    /// The daemon's descriptor for the supervisor.
    pub supervisor_pidfd: bool,
    /// The supervisor's descriptor for the box's first process.
    pub launch_pidfd: bool,
    /// The clones of the box's binds, which the daemon of a box with a range
    /// of ids makes: detached mounts of what the box is given.
    pub binds: bool,
    /// The daemon's own standard streams: descriptors 0 to 2 as the daemon
    /// runs with them. Not close-on-exec.
    pub daemon_streams: bool,
    /// The box's standard streams: the three descriptors the daemon gives
    /// this box, which the program is to start with as its 0 to 2.
    pub box_streams: bool,
    /// The master of the box's terminal, for a box whose streams are one:
    /// the other side of what the program reads and writes. Close-on-exec.
    pub terminal_master: bool,
    /// The lock of the box's id slot: the open of the slot's file that a
    /// daemon which locks its slots holds. The table does not rely on its
    /// being close-on-exec.
    pub slot_lock: bool,
    /// Anything else the daemon had open when it created the box: other
    /// boxes' pipes, sockets, files. Not all of it is close-on-exec.
    pub other: bool,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Held {
    /// A process that holds nothing.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            holds_nothing(result),
    ))]
    pub fn nothing() -> Self {
        Self {
            slot_lock: false,
            status_read: false,
            status_write: false,
            control_read: false,
            control_write: false,
            lifeline_read: false,
            lifeline_write: false,
            info_read: false,
            info_write: false,
            alive_read: false,
            alive_write: false,
            supervisor_pidfd: false,
            launch_pidfd: false,
            binds: false,
            daemon_streams: false,
            box_streams: false,
            terminal_master: false,
            other: false,
        }
    }

    /// A process that holds the box's standard streams and nothing else:
    /// what a program starts with.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            holds_only_its_streams(result),
    ))]
    pub fn only_the_streams() -> Self {
        let mut held = Self::nothing();
        held.box_streams = true;
        // Each field's value, said once. A solver that knows them compares the
        // two tables field by field; left to itself it tries the fields'
        // values in combination.
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(!held.status_read);
            assert(!held.status_write);
            assert(!held.control_read);
            assert(!held.control_write);
            assert(!held.lifeline_read);
            assert(!held.lifeline_write);
            assert(!held.info_read);
            assert(!held.info_write);
            assert(!held.alive_read);
            assert(!held.alive_write);
            assert(!held.supervisor_pidfd);
            assert(!held.launch_pidfd);
            assert(!held.binds);
            assert(!held.daemon_streams);
            assert(held.box_streams);
            assert(!held.terminal_master);
            assert(!held.slot_lock);
            assert(!held.other);
        }
        held
    }

    /// Whether a process holding this may be copied to make the box's first
    /// process: it holds nothing that is the daemon's own.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        returns
            fit_for_the_box(self),
    ))]
    pub fn is_fit_for_the_box(self) -> bool {
        !self.status_read
            && !self.control_write
            && !self.lifeline_write
            && !self.info_read
            && !self.supervisor_pidfd
            && !self.launch_pidfd
            && !self.daemon_streams
            && !self.other
    }

    /// What the supervisor keeps of the copy of the daemon's table it is
    /// born with: its own ends of the four pipes, the box's standard
    /// streams and the lock of the box's slot, and nothing else. This is the list the shell closes by. It
    /// closes everything else, so a pipe opened before it goes too, and it
    /// puts the box's streams where the daemon's own were.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            fit_for_the_box(result),
            result.status_write == self.status_write,
            result.control_read == self.control_read,
            result.lifeline_read == self.lifeline_read,
            result.info_write == self.info_write,
            result.box_streams == self.box_streams,
            !result.alive_read,
            !result.alive_write,
            !result.binds,
            !result.terminal_master,
            result.slot_lock == self.slot_lock,
        returns
            (Held {
                slot_lock: self.slot_lock,
                status_write: self.status_write,
                control_read: self.control_read,
                lifeline_read: self.lifeline_read,
                info_write: self.info_write,
                box_streams: self.box_streams,
                ..nothing_held()
            }),
    ))]
    pub fn without_strays(self) -> Self {
        Held {
            slot_lock: self.slot_lock,
            status_write: self.status_write,
            control_read: self.control_read,
            lifeline_read: self.lifeline_read,
            info_write: self.info_write,
            box_streams: self.box_streams,
            ..Self::nothing()
        }
    }

    /// What the program holds of what its launch held: an exec drops what
    /// is close-on-exec. Every descriptor a launch opens is. Standard
    /// streams are not, and the lock of the box's slot and what else the
    /// daemon had open may not be.
    ///
    /// # Errors
    ///
    /// The [`FdViolation`] the exec would be: the program would hold
    /// something of the daemon's, start without the box's streams, or lose
    /// the only master of its terminal.
    #[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            match result {
                Ok(program) => holds_only_its_streams(program) && self.box_streams
                    && !self.terminal_master,
                Err(_) => true,
            },
        returns
            ({
                let kept = Held {
                    daemon_streams: self.daemon_streams,
                    box_streams: self.box_streams,
                    slot_lock: self.slot_lock,
                    other: self.other,
                    ..nothing_held()
                };
                if self.terminal_master {
                    Err(FdViolation::TerminalNotSent)
                } else if kept.other || kept.daemon_streams || kept.slot_lock {
                    Err(FdViolation::WouldInherit)
                } else if !kept.box_streams {
                    Err(FdViolation::WithoutStreams)
                } else {
                    Ok(kept)
                }
            }),
    ))]
    pub fn across_an_exec(self) -> Result<Self, FdViolation> {
        // What an exec keeps: the standard streams, the daemon's and the
        // box's, the lock of the box's slot, and what else the daemon had
        // open.
        let kept = Held {
            daemon_streams: self.daemon_streams,
            box_streams: self.box_streams,
            slot_lock: self.slot_lock,
            other: self.other,
            ..Self::nothing()
        };
        if self.terminal_master {
            Err(FdViolation::TerminalNotSent)
        } else if kept.other || kept.daemon_streams || kept.slot_lock {
            Err(FdViolation::WouldInherit)
        } else if !kept.box_streams {
            Err(FdViolation::WithoutStreams)
        } else {
            Ok(kept)
        }
    }
}

/// One step that changes who holds what, or that relies on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum FdStep {
    /// The daemon opens the status, control, lifeline and information pipes,
    /// every end close-on-exec.
    OpenPipes,
    /// The daemon clones the supervisor, which is born with a copy of every
    /// descriptor the daemon holds. The daemon gets a descriptor for it.
    CloneSupervisor,
    /// The daemon closes the ends that are the supervisor's, and its copies
    /// of the box's standard streams.
    DaemonClosesChildEnds,
    /// The supervisor puts the box's standard streams in place of the
    /// daemon's own, and closes everything else but its own ends of the four
    /// pipes.
    SupervisorClosesStrays,
    /// The supervisor opens the pipe the launch will look at.
    OpenAlive,
    /// The supervisor clones the box's first process, which is born with a
    /// copy of every descriptor the supervisor holds. The supervisor gets a
    /// descriptor for it.
    CloneLaunch,
    /// The launch closes what is the supervisor's: the write end of the pipe
    /// it looks at, the lifeline, the information pipe, the lock of the
    /// box's slot.
    LaunchClosesSupervisorEnds,
    /// The supervisor closes what is the launch's: the read end of the pipe
    /// the launch looks at, the status and control pipes, the box's standard
    /// streams, and the information pipe once it has named the launch.
    SupervisorClosesLaunchEnds,
    /// The launch looks whether its supervisor is still there.
    Look,
    /// The supervisor starts to wait on its lifeline.
    Wait,
    /// The daemon clones each of the box's binds: detached mounts, which it
    /// alone holds.
    MakeBinds,
    /// The daemon sends the clones to the launch over the control channel.
    /// The launch then holds them too.
    SendBinds,
    /// The daemon closes its copies of the clones.
    DaemonClosesBinds,
    /// The launch attaches each clone inside the box's root and closes it.
    AttachBinds,
    /// The launch opens a terminal of the box's own. Its slave becomes the
    /// box's standard streams; its master is the launch's to send.
    MakeTerminal,
    /// The launch sends the terminal's master to the daemon over the control
    /// channel and closes its own copy.
    SendTerminal,
    /// The launch execs the program.
    Exec,
}

impl FdStep {
    /// Every step, for a harness that ranges over them.
    pub const ALL: [FdStep; 17] = [
        FdStep::OpenPipes,
        FdStep::CloneSupervisor,
        FdStep::DaemonClosesChildEnds,
        FdStep::SupervisorClosesStrays,
        FdStep::OpenAlive,
        FdStep::CloneLaunch,
        FdStep::LaunchClosesSupervisorEnds,
        FdStep::SupervisorClosesLaunchEnds,
        FdStep::Look,
        FdStep::Wait,
        FdStep::MakeBinds,
        FdStep::SendBinds,
        FdStep::DaemonClosesBinds,
        FdStep::AttachBinds,
        FdStep::MakeTerminal,
        FdStep::SendTerminal,
        FdStep::Exec,
    ];
}

/// The steps of a launch that touch descriptors, in an order the shell may
/// follow: for a daemon that sends the launch its binds (`sends_binds`) or
/// one that leaves the launch to clone them, and for a box whose streams
/// are a terminal of its own (`has_terminal`) or are not. After the second
/// clone the supervisor and the launch run side by side; this is one
/// interleaving, and D2 to D8 hold of every other.
///
/// THEOREM D1: run from [`FdState::initial`], every step of
/// each plan is accepted by [`apply`], and the table at the end is as
/// planned: the program holds its standard streams and nothing else, the
/// supervisor holds its lifeline, the pipe the launch looked at and the
/// box's first process, and the daemon holds its own ends, its own streams,
/// the master of the box's terminal when it has one and no such master
/// when it has none, and what it had before. Nobody holds a clone of a
/// bind, and nobody but the program holds the box's streams.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // The plan is the one the specification gives, of which D1 is
        // proved (`lemma_the_planned_order_leaves_the_planned_table`).
        result@ == planned_descriptors(sends_binds, has_terminal),
))]
pub fn fd_plan(sends_binds: bool, has_terminal: bool) -> &'static [FdStep] {
    match (sends_binds, has_terminal) {
        (true, true) => &[
            FdStep::OpenPipes,
            FdStep::CloneSupervisor,
            FdStep::DaemonClosesChildEnds,
            FdStep::SupervisorClosesStrays,
            FdStep::OpenAlive,
            FdStep::CloneLaunch,
            FdStep::LaunchClosesSupervisorEnds,
            FdStep::Look,
            FdStep::SupervisorClosesLaunchEnds,
            FdStep::Wait,
            FdStep::MakeBinds,
            FdStep::SendBinds,
            FdStep::DaemonClosesBinds,
            FdStep::AttachBinds,
            FdStep::MakeTerminal,
            FdStep::SendTerminal,
            FdStep::Look,
            FdStep::Exec,
        ],
        (true, false) => &[
            FdStep::OpenPipes,
            FdStep::CloneSupervisor,
            FdStep::DaemonClosesChildEnds,
            FdStep::SupervisorClosesStrays,
            FdStep::OpenAlive,
            FdStep::CloneLaunch,
            FdStep::LaunchClosesSupervisorEnds,
            FdStep::Look,
            FdStep::SupervisorClosesLaunchEnds,
            FdStep::Wait,
            FdStep::MakeBinds,
            FdStep::SendBinds,
            FdStep::DaemonClosesBinds,
            FdStep::AttachBinds,
            FdStep::Look,
            FdStep::Exec,
        ],
        (false, true) => &[
            FdStep::OpenPipes,
            FdStep::CloneSupervisor,
            FdStep::DaemonClosesChildEnds,
            FdStep::SupervisorClosesStrays,
            FdStep::OpenAlive,
            FdStep::CloneLaunch,
            FdStep::LaunchClosesSupervisorEnds,
            FdStep::Look,
            FdStep::SupervisorClosesLaunchEnds,
            FdStep::Wait,
            FdStep::MakeTerminal,
            FdStep::SendTerminal,
            FdStep::Look,
            FdStep::Exec,
        ],
        (false, false) => &[
            FdStep::OpenPipes,
            FdStep::CloneSupervisor,
            FdStep::DaemonClosesChildEnds,
            FdStep::SupervisorClosesStrays,
            FdStep::OpenAlive,
            FdStep::CloneLaunch,
            FdStep::LaunchClosesSupervisorEnds,
            FdStep::Look,
            FdStep::SupervisorClosesLaunchEnds,
            FdStep::Wait,
            FdStep::Look,
            FdStep::Exec,
        ],
    }
}

/// The descriptors of a launch: what each of its three processes holds, and
/// how far the launch has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct FdState {
    /// What the daemon holds.
    pub daemon: Held,
    /// What the supervisor holds.
    pub supervisor: Held,
    /// What the box's first process holds: the launch, and after its exec the
    /// program.
    pub launch: Held,
    /// The four pipes are open.
    pub pipes_open: bool,
    /// The supervisor exists.
    pub supervisor_exists: bool,
    /// The pipe the launch looks at is open.
    pub alive_open: bool,
    /// The box's first process exists.
    pub launch_exists: bool,
    /// The supervisor waits on its lifeline.
    pub waiting: bool,
    /// The launch has become the program.
    pub executed: bool,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl FdState {
    /// The table before a launch: only the daemon exists. It holds its own
    /// standard streams, the three it is to give the box, the lock of the
    /// box's id slot where it holds one (`holds_slot_lock`), and whatever
    /// else it had open (`daemon_holds_others`).
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == initial_state(daemon_holds_others, holds_slot_lock),
            descriptors_are_sound(result),
            !result.executed,
            !result.launch_exists,
            result.daemon.other == daemon_holds_others,
            result.daemon.daemon_streams,
            result.daemon.box_streams,
            result.daemon.slot_lock == holds_slot_lock,
    ))]
    pub fn initial(daemon_holds_others: bool, holds_slot_lock: bool) -> Self {
        let mut daemon = Held::nothing();
        daemon.daemon_streams = true;
        daemon.box_streams = true;
        daemon.slot_lock = holds_slot_lock;
        daemon.other = daemon_holds_others;
        Self {
            daemon,
            supervisor: Held::nothing(),
            launch: Held::nothing(),
            pipes_open: false,
            supervisor_exists: false,
            alive_open: false,
            launch_exists: false,
            waiting: false,
            executed: false,
        }
    }

    /// Whether the table is the one a launch that reached its exec must
    /// leave: the program with its standard streams and nothing else, the
    /// supervisor with its lifeline, the write end the launch looked at, the
    /// box's first process and the lock of the box's slot where the daemon
    /// holds one, the daemon with its own ends of the pipes,
    /// its supervisor, its own streams, what it had before, and the master
    /// of the box's terminal when the box has one (`has_terminal`) and no
    /// such master when it has none.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == descriptors_as_planned(self, has_terminal),
    ))]
    pub fn as_planned(self, has_terminal: bool) -> bool {
        let mut supervisor = Held::nothing();
        supervisor.lifeline_read = true;
        supervisor.alive_write = true;
        supervisor.launch_pidfd = true;
        supervisor.slot_lock = self.daemon.slot_lock;
        let mut daemon = Held::nothing();
        daemon.status_read = true;
        daemon.control_write = true;
        daemon.lifeline_write = true;
        daemon.info_read = true;
        daemon.supervisor_pidfd = true;
        daemon.daemon_streams = true;
        daemon.terminal_master = has_terminal;
        daemon.slot_lock = self.daemon.slot_lock;
        daemon.other = self.daemon.other;
        self.executed
            && self.waiting
            && self.launch == Held::only_the_streams()
            && self.supervisor == supervisor
            && self.daemon == daemon
    }
}

/// Why the model refuses a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum FdViolation {
    /// The step was taken before, and is taken once.
    Twice(FdStep),
    /// The step needs the four pipes.
    NeedsPipes(FdStep),
    /// The step needs the supervisor.
    NeedsSupervisor(FdStep),
    /// The step needs the box's first process, before it has become the
    /// program.
    NeedsLaunch(FdStep),
    /// The supervisor would be copied into the box while it still holds
    /// something of the daemon's.
    WouldLeakIntoTheBox,
    /// The launch would look at a pipe whose write end is not the
    /// supervisor's alone: it would see nothing when the supervisor died.
    LookSeesNothing,
    /// The supervisor would wait on a lifeline whose write end is not the
    /// daemon's alone: it would not see the daemon's end.
    LifelineHeldElsewhere,
    /// The program would inherit a descriptor that is not close-on-exec.
    WouldInherit,
    /// The daemon would send clones it does not hold, or over a control
    /// channel one of the two has closed.
    CannotSend,
    /// The launch would attach clones it was not sent.
    NothingToAttach,
    /// The program would start without the box's standard streams: the first
    /// three files it opened would take their numbers.
    WithoutStreams,
    /// The launch would send a terminal's master it does not hold, or over
    /// a control channel one of the two has closed.
    NoTerminalToSend,
    /// The program's terminal would hang up as the program started: its
    /// master is close-on-exec, and the launch still holds the only one.
    TerminalNotSent,
}

/// The kernel's rules for one step, as far as the launch depends on them.
///
/// * A clone copies every descriptor of the parent into the child.
/// * A close drops the closing process's copy and nobody else's.
/// * An exec drops what is close-on-exec. Every descriptor a launch opens is;
///   what else the daemon had open may not be.
/// * A pipe reads as closed only when no process holds its write end.
/// * A descriptor sent over a socket is held by the receiver too; the
///   sender's copy stays open until the sender closes it.
///
/// THEOREM D2: for every state reachable from an initial state by
/// any sequence of steps, the box's first process holds nothing that is the
/// daemon's own, whatever the daemon had open. The clone that makes it is
/// accepted only from a supervisor that has closed all of it.
///
/// THEOREM D3: two closes are the signals they are read as. A look is
/// accepted only while the write end the launch looks at is the supervisor's
/// alone, and a supervisor waits on its lifeline only while the lifeline's
/// write end is the daemon's alone, which no later step changes. That the
/// status pipe closes only on an exec or a death is S2 with A10, and D1
/// gives who holds its ends.
///
/// THEOREM D4: the program holds no descriptor of the launch.
/// After an accepted exec the box's first process holds its standard
/// streams and nothing else, whatever steps came before, and no later step
/// gives it anything.
///
/// THEOREM D5: a clone of a bind is held by the daemon, by the
/// launch, and by nobody else. Whatever steps are run, in whatever order,
/// the supervisor never holds one; the launch gets one only by a send, from
/// a daemon that holds it; and the program holds none (D4).
///
/// THEOREM D6: a program's standard streams are the box's, and
/// never the daemon's own. The box's are the three the daemon gave it; for
/// a box with a terminal of its own they are that terminal, which the
/// launch puts in their place, and the table does not tell the two apart.
/// Whatever steps are run,
/// in whatever order, the box's first process never holds the daemon's own
/// streams (D2), an exec is accepted only from a launch that holds the
/// box's, and the program then holds those and nothing else (D4).
///
/// THEOREM D7: the master of a box's terminal is the launch's
/// until it is sent and the daemon's from then on. Whatever steps are run,
/// in whatever order, the supervisor never holds it, the daemon comes by it
/// only when a launch that holds it sends it, a launch that still holds it
/// does not become the program, and the program never holds it (D4).
///
/// THEOREM D8: the lock of a box's id slot is its supervisor's for as long
/// as the supervisor exists, where the daemon holds one. Whatever steps are
/// run, in whatever order, a supervisor holds the lock exactly where the
/// daemon does, no step takes it from either, and the program never holds
/// it (D4). With A54 the slot stays locked until the daemon and the
/// supervisor are both gone.
///
/// # Errors
///
/// Returns the [`FdViolation`] the step would be.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            // D2 to D8, one step.
            Ok(next) => step_keeps_the_table(state, step, next),
            Err(_) => true,
        },
        // Each step is its own function of the table, and no other.
        result == step_result(state, step),
))]
pub fn apply(state: FdState, step: FdStep) -> Result<FdState, FdViolation> {
    let result = match step {
        FdStep::OpenPipes => open_pipes(state),
        FdStep::CloneSupervisor => clone_supervisor(state),
        FdStep::DaemonClosesChildEnds => daemon_closes_child_ends(state),
        FdStep::SupervisorClosesStrays => supervisor_closes_strays(state),
        FdStep::OpenAlive => open_alive(state),
        FdStep::CloneLaunch => clone_launch(state),
        FdStep::LaunchClosesSupervisorEnds => launch_closes_supervisor_ends(state),
        FdStep::SupervisorClosesLaunchEnds => supervisor_closes_launch_ends(state),
        FdStep::Look => look(state),
        FdStep::Wait => wait(state),
        FdStep::MakeBinds => make_binds(state),
        FdStep::SendBinds => send_binds(state),
        FdStep::DaemonClosesBinds => daemon_closes_binds(state),
        FdStep::AttachBinds => attach_binds(state),
        FdStep::MakeTerminal => make_terminal(state),
        FdStep::SendTerminal => send_terminal(state),
        FdStep::Exec => exec(state),
    };
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(result == step_result(state, step));
        assert(match result {
            Ok(next) => step_keeps_the_table(state, step, next),
            Err(_) => true,
        });
    }
    result
}

/// The daemon opens the status, control, lifeline and information pipes,
/// every end close-on-exec.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::OpenPipes, next),
            Err(_) => true,
        },
    returns
        (if state.pipes_open {
                Err(FdViolation::Twice(FdStep::OpenPipes))
            } else {
                Ok(FdState {
                    daemon: Held {
                        status_read: true,
                        status_write: true,
                        control_read: true,
                        control_write: true,
                        lifeline_read: true,
                        lifeline_write: true,
                        info_read: true,
                        info_write: true,
                        ..state.daemon
                    },
                    pipes_open: true,
                    ..state
                })
            }),
))]
fn open_pipes(state: FdState) -> Result<FdState, FdViolation> {
    if state.pipes_open {
        Err(FdViolation::Twice(FdStep::OpenPipes))
    } else {
        Ok(FdState {
            daemon: Held {
                status_read: true,
                status_write: true,
                control_read: true,
                control_write: true,
                lifeline_read: true,
                lifeline_write: true,
                info_read: true,
                info_write: true,
                ..state.daemon
            },
            pipes_open: true,
            ..state
        })
    }
}

/// The daemon clones the supervisor, which is born with a copy of every
/// descriptor the daemon holds. The daemon gets a descriptor for it.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::CloneSupervisor, next),
            Err(_) => true,
        },
    returns
        (if !state.pipes_open {
                Err(FdViolation::NeedsPipes(FdStep::CloneSupervisor))
            } else if state.supervisor_exists {
                Err(FdViolation::Twice(FdStep::CloneSupervisor))
            } else {
                Ok(FdState {
                    supervisor: state.daemon,
                    daemon: Held {
                        supervisor_pidfd: true,
                        ..state.daemon
                    },
                    supervisor_exists: true,
                    ..state
                })
            }),
))]
fn clone_supervisor(state: FdState) -> Result<FdState, FdViolation> {
    if !state.pipes_open {
        Err(FdViolation::NeedsPipes(FdStep::CloneSupervisor))
    } else if state.supervisor_exists {
        Err(FdViolation::Twice(FdStep::CloneSupervisor))
    } else {
        Ok(FdState {
            supervisor: state.daemon,
            daemon: Held {
                supervisor_pidfd: true,
                ..state.daemon
            },
            supervisor_exists: true,
            ..state
        })
    }
}

/// The daemon closes the ends that are the supervisor's, and its copies
/// of the box's standard streams.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::DaemonClosesChildEnds, next),
            Err(_) => true,
        },
    returns
        (if !state.supervisor_exists {
                Err(FdViolation::NeedsSupervisor(FdStep::DaemonClosesChildEnds))
            } else {
                Ok(FdState {
                    daemon: Held {
                        status_write: false,
                        control_read: false,
                        lifeline_read: false,
                        info_write: false,
                        box_streams: false,
                        ..state.daemon
                    },
                    ..state
                })
            }),
))]
fn daemon_closes_child_ends(state: FdState) -> Result<FdState, FdViolation> {
    if !state.supervisor_exists {
        Err(FdViolation::NeedsSupervisor(FdStep::DaemonClosesChildEnds))
    } else {
        Ok(FdState {
            daemon: Held {
                status_write: false,
                control_read: false,
                lifeline_read: false,
                info_write: false,
                box_streams: false,
                ..state.daemon
            },
            ..state
        })
    }
}

/// The supervisor puts the box's standard streams in place of the
/// daemon's own, and closes everything else but its own ends of the four
/// pipes.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::SupervisorClosesStrays, next),
            Err(_) => true,
        },
    returns
        (if !state.supervisor_exists {
                Err(FdViolation::NeedsSupervisor(FdStep::SupervisorClosesStrays))
            } else {
                Ok(FdState {
                    supervisor: state.supervisor.without_strays(),
                    ..state
                })
            }),
))]
fn supervisor_closes_strays(state: FdState) -> Result<FdState, FdViolation> {
    if !state.supervisor_exists {
        Err(FdViolation::NeedsSupervisor(FdStep::SupervisorClosesStrays))
    } else {
        Ok(FdState {
            supervisor: state.supervisor.without_strays(),
            ..state
        })
    }
}

/// The supervisor opens the pipe the launch will look at.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::OpenAlive, next),
            Err(_) => true,
        },
    returns
        (if !state.supervisor_exists {
                Err(FdViolation::NeedsSupervisor(FdStep::OpenAlive))
            } else if state.alive_open {
                Err(FdViolation::Twice(FdStep::OpenAlive))
            } else {
                Ok(FdState {
                    supervisor: Held {
                        alive_read: true,
                        alive_write: true,
                        ..state.supervisor
                    },
                    alive_open: true,
                    ..state
                })
            }),
))]
fn open_alive(state: FdState) -> Result<FdState, FdViolation> {
    if !state.supervisor_exists {
        Err(FdViolation::NeedsSupervisor(FdStep::OpenAlive))
    } else if state.alive_open {
        Err(FdViolation::Twice(FdStep::OpenAlive))
    } else {
        Ok(FdState {
            supervisor: Held {
                alive_read: true,
                alive_write: true,
                ..state.supervisor
            },
            alive_open: true,
            ..state
        })
    }
}

/// The supervisor clones the box's first process, which is born with a
/// copy of every descriptor the supervisor holds. The supervisor gets a
/// descriptor for it.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::CloneLaunch, next),
            Err(_) => true,
        },
    returns
        (if !state.supervisor_exists {
                Err(FdViolation::NeedsSupervisor(FdStep::CloneLaunch))
            } else if state.launch_exists || state.executed {
                Err(FdViolation::Twice(FdStep::CloneLaunch))
            } else if !state.supervisor.is_fit_for_the_box() {
                Err(FdViolation::WouldLeakIntoTheBox)
            } else {
                Ok(FdState {
                    launch: state.supervisor,
                    supervisor: Held {
                        launch_pidfd: true,
                        ..state.supervisor
                    },
                    launch_exists: true,
                    ..state
                })
            }),
))]
fn clone_launch(state: FdState) -> Result<FdState, FdViolation> {
    if !state.supervisor_exists {
        Err(FdViolation::NeedsSupervisor(FdStep::CloneLaunch))
    } else if state.launch_exists || state.executed {
        Err(FdViolation::Twice(FdStep::CloneLaunch))
    } else if !state.supervisor.is_fit_for_the_box() {
        Err(FdViolation::WouldLeakIntoTheBox)
    } else {
        Ok(FdState {
            launch: state.supervisor,
            supervisor: Held {
                launch_pidfd: true,
                ..state.supervisor
            },
            launch_exists: true,
            ..state
        })
    }
}

/// The launch closes what is the supervisor's: the write end of the pipe
/// it looks at, the lifeline, the information pipe, the lock of the box's
/// slot.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::LaunchClosesSupervisorEnds, next),
            Err(_) => true,
        },
    returns
        (if !state.launch_exists || state.executed {
                Err(FdViolation::NeedsLaunch(FdStep::LaunchClosesSupervisorEnds))
            } else {
                Ok(FdState {
                    launch: Held {
                        slot_lock: false,
                        alive_write: false,
                        lifeline_read: false,
                        info_write: false,
                        ..state.launch
                    },
                    ..state
                })
            }),
))]
fn launch_closes_supervisor_ends(state: FdState) -> Result<FdState, FdViolation> {
    if !state.launch_exists || state.executed {
        Err(FdViolation::NeedsLaunch(FdStep::LaunchClosesSupervisorEnds))
    } else {
        Ok(FdState {
            launch: Held {
                slot_lock: false,
                alive_write: false,
                lifeline_read: false,
                info_write: false,
                ..state.launch
            },
            ..state
        })
    }
}

/// The supervisor closes what is the launch's: the read end of the pipe
/// the launch looks at, the status and control pipes, the box's standard
/// streams, and the information pipe once it has named the launch.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::SupervisorClosesLaunchEnds, next),
            Err(_) => true,
        },
    returns
        (if !state.launch_exists {
                Err(FdViolation::NeedsLaunch(FdStep::SupervisorClosesLaunchEnds))
            } else {
                Ok(FdState {
                    supervisor: Held {
                        alive_read: false,
                        info_write: false,
                        status_write: false,
                        control_read: false,
                        box_streams: false,
                        ..state.supervisor
                    },
                    ..state
                })
            }),
))]
fn supervisor_closes_launch_ends(state: FdState) -> Result<FdState, FdViolation> {
    if !state.launch_exists {
        Err(FdViolation::NeedsLaunch(FdStep::SupervisorClosesLaunchEnds))
    } else {
        Ok(FdState {
            supervisor: Held {
                alive_read: false,
                info_write: false,
                status_write: false,
                control_read: false,
                box_streams: false,
                ..state.supervisor
            },
            ..state
        })
    }
}

/// The launch looks whether its supervisor is still there.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::Look, next),
            Err(_) => true,
        },
    returns
        (if !state.launch_exists || state.executed {
                Err(FdViolation::NeedsLaunch(FdStep::Look))
            } else {
                let alone = state.supervisor.alive_write && !state.daemon.alive_write && !state.launch.alive_write;
                if !alone || !state.launch.alive_read {
                    Err(FdViolation::LookSeesNothing)
                } else {
                    Ok(state)
                }
            }),
))]
fn look(state: FdState) -> Result<FdState, FdViolation> {
    if !state.launch_exists || state.executed {
        Err(FdViolation::NeedsLaunch(FdStep::Look))
    } else {
        let alone =
            state.supervisor.alive_write && !state.daemon.alive_write && !state.launch.alive_write;
        if !alone || !state.launch.alive_read {
            Err(FdViolation::LookSeesNothing)
        } else {
            Ok(state)
        }
    }
}

/// The supervisor starts to wait on its lifeline.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::Wait, next),
            Err(_) => true,
        },
    returns
        (if !state.supervisor_exists || !state.supervisor.lifeline_read {
                Err(FdViolation::NeedsSupervisor(FdStep::Wait))
            } else {
                let alone = state.daemon.lifeline_write && !state.supervisor.lifeline_write && !state.launch.lifeline_write;
                if !alone {
                    Err(FdViolation::LifelineHeldElsewhere)
                } else {
                    Ok(FdState {
                        waiting: true,
                        ..state
                    })
                }
            }),
))]
fn wait(state: FdState) -> Result<FdState, FdViolation> {
    if !state.supervisor_exists || !state.supervisor.lifeline_read {
        Err(FdViolation::NeedsSupervisor(FdStep::Wait))
    } else {
        let alone = state.daemon.lifeline_write
            && !state.supervisor.lifeline_write
            && !state.launch.lifeline_write;
        if !alone {
            Err(FdViolation::LifelineHeldElsewhere)
        } else {
            Ok(FdState {
                waiting: true,
                ..state
            })
        }
    }
}

/// The daemon clones each of the box's binds: detached mounts, which it
/// alone holds.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::MakeBinds, next),
            Err(_) => true,
        },
    returns
        (if !state.supervisor_exists {
                Err(FdViolation::NeedsSupervisor(FdStep::MakeBinds))
            } else if !state.launch_exists || state.executed {
                Err(FdViolation::NeedsLaunch(FdStep::MakeBinds))
            } else {
                Ok(FdState {
                    daemon: Held {
                        binds: true,
                        ..state.daemon
                    },
                    ..state
                })
            }),
))]
fn make_binds(state: FdState) -> Result<FdState, FdViolation> {
    if !state.supervisor_exists {
        Err(FdViolation::NeedsSupervisor(FdStep::MakeBinds))
    } else if !state.launch_exists || state.executed {
        Err(FdViolation::NeedsLaunch(FdStep::MakeBinds))
    } else {
        Ok(FdState {
            daemon: Held {
                binds: true,
                ..state.daemon
            },
            ..state
        })
    }
}

/// The daemon sends the clones to the launch over the control channel.
/// The launch then holds them too.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::SendBinds, next),
            Err(_) => true,
        },
    returns
        (if !state.launch_exists || state.executed {
                Err(FdViolation::NeedsLaunch(FdStep::SendBinds))
            } else if !state.daemon.binds || !state.daemon.control_write || !state.launch.control_read {
                Err(FdViolation::CannotSend)
            } else {
                Ok(FdState {
                    launch: Held {
                        binds: true,
                        ..state.launch
                    },
                    ..state
                })
            }),
))]
fn send_binds(state: FdState) -> Result<FdState, FdViolation> {
    if !state.launch_exists || state.executed {
        Err(FdViolation::NeedsLaunch(FdStep::SendBinds))
    } else if !state.daemon.binds || !state.daemon.control_write || !state.launch.control_read {
        Err(FdViolation::CannotSend)
    } else {
        Ok(FdState {
            launch: Held {
                binds: true,
                ..state.launch
            },
            ..state
        })
    }
}

/// The daemon closes its copies of the clones.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::DaemonClosesBinds, next),
            Err(_) => true,
        },
    returns
        (Ok::<FdState, FdViolation>(FdState {
                daemon: Held {
                    binds: false,
                    ..state.daemon
                },
                ..state
            })),
))]
fn daemon_closes_binds(state: FdState) -> Result<FdState, FdViolation> {
    // The table's soundness after the close, asserted by itself. As one
    // clause of the whole promise it cost the solver two hundred times the
    // work.
    #[cfg(verus_keep_ghost)]
    proof! {
        let next = FdState { daemon: Held { binds: false, ..state.daemon }, ..state };
        assert(descriptors_are_sound(state) ==> descriptors_are_sound(next));
    }
    Ok(FdState {
        daemon: Held {
            binds: false,
            ..state.daemon
        },
        ..state
    })
}

/// The launch attaches each clone inside the box's root and closes it.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::AttachBinds, next),
            Err(_) => true,
        },
    returns
        (if !state.launch_exists || state.executed {
                Err(FdViolation::NeedsLaunch(FdStep::AttachBinds))
            } else if !state.launch.binds {
                Err(FdViolation::NothingToAttach)
            } else {
                Ok(FdState {
                    launch: Held {
                        binds: false,
                        ..state.launch
                    },
                    ..state
                })
            }),
))]
fn attach_binds(state: FdState) -> Result<FdState, FdViolation> {
    if !state.launch_exists || state.executed {
        Err(FdViolation::NeedsLaunch(FdStep::AttachBinds))
    } else if !state.launch.binds {
        Err(FdViolation::NothingToAttach)
    } else {
        Ok(FdState {
            launch: Held {
                binds: false,
                ..state.launch
            },
            ..state
        })
    }
}

/// The launch opens a terminal of the box's own. Its slave becomes the
/// box's standard streams; its master is the launch's to send.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::MakeTerminal, next),
            Err(_) => true,
        },
    returns
        (if !state.launch_exists || state.executed {
                Err(FdViolation::NeedsLaunch(FdStep::MakeTerminal))
            } else {
                Ok(FdState {
                    launch: Held {
                        terminal_master: true,
                        ..state.launch
                    },
                    ..state
                })
            }),
))]
fn make_terminal(state: FdState) -> Result<FdState, FdViolation> {
    if !state.launch_exists || state.executed {
        Err(FdViolation::NeedsLaunch(FdStep::MakeTerminal))
    } else {
        Ok(FdState {
            launch: Held {
                terminal_master: true,
                ..state.launch
            },
            ..state
        })
    }
}

/// The launch sends the terminal's master to the daemon over the control
/// channel and closes its own copy.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::SendTerminal, next),
            Err(_) => true,
        },
    returns
        (if !state.supervisor_exists {
                Err(FdViolation::NeedsSupervisor(FdStep::SendTerminal))
            } else if !state.launch_exists || state.executed {
                Err(FdViolation::NeedsLaunch(FdStep::SendTerminal))
            } else if !state.launch.terminal_master || !state.launch.control_read || !state.daemon.control_write {
                Err(FdViolation::NoTerminalToSend)
            } else {
                Ok(FdState {
                    launch: Held {
                        terminal_master: false,
                        ..state.launch
                    },
                    daemon: Held {
                        terminal_master: true,
                        ..state.daemon
                    },
                    ..state
                })
            }),
))]
fn send_terminal(state: FdState) -> Result<FdState, FdViolation> {
    if !state.supervisor_exists {
        Err(FdViolation::NeedsSupervisor(FdStep::SendTerminal))
    } else if !state.launch_exists || state.executed {
        Err(FdViolation::NeedsLaunch(FdStep::SendTerminal))
    } else if !state.launch.terminal_master
        || !state.launch.control_read
        || !state.daemon.control_write
    {
        Err(FdViolation::NoTerminalToSend)
    } else {
        Ok(FdState {
            launch: Held {
                terminal_master: false,
                ..state.launch
            },
            daemon: Held {
                terminal_master: true,
                ..state.daemon
            },
            ..state
        })
    }
}

/// The launch execs the program.
#[cfg_attr(verus_keep_ghost, verifier::allow_in_spec)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(next) => step_keeps_the_table(state, FdStep::Exec, next),
            Err(_) => true,
        },
    returns
        (if !state.launch_exists || state.executed {
                Err(FdViolation::NeedsLaunch(FdStep::Exec))
            } else {
                match state.launch.across_an_exec() {
                Err(violation) => Err(violation),
                Ok(launch) => Ok(FdState {
                            launch,
                            executed: true,
                            ..state
                        }),
            }
            }),
))]
fn exec(state: FdState) -> Result<FdState, FdViolation> {
    if !state.launch_exists || state.executed {
        Err(FdViolation::NeedsLaunch(FdStep::Exec))
    } else {
        match state.launch.across_an_exec() {
            Err(violation) => Err(violation),
            Ok(launch) => Ok(FdState {
                launch,
                executed: true,
                ..state
            }),
        }
    }
}

/// Runs `steps` from `state`, stopping at the first violation.
///
/// # Errors
///
/// Returns the first [`FdViolation`].
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    requires
        descriptors_are_sound(state),
    ensures
        // Every step is taken, in order, until one is refused.
        result == run_result(state, steps@),
        // D2 to D8 for runs of any length: whatever the steps, nothing of
        // the daemon's is in the box, its own streams included, a waiting
        // supervisor's lifeline is the daemon's alone, the program holds its
        // standard streams and nothing else, and the supervisor holds no
        // clone of a bind and no terminal's master.
        match result {
            Ok(end) => descriptors_are_sound(end) && end.daemon.other == state.daemon.other,
            Err(_) => true,
        },
))]
pub fn run(state: FdState, steps: &[FdStep]) -> Result<FdState, FdViolation> {
    let mut current = state;
    let mut index = 0;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(steps@.skip(0) =~= steps@);
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= steps.len(),
            run_result(state, steps@) == run_result(current, steps@.skip(index as int)),
            descriptors_are_sound(current),
            current.daemon.other == state.daemon.other,
        decreases
            steps.len() - index,
    ))]
    while index < steps.len() {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(steps@.skip(index as int).skip(1) =~= steps@.skip(index as int + 1));
        }
        current = apply(current, steps[index])?;
        index += 1;
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::{FdState, FdStep, FdViolation, Held, apply, fd_plan, run};

    #[test]
    fn the_planned_order_is_accepted_and_leaves_the_planned_table() {
        for (daemon_holds_others, sends_binds, has_terminal) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, false),
            (false, false, true),
            (true, true, true),
        ] {
            let plan = fd_plan(sends_binds, has_terminal);
            let end = run(FdState::initial(daemon_holds_others, false), plan);
            let end = end.unwrap_or_else(|violation| panic!("{violation:?}"));
            assert!(end.as_planned(has_terminal), "{end:?}");
            // The table of the other kind of box is not this one.
            assert!(!end.as_planned(!has_terminal), "{end:?}");
            assert_eq!(end.launch, Held::only_the_streams());
            assert_eq!(end.daemon.other, daemon_holds_others);
            assert!(!end.daemon.binds && !end.supervisor.binds);
            // The box's streams are the program's alone, and the daemon's
            // own are still the daemon's alone.
            assert!(!end.daemon.box_streams && !end.supervisor.box_streams);
            assert!(end.daemon.daemon_streams && !end.supervisor.daemon_streams);
            assert_eq!(plan.last(), Some(&FdStep::Exec));
            assert_eq!(plan.contains(&FdStep::SendBinds), sends_binds);
            assert_eq!(plan.contains(&FdStep::SendTerminal), has_terminal);
            // A terminal's master ends up the daemon's alone.
            assert_eq!(end.daemon.terminal_master, has_terminal);
            assert!(!end.supervisor.terminal_master);
        }
    }

    /// The lock of a box's slot is the daemon's and the supervisor's from
    /// the supervisor's birth, the launch closes its copy, and the program
    /// has none. A daemon that holds no lock gives none.
    #[test]
    fn a_slots_lock_is_the_daemons_and_the_supervisors_and_never_the_programs() {
        for (sends_binds, has_terminal) in [(false, false), (true, true)] {
            let plan = fd_plan(sends_binds, has_terminal);
            let mut state = FdState::initial(true, true);
            for step in plan {
                state = apply(state, *step).unwrap();
                assert!(state.daemon.slot_lock);
                assert!(!state.supervisor_exists || state.supervisor.slot_lock);
            }
            assert!(state.as_planned(has_terminal), "{state:?}");
            assert!(state.supervisor.slot_lock && !state.launch.slot_lock);
            let none = run(FdState::initial(true, false), plan).unwrap();
            assert!(none.as_planned(has_terminal), "{none:?}");
            assert!(!none.daemon.slot_lock && !none.supervisor.slot_lock);
        }
        let born = run(
            FdState::initial(false, true),
            &[
                FdStep::OpenPipes,
                FdStep::CloneSupervisor,
                FdStep::SupervisorClosesStrays,
                FdStep::OpenAlive,
                FdStep::CloneLaunch,
            ],
        )
        .unwrap();
        assert!(born.launch.slot_lock);
        assert_eq!(apply(born, FdStep::Exec), Err(FdViolation::WouldInherit));
        let closed = apply(born, FdStep::LaunchClosesSupervisorEnds).unwrap();
        assert!(!closed.launch.slot_lock && closed.supervisor.slot_lock);
    }

    /// A bind's clone is made only for a launch that exists, reaches the
    /// launch only by a send from a daemon that holds it, and is never in
    /// the supervisor: every step that copies a table comes too early for
    /// it.
    #[test]
    fn a_clone_of_a_bind_is_the_daemons_then_the_launchs_and_nobody_elses() {
        let before_the_launch = [
            FdStep::OpenPipes,
            FdStep::CloneSupervisor,
            FdStep::DaemonClosesChildEnds,
            FdStep::SupervisorClosesStrays,
            FdStep::OpenAlive,
        ];
        let state = run(FdState::initial(true, false), &before_the_launch).unwrap();
        assert_eq!(
            apply(state, FdStep::MakeBinds),
            Err(FdViolation::NeedsLaunch(FdStep::MakeBinds))
        );
        assert_eq!(
            apply(FdState::initial(false, false), FdStep::MakeBinds),
            Err(FdViolation::NeedsSupervisor(FdStep::MakeBinds))
        );
        let made = run(
            state,
            &[FdStep::CloneLaunch, FdStep::LaunchClosesSupervisorEnds],
        )
        .unwrap();
        // Nothing made, nothing to send; nothing sent, nothing to attach.
        assert_eq!(apply(made, FdStep::SendBinds), Err(FdViolation::CannotSend));
        assert_eq!(
            apply(made, FdStep::AttachBinds),
            Err(FdViolation::NothingToAttach)
        );
        let held = apply(made, FdStep::MakeBinds).unwrap();
        assert!(held.daemon.binds && !held.launch.binds && !held.supervisor.binds);
        let sent = apply(held, FdStep::SendBinds).unwrap();
        // The send copies: the daemon's stays open until the daemon closes it.
        assert!(sent.daemon.binds && sent.launch.binds && !sent.supervisor.binds);
        let closed = apply(sent, FdStep::DaemonClosesBinds).unwrap();
        let attached = apply(closed, FdStep::AttachBinds).unwrap();
        assert!(!attached.daemon.binds && !attached.launch.binds);
        // A launch that execs with a clone still in hand loses it there.
        let program = apply(closed, FdStep::Exec).unwrap();
        assert_eq!(program.launch, Held::only_the_streams());
        assert_eq!(
            apply(program, FdStep::SendBinds),
            Err(FdViolation::NeedsLaunch(FdStep::SendBinds))
        );
    }

    /// A supervisor that has not closed its strays still holds what the
    /// daemon had open, and may not be copied into the box.
    #[test]
    fn a_supervisor_that_kept_its_strays_is_not_copied_into_the_box() {
        let early = [
            FdStep::OpenPipes,
            FdStep::CloneSupervisor,
            FdStep::DaemonClosesChildEnds,
            FdStep::OpenAlive,
        ];
        let state = run(FdState::initial(true, false), &early).unwrap();
        assert!(state.supervisor.other && state.supervisor.lifeline_write);
        assert_eq!(
            apply(state, FdStep::CloneLaunch),
            Err(FdViolation::WouldLeakIntoTheBox)
        );
        // Closing them now takes the pipe the launch is to look at with
        // them, so the launch made after that has nothing to look at.
        let closed = apply(state, FdStep::SupervisorClosesStrays).unwrap();
        assert!(!closed.supervisor.alive_read && !closed.supervisor.alive_write);
        let made = apply(closed, FdStep::CloneLaunch).unwrap();
        assert_eq!(apply(made, FdStep::Look), Err(FdViolation::LookSeesNothing));
    }

    #[test]
    fn a_launch_that_kept_the_write_end_would_see_nothing() {
        let to_the_launch = [
            FdStep::OpenPipes,
            FdStep::CloneSupervisor,
            FdStep::DaemonClosesChildEnds,
            FdStep::SupervisorClosesStrays,
            FdStep::OpenAlive,
            FdStep::CloneLaunch,
        ];
        let state = run(FdState::initial(false, false), &to_the_launch).unwrap();
        assert!(state.launch.alive_write);
        assert_eq!(
            apply(state, FdStep::Look),
            Err(FdViolation::LookSeesNothing)
        );
        let closed = apply(state, FdStep::LaunchClosesSupervisorEnds).unwrap();
        assert_eq!(apply(closed, FdStep::Look), Ok(closed));
    }

    #[test]
    fn a_supervisor_that_kept_the_lifelines_write_end_does_not_wait() {
        let cloned = run(
            FdState::initial(false, false),
            &[FdStep::OpenPipes, FdStep::CloneSupervisor],
        )
        .unwrap();
        assert!(cloned.supervisor.lifeline_write);
        assert_eq!(
            apply(cloned, FdStep::Wait),
            Err(FdViolation::LifelineHeldElsewhere)
        );
    }

    #[test]
    fn the_program_holds_its_streams_and_gets_nothing_more() {
        let done = run(FdState::initial(true, false), fd_plan(true, true)).unwrap();
        for step in FdStep::ALL {
            if let Ok(next) = apply(done, step) {
                assert_eq!(next.launch, Held::only_the_streams(), "{step:?}");
            }
        }
        for step in [
            FdStep::LaunchClosesSupervisorEnds,
            FdStep::Look,
            FdStep::MakeBinds,
            FdStep::SendBinds,
            FdStep::AttachBinds,
            FdStep::MakeTerminal,
            FdStep::SendTerminal,
            FdStep::Exec,
        ] {
            assert_eq!(apply(done, step), Err(FdViolation::NeedsLaunch(step)));
        }
    }

    /// The streams a program starts with are the box's. A supervisor that
    /// has not put them in place of the daemon's own is not copied into the
    /// box, even when the daemon had nothing else open; the supervisor and
    /// the daemon each close their copies, so a pipe among them reads as
    /// closed when the box is gone; and a launch without them does not exec.
    #[test]
    fn a_program_starts_with_the_boxes_streams_and_never_the_daemons() {
        let early = [
            FdStep::OpenPipes,
            FdStep::CloneSupervisor,
            FdStep::DaemonClosesChildEnds,
        ];
        let born = run(FdState::initial(false, false), &early).unwrap();
        assert!(born.supervisor.daemon_streams && born.supervisor.box_streams);
        assert!(born.daemon.daemon_streams && !born.daemon.box_streams);
        // Only its ends of the pipes stand between this supervisor and the
        // clone, and the daemon's streams: close the first by hand.
        let mut only_the_streams_left = born;
        only_the_streams_left.supervisor.status_read = false;
        only_the_streams_left.supervisor.control_write = false;
        only_the_streams_left.supervisor.lifeline_write = false;
        only_the_streams_left.supervisor.info_read = false;
        assert_eq!(
            apply(only_the_streams_left, FdStep::CloneLaunch),
            Err(FdViolation::WouldLeakIntoTheBox)
        );
        let placed = apply(born, FdStep::SupervisorClosesStrays).unwrap();
        assert!(!placed.supervisor.daemon_streams && placed.supervisor.box_streams);
        let made = run(
            placed,
            &[
                FdStep::OpenAlive,
                FdStep::CloneLaunch,
                FdStep::LaunchClosesSupervisorEnds,
                FdStep::SupervisorClosesLaunchEnds,
            ],
        )
        .unwrap();
        assert!(made.launch.box_streams && !made.launch.daemon_streams);
        assert!(!made.supervisor.box_streams && !made.daemon.box_streams);
        // A launch that lost its streams, or holds the daemon's, does not
        // become the program.
        let mut without = made;
        without.launch.box_streams = false;
        assert_eq!(
            apply(without, FdStep::Exec),
            Err(FdViolation::WithoutStreams)
        );
        let mut with_the_daemons = made;
        with_the_daemons.launch.daemon_streams = true;
        assert_eq!(
            apply(with_the_daemons, FdStep::Exec),
            Err(FdViolation::WouldInherit)
        );
        let program = apply(made, FdStep::Exec).unwrap();
        assert_eq!(program.launch, Held::only_the_streams());
    }

    /// A terminal's master is the launch's until it is sent and the
    /// daemon's alone afterwards. A launch has none to send before it makes
    /// one, and none after it sent it; a launch that still holds one does
    /// not become the program, whose terminal would hang up at once.
    #[test]
    fn a_terminals_master_is_the_launchs_and_then_the_daemons_alone() {
        let to_the_launch = [
            FdStep::OpenPipes,
            FdStep::CloneSupervisor,
            FdStep::DaemonClosesChildEnds,
            FdStep::SupervisorClosesStrays,
            FdStep::OpenAlive,
            FdStep::CloneLaunch,
            FdStep::LaunchClosesSupervisorEnds,
            FdStep::SupervisorClosesLaunchEnds,
        ];
        let before = run(FdState::initial(true, false), &to_the_launch[..5]).unwrap();
        assert_eq!(
            apply(before, FdStep::MakeTerminal),
            Err(FdViolation::NeedsLaunch(FdStep::MakeTerminal))
        );
        let launched = run(FdState::initial(true, false), &to_the_launch).unwrap();
        assert_eq!(
            apply(launched, FdStep::SendTerminal),
            Err(FdViolation::NoTerminalToSend)
        );
        let made = apply(launched, FdStep::MakeTerminal).unwrap();
        assert!(made.launch.terminal_master && !made.daemon.terminal_master);
        assert_eq!(apply(made, FdStep::Exec), Err(FdViolation::TerminalNotSent));
        let sent = apply(made, FdStep::SendTerminal).unwrap();
        assert!(!sent.launch.terminal_master && sent.daemon.terminal_master);
        assert!(!sent.supervisor.terminal_master);
        assert_eq!(
            apply(sent, FdStep::SendTerminal),
            Err(FdViolation::NoTerminalToSend)
        );
        let program = apply(sent, FdStep::Exec).unwrap();
        assert_eq!(program.launch, Held::only_the_streams());
        assert!(program.daemon.terminal_master);
    }

    /// A descriptor crosses the control socket between its two ends, the
    /// daemon's and the launch's. With either end closed there is nothing
    /// to send over: not the binds, and not a terminal's master.
    #[test]
    fn a_send_needs_both_ends_of_the_control_socket() {
        let before = |plan: &[FdStep], step: FdStep| {
            let at = plan.iter().position(|planned| *planned == step).unwrap();
            run(FdState::initial(false, false), &plan[..at]).unwrap()
        };
        let cases = [
            (
                fd_plan(true, false),
                FdStep::SendBinds,
                FdViolation::CannotSend,
            ),
            (
                fd_plan(false, true),
                FdStep::SendTerminal,
                FdViolation::NoTerminalToSend,
            ),
        ];
        for (plan, step, refusal) in cases {
            let ready = before(plan, step);
            assert!(apply(ready, step).is_ok(), "{step:?}");
            let mut daemon_closed = ready;
            daemon_closed.daemon.control_write = false;
            assert_eq!(apply(daemon_closed, step), Err(refusal), "{step:?}");
            let mut launch_closed = ready;
            launch_closed.launch.control_read = false;
            assert_eq!(apply(launch_closed, step), Err(refusal), "{step:?}");
        }
    }

    #[test]
    fn each_step_is_taken_once_and_needs_what_it_touches() {
        let empty = FdState::initial(false, false);
        assert_eq!(
            apply(empty, FdStep::CloneSupervisor),
            Err(FdViolation::NeedsPipes(FdStep::CloneSupervisor))
        );
        for step in [
            FdStep::DaemonClosesChildEnds,
            FdStep::SupervisorClosesStrays,
            FdStep::OpenAlive,
            FdStep::CloneLaunch,
            FdStep::Wait,
        ] {
            assert_eq!(apply(empty, step), Err(FdViolation::NeedsSupervisor(step)));
        }
        let piped = apply(empty, FdStep::OpenPipes).unwrap();
        assert_eq!(
            apply(piped, FdStep::OpenPipes),
            Err(FdViolation::Twice(FdStep::OpenPipes))
        );
        let cloned = apply(piped, FdStep::CloneSupervisor).unwrap();
        assert_eq!(
            apply(cloned, FdStep::CloneSupervisor),
            Err(FdViolation::Twice(FdStep::CloneSupervisor))
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{FdState, FdStep, Held, apply, fd_plan, run};

    fn any_step() -> FdStep {
        let index: usize = kani::any();
        kani::assume(index < FdStep::ALL.len());
        FdStep::ALL[index]
    }

    /// D1: each planned order is accepted step by step and leaves the
    /// planned table, whatever else the daemon had open.
    #[kani::proof]
    #[kani::unwind(20)]
    fn the_planned_order_leaves_the_planned_table() {
        let sends_binds: bool = kani::any();
        let has_terminal: bool = kani::any();
        let end = run(
            FdState::initial(kani::any(), kani::any()),
            fd_plan(sends_binds, has_terminal),
        );
        assert!(end.is_ok());
        if let Ok(state) = end {
            assert!(state.as_planned(has_terminal));
            assert!(state.daemon.terminal_master == has_terminal);
            assert!(state.supervisor.slot_lock == state.daemon.slot_lock);
            assert!(!state.launch.slot_lock);
            kani::cover!(
                sends_binds && has_terminal,
                "the longest planned order ends accepted"
            );
            kani::cover!(
                !sends_binds && !has_terminal,
                "the shortest planned order ends accepted"
            );
        }
    }

    /// D2 to D8: whatever nineteen steps are run, in whatever order,
    /// nothing of the daemon's own is in the box's first process, its
    /// standard streams included, a waiting supervisor's lifeline is the
    /// daemon's alone, a program holds its standard streams and nothing
    /// else, the supervisor holds no clone of a bind and no terminal's
    /// master, and it holds the lock of the box's slot where the daemon
    /// does. Nineteen is one more than the longest planned order, which
    /// is shown to end inside the walk; Verus has the same for runs of any
    /// length.
    #[kani::proof]
    #[kani::unwind(20)]
    fn no_order_of_steps_leaks_a_descriptor_into_the_box() {
        let longest = fd_plan(true, true);
        let mut state = FdState::initial(kani::any(), kani::any());
        // How many steps so far were the longest planned order's, in its
        // order, each accepted, with none beside them.
        let mut followed = 0;
        let mut taken = 0;
        while taken < 19 {
            let step = any_step();
            if let Ok(next) = apply(state, step) {
                if followed == taken && taken < longest.len() && step == longest[taken] {
                    followed += 1;
                }
                state = next;
            }
            assert!(state.launch.is_fit_for_the_box());
            assert!(
                !state.waiting
                    || (state.daemon.lifeline_write
                        && !state.supervisor.lifeline_write
                        && !state.launch.lifeline_write)
            );
            assert!(!state.executed || state.launch == Held::only_the_streams());
            assert!(!state.launch.daemon_streams);
            assert!(!state.supervisor.binds);
            assert!(!state.supervisor.terminal_master);
            assert!(
                !state.supervisor_exists || state.supervisor.slot_lock == state.daemon.slot_lock
            );
            taken += 1;
            kani::cover!(
                followed == longest.len() && state.executed,
                "the longest planned order ends inside the walk"
            );
            kani::cover!(state.waiting, "a supervisor waits inside the walk");
        }
    }
}
