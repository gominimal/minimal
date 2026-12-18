//! The state and the transition relation.

use crate::design::{Design, Mut};
use boxplan::creds::{self, CredState, DropStep, Groups};
use boxplan::status::{self, Event, Launch, Stage, StatusRecord};
use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

/// A kernel value with the `Hash` and `Ord` boxplan does not derive (the
/// kernel stays free of anything a verifier need not ingest). Both come from
/// one `key`, which names every field, with no `..`, so a field added to the
/// kernel breaks this build instead of silently merging states. Two values
/// have the same key only when they are equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keyed<T>(pub T);

impl Keyed<CredState> {
    fn key(&self) -> (u8, [bool; 20]) {
        let CredState {
            uid_is_box,
            gid_is_box,
            groups,
            capabilities,
            permitted,
            keep_capabilities,
            sets_cleared,
            bounding_dropped,
            no_new_privs,
            undumpable,
            parent_death_signal,
            seccomp,
            limits_set,
            umask_set,
            signals_reset,
            own_session,
            own_keyring,
            in_working_directory,
            descriptors_marked,
            execed,
            under_init,
        } = self.0;
        let groups = match groups {
            Groups::Inherited => 0u8,
            Groups::Cleared => 1,
            Groups::DaemonsHeld => 2,
        };
        (
            groups,
            [
                uid_is_box,
                gid_is_box,
                capabilities,
                permitted,
                keep_capabilities,
                sets_cleared,
                bounding_dropped,
                no_new_privs,
                undumpable,
                parent_death_signal,
                seccomp,
                limits_set,
                umask_set,
                signals_reset,
                own_session,
                own_keyring,
                in_working_directory,
                descriptors_marked,
                execed,
                under_init,
            ],
        )
    }
}

impl Keyed<Launch> {
    /// A stage's tag is never 0, so `Broken` with no stage has its own key.
    fn key(&self) -> (u8, u8, i32) {
        match self.0 {
            Launch::Expecting(s) => (0u8, s.tag(), 0i32),
            Launch::Ready => (1, 0, 0),
            Launch::Started => (2, 0, 0),
            Launch::Failed { stage, errno } => (3, stage.tag(), errno),
            Launch::Broken { expecting } => (4, expecting.map_or(0, Stage::tag), 0),
        }
    }
}

macro_rules! keyed {
    ($t:ty) => {
        impl Hash for Keyed<$t> {
            fn hash<H: Hasher>(&self, h: &mut H) {
                self.key().hash(h);
            }
        }
        impl Ord for Keyed<$t> {
            fn cmp(&self, other: &Self) -> Ordering {
                self.key().cmp(&other.key())
            }
        }
        impl PartialOrd for Keyed<$t> {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }
    };
}
keyed!(CredState);
keyed!(Launch);

/// The only error number the model writes.
pub const ERRNO: u8 = 5;
/// The most records a launch writes: seven successes and one failure.
pub const CAP: usize = 8;

/// Records written and not yet read, oldest first, as (stage tag, errno).
/// Slots past `len` are zero, so the derived `Hash` sees only the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Pipe {
    pub(crate) len: u8,
    pub(crate) recs: [(u8, u8); CAP],
}

impl Pipe {
    pub const EMPTY: Pipe = Pipe {
        len: 0,
        recs: [(0, 0); CAP],
    };

    #[must_use]
    pub fn len(self) -> u8 {
        self.len
    }

    #[must_use]
    pub fn is_empty(self) -> bool {
        self.len == 0
    }

    /// The oldest record not yet read, as (stage tag, errno).
    #[must_use]
    pub fn oldest(self) -> Option<(u8, u8)> {
        (self.len > 0).then(|| self.recs[0])
    }

    fn push(mut self, stage: Stage, errno: u8) -> Pipe {
        assert!(
            usize::from(self.len) < CAP,
            "a launch writes at most {CAP} records"
        );
        self.recs[usize::from(self.len)] = (stage.tag(), errno);
        self.len += 1;
        self
    }

    fn head(self) -> Option<StatusRecord> {
        if self.len == 0 {
            return None;
        }
        let (tag, errno) = self.recs[0];
        Some(StatusRecord {
            stage: Stage::from_tag(tag)?,
            errno: i32::from(errno),
        })
    }

    fn pop(mut self) -> Pipe {
        self.recs.copy_within(1.., 0);
        self.len -= 1;
        self.recs[CAP - 1] = (0, 0);
        self
    }

    /// Every queued record names a stage with errno 0 or 5; the rest is zero.
    #[must_use]
    pub fn well_formed(self) -> bool {
        usize::from(self.len) <= CAP
            && self.recs.iter().enumerate().all(|(i, &(t, e))| {
                if i < usize::from(self.len) {
                    Stage::from_tag(t).is_some() && (e == 0 || e == ERRNO)
                } else {
                    (t, e) == (0, 0)
                }
            })
    }
}

macro_rules! acts {
    ($($a:ident),* $(,)?) => {
        /// The actions of `step`, in the order they are offered; also `last`.
        /// `ChildReports` takes its stage from `pc`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[cfg_attr(kani, derive(kani::Arbitrary))]
        pub enum Act { $($a),* }
        impl Act {
            /// Every action; a wrong count fails to compile.
            pub const ALL: [Act; 25] = [$(Act::$a),*];
        }
    };
}
acts!(
    ChildReports,
    ChildSkipsReport,
    ChildFails,
    ChildSwitchesIds,
    ChildArms,
    ChildFilters,
    ChildExecs,
    BoxDisarmsItsSignal,
    BoxIsKilled,
    DaemonReads,
    DaemonSeesTheClose,
    DaemonWritesMaps,
    DaemonOpensGate,
    ChildSendsItsTap,
    DaemonTakesTheTap,
    DaemonAttaches,
    DaemonSendsBinds,
    ChildSendsItsTerminal,
    DaemonTakesTheTerminal,
    DaemonReleases,
    SupervisorClosesItsCopy,
    DaemonEndsBox,
    DaemonDies,
    ForkingThreadExits,
    SupervisorDies,
);

/// The model's state. The credential fields are the kernel's `CredState`
/// (`pdeathsig` is derived), and `reading` is the kernel's `Launch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct S {
    /// Changed only by `creds::apply`, through `segment`.
    pub cred: Keyed<CredState>,
    /// Changed only by `status::observe`, through `read`.
    pub reading: Keyed<Launch>,
    pub pc: u8,
    pub box_alive: bool,
    pub running: bool,
    pub ever_execed: bool,
    pub pipe: Pipe,
    pub writer_open: bool,
    pub sup_holds: bool,
    pub maps_written: bool,
    pub gate_released: bool,
    pub tap: u8,
    pub binds_sent: bool,
    pub terminal: u8,
    pub released: bool,
    pub daemon_alive: bool,
    pub thread_gone: bool,
    pub spurious: bool,
    /// `None` before the first action.
    pub last: Option<Act>,
    pub disarmed: bool,
    pub sup_killed: bool,
}

impl S {
    /// The parent-death signal: armed by the drop, and not disarmed by the program
    /// since. `creds::apply` refuses every step after the exec, so the
    /// program's own disarm is the model's bit.
    #[must_use]
    pub fn pdeathsig(&self) -> bool {
        self.cred.0.parent_death_signal && !self.disarmed
    }

    fn box_ends(&mut self) {
        self.box_alive = false;
        self.running = false;
        self.writer_open = false;
    }
}

/// The state every run of `d` starts in.
#[must_use]
pub fn init(d: &Design) -> S {
    S {
        cred: Keyed(CredState::initial(d.starts_as)),
        reading: Keyed(Launch::START),
        pc: 0,
        box_alive: true,
        running: false,
        ever_execed: false,
        pipe: Pipe::EMPTY,
        writer_open: true,
        sup_holds: d.supervised,
        maps_written: false,
        gate_released: false,
        tap: 0,
        binds_sent: false,
        terminal: 0,
        released: false,
        daemon_alive: true,
        thread_gone: false,
        spurious: false,
        last: None,
        disarmed: false,
        sup_killed: false,
    }
}

/// The model's three coarse credential steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cut {
    Switch,
    Arm,
    Filter,
}

/// The part of the kernel's own drop plan that one coarse step stands
/// for: before `ArmParentDeathSignal`, that step, and from there to `Exec`.
/// The cuts are found in the plan, not restated, so the model follows a plan
/// change. A refused step is a model bug, so it panics.
#[must_use]
pub fn segment(d: &Design, cred: CredState, cut: Cut) -> CredState {
    let mut c = cred;
    let mut at = Cut::Switch;
    for &step in creds::drop_plan(d.starts_as) {
        if step == DropStep::Exec {
            break;
        }
        if step == DropStep::ArmParentDeathSignal {
            at = Cut::Arm;
        }
        if at == cut && d.keeps(step) {
            c = creds::apply(c, step)
                .unwrap_or_else(|v| panic!("plan step {step:?} refused: {v:?}"));
        }
        if step == DropStep::ArmParentDeathSignal {
            at = Cut::Filter;
        }
    }
    if cut == Cut::Switch && d.mutant == Mut::SelfMappedClears {
        // `SelfMappedClears` is an axiom mutant: A38 taken to be false. `apply` refuses
        // ClearGroups on DaemonsHeld, so the groups are written, not stepped.
        c.groups = Groups::Cleared;
    }
    c
}

/// Where the kernel's plan has put the credentials when the launch is about
/// to take step `pc`. The strengthening Kani proves inductive.
#[must_use]
pub fn cred_at(d: &Design, pc: u8) -> CredState {
    let mut c = CredState::initial(d.starts_as);
    if pc >= 7 {
        c = segment(d, c, Cut::Switch);
    }
    if pc >= 8 {
        c = segment(d, c, Cut::Arm);
    }
    if pc >= 9 {
        c = segment(d, c, Cut::Filter);
    }
    c
}

/// The stage a record written at `pc` names. No kernel
/// function decides it.
fn stage_of(pc: u8) -> Stage {
    match pc {
        0 => Stage::Cloned,
        1 => Stage::Mapped,
        2 => Stage::NetworkReady,
        3 => Stage::Mounted,
        4 => Stage::Pivoted,
        5 => Stage::GateOpen,
        6..=9 => Stage::Dropped,
        _ => Stage::Exec,
    }
}

/// `status::observe`, with the `Started` mutant's lie, then `Broken`'s payload dropped.
/// Dropping it is a quotient, not a change: S3 keeps a `Broken` whatever its
/// payload, and no property reads it.
fn read(d: &Design, r: Launch, e: Event) -> Launch {
    let next = status::observe(r, e);
    let next = if d.mutant == Mut::Started
        && r == Launch::Expecting(Stage::Dropped)
        && next == Launch::Ready
    {
        Launch::Started
    } else {
        next
    };
    match next {
        Launch::Broken { .. } => Launch::Broken { expecting: None },
        other => other,
    }
}

/// Every record before `stage`'s was read and nothing went wrong.
#[must_use]
pub fn awaits(r: Launch, stage: Stage) -> bool {
    match r {
        Launch::Expecting(e) => e.tag() >= stage.tag(),
        Launch::Ready => true,
        _ => false,
    }
}

fn on(guard: bool) -> Option<()> {
    guard.then_some(())
}

/// The transition relation: `None` when `a` is not enabled in `s`.
#[must_use]
pub fn step(d: &Design, s: &S, a: Act) -> Option<S> {
    let (child, daemon, m) = (s.box_alive && !s.running, s.daemon_alive, d.mutant);
    let mut n = *s;
    n.last = Some(a);
    match a {
        Act::ChildReports => {
            on(child
                && match s.pc {
                    0 | 9 => true,
                    1 => s.maps_written || m == Mut::Maps,
                    2 => m != Mut::SilentStage && (d.owes == 0 || s.tap >= 1),
                    3 => d.owes == 0 || s.binds_sent || m == Mut::MountsBeforeBinds,
                    4 => d.owes < 2 || s.terminal >= 1,
                    5 => s.gate_released || m == Mut::Gate,
                    _ => false,
                })?;
            // A write to a pipe whose reader is gone ends the launch (EPIPE).
            if daemon {
                n.pipe = s.pipe.push(stage_of(s.pc), 0);
                n.pc = s.pc + 1;
            } else {
                n.box_ends();
            }
        }
        Act::ChildSkipsReport => {
            on(m == Mut::SilentStage && child && s.pc == 2)?;
            n.pc = 3;
        }
        Act::ChildFails => {
            on(child && s.pc <= 10)?;
            if daemon {
                n.pipe = s.pipe.push(stage_of(s.pc), ERRNO);
            }
            n.box_ends();
        }
        Act::ChildSwitchesIds => {
            on(child && s.pc == 6)?;
            n.cred = Keyed(segment(d, s.cred.0, Cut::Switch));
            n.pc = 7;
        }
        Act::ChildArms => {
            on(child && s.pc == 7)?;
            if d.rearm && d.supervised && s.sup_killed && m != Mut::NoLook {
                n.box_ends(); // it looked, and its supervisor is gone
            } else {
                n.cred = Keyed(segment(d, s.cred.0, Cut::Arm));
                n.pc = 8;
            }
        }
        Act::ChildFilters => {
            on(child && s.pc == 8)?;
            n.cred = Keyed(segment(d, s.cred.0, Cut::Filter));
            n.pc = 9;
        }
        Act::ChildExecs => {
            // Unguarded: execve does not ask `creds`. The properties judge it
            // (`execAccepted` by the kernel's own exec step).
            on(child && s.pc == 10)?;
            n.pc = 11;
            n.running = true;
            n.ever_execed = true;
            n.writer_open = false;
        }
        Act::BoxDisarmsItsSignal => {
            on(s.running)?;
            n.disarmed = true;
        }
        Act::BoxIsKilled => {
            on(s.box_alive)?;
            n.box_ends();
        }
        Act::DaemonReads => {
            on(daemon)?;
            let rec = s.pipe.head()?;
            n.reading = Keyed(read(d, s.reading.0, Event::Record(rec)));
            n.pipe = s.pipe.pop();
        }
        Act::DaemonSeesTheClose => {
            on(daemon
                && s.pipe.is_empty()
                && !s.writer_open
                && !(s.sup_holds && s.box_alive && !s.sup_killed))?;
            n.reading = Keyed(read(d, s.reading.0, Event::Closed));
        }
        Act::DaemonWritesMaps => {
            on(daemon && s.reading.0 == Launch::Expecting(Stage::Mapped) && !s.maps_written)?;
            n.maps_written = true;
        }
        Act::DaemonOpensGate => {
            on(daemon
                && s.reading.0 == Launch::Expecting(Stage::GateOpen)
                && !s.gate_released
                && (d.owes == 0 || s.tap == 3 || m == Mut::GateBeforeAttach)
                && (d.owes < 2 || s.terminal == 2 || m == Mut::GateBeforeTerminal)
                && (!d.hold || s.released || m == Mut::GateBeforeRelease))?;
            n.gate_released = true;
        }
        Act::ChildSendsItsTap => {
            on(d.owes >= 1 && child && s.pc == 2 && s.tap == 0)?;
            n.tap = 1;
        }
        Act::DaemonTakesTheTap => {
            on(daemon && s.tap == 1 && awaits(s.reading.0, Stage::Mounted))?;
            n.tap = 2;
        }
        Act::DaemonAttaches => {
            on(daemon && s.tap == 2)?;
            n.tap = 3;
        }
        Act::DaemonSendsBinds => {
            on(daemon && d.owes >= 1 && !s.binds_sent && awaits(s.reading.0, Stage::Mounted))?;
            n.binds_sent = true;
        }
        Act::ChildSendsItsTerminal => {
            on(d.owes == 2 && child && s.pc == 4 && s.terminal == 0)?;
            n.terminal = 1;
        }
        Act::DaemonTakesTheTerminal => {
            on(daemon && s.terminal == 1 && awaits(s.reading.0, Stage::GateOpen))?;
            n.terminal = 2;
        }
        Act::DaemonReleases => {
            on(daemon && d.hold && !s.released)?;
            n.released = true;
        }
        Act::SupervisorClosesItsCopy => {
            on(d.supervised && m != Mut::KeepsStatus && s.sup_holds && s.box_alive && s.pc >= 1)?;
            n.sup_holds = false;
        }
        Act::DaemonEndsBox => {
            on(daemon && s.box_alive)?;
            n.box_ends();
        }
        Act::DaemonDies => {
            on(daemon)?;
            n.daemon_alive = false;
            let tie = if d.supervised {
                !s.sup_killed && m != Mut::LeaksLifeline
            } else {
                s.pdeathsig()
            };
            if s.box_alive && tie {
                n.box_ends();
            }
        }
        Act::ForkingThreadExits => {
            on(daemon && s.box_alive && !s.thread_gone)?;
            n.thread_gone = true;
            let tied_by_signal = if d.supervised {
                !d.lifeline
            } else {
                s.pdeathsig()
            };
            if tied_by_signal && !s.sup_killed {
                n.box_ends();
                n.spurious = true;
            }
        }
        Act::SupervisorDies => {
            on(d.supervised && s.box_alive && !s.sup_killed)?;
            n.sup_killed = true;
            if d.place != 1 || s.pdeathsig() {
                n.box_ends();
            }
        }
    }
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::{CredState, DropStep, Mut, cred_at, creds};
    use crate::design::INSTANCES;
    use boxplan::status::{Event, Launch, Stage, StatusRecord, observe};

    /// The three cuts and the exec are the kernel's plan: for every
    /// non-mutant design that re-arms, the cuts end where `creds::run` ends,
    /// less the exec.
    #[test]
    fn the_cuts_are_the_plan() {
        for (name, d) in INSTANCES
            .iter()
            .filter(|(_, d)| d.mutant == Mut::None && d.rearm)
        {
            let whole = creds::run(
                CredState::initial(d.starts_as),
                creds::drop_plan(d.starts_as),
            )
            .unwrap_or_else(|v| panic!("{name}: C1 refused {v:?}"));
            assert_eq!(
                creds::apply(cred_at(d, 10), DropStep::Exec),
                Ok(whole),
                "{name}"
            );
        }
    }

    /// What the reading's quotient rests on (S3): a Broken reading stays
    /// Broken, with its payload, whatever arrives.
    #[test]
    fn broken_is_final_whatever_it_expected() {
        let stages = (1..=8).filter_map(Stage::from_tag);
        for e in stages.clone() {
            let b = Launch::Broken { expecting: Some(e) };
            for ev in stages
                .clone()
                .flat_map(|s| [0, 5].map(|errno| Event::Record(StatusRecord { stage: s, errno })))
                .chain([Event::Closed, Event::Malformed])
            {
                assert_eq!(observe(b, ev), b);
            }
        }
    }
}
