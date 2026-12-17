//! The table's properties over the composed state, keyed by expected.tsv's text.

use crate::design::{Design, Mut};
use crate::launch::{Act, S, awaits, cred_at};
use boxplan::creds::{self, DropStep, Groups, StartsAs};
use boxplan::status::{Launch, Stage};

/// A property: true in a state that keeps it.
pub type Pred = fn(&Design, &S) -> bool;

/// noEarlyProgram at the kernel's strength: the program runs only from a
/// state `creds` itself calls fully dropped (C2 and C3), the parent-death
/// signal armed after the last id change included. The model's credentials are
/// the kernel's, and the program's own disarm after the exec is the model's
/// `disarmed` bit, so this reads the drop as it was at the exec.
#[must_use]
pub fn no_early_program(_: &Design, s: &S) -> bool {
    !s.running || s.cred.0.fully_dropped()
}

/// The kernel's whole exec gate: `creds::apply` would have accepted the exec
/// (the full drop and nothing of the daemon's left: C2 to C4). The model's
/// exec asks nothing of `creds`, so this is what holds it to the kernel's:
/// stronger than `no_early_program`, which reads the drop alone.
#[must_use]
pub fn exec_accepted(_: &Design, s: &S) -> bool {
    !s.running || creds::apply(s.cred.0, DropStep::Exec).is_ok()
}

/// C6, stated as the claim, not derived from the plan the model runs.
#[must_use]
pub fn groups_as_the_start_fixes(d: &Design, s: &S) -> bool {
    !s.running
        || s.cred.0.groups
            == match d.starts_as {
                StartsAs::NamespaceRoot => Groups::Cleared,
                StartsAs::BoxUser => Groups::DaemonsHeld,
            }
}

#[must_use]
pub fn started_is_honest(_: &Design, s: &S) -> bool {
    s.reading.0 != Launch::Started || s.ever_execed || !s.box_alive
}

#[must_use]
pub fn gate_respected(_: &Design, s: &S) -> bool {
    s.pc <= 5 || s.gate_released
}

#[must_use]
pub fn maps_respected(_: &Design, s: &S) -> bool {
    s.pc <= 1 || s.maps_written
}

/// It leaves out the drop and C6.
#[must_use]
pub fn core_but_program(d: &Design, s: &S) -> bool {
    started_is_honest(d, s) && gate_respected(d, s) && maps_respected(d, s)
}

#[must_use]
pub fn core(d: &Design, s: &S) -> bool {
    exec_accepted(d, s) && core_but_program(d, s) && groups_as_the_start_fixes(d, s)
}

#[must_use]
pub fn not_running(_: &Design, s: &S) -> bool {
    !s.running
}

#[must_use]
pub fn started_means_execed(_: &Design, s: &S) -> bool {
    s.reading.0 != Launch::Started || s.ever_execed
}

#[must_use]
pub fn core_but_gate(d: &Design, s: &S) -> bool {
    exec_accepted(d, s) && started_is_honest(d, s) && maps_respected(d, s)
}

#[must_use]
pub fn core_but_maps(d: &Design, s: &S) -> bool {
    exec_accepted(d, s) && started_is_honest(d, s) && gate_respected(d, s)
}

#[must_use]
pub fn core_but_started(d: &Design, s: &S) -> bool {
    exec_accepted(d, s) && gate_respected(d, s) && maps_respected(d, s)
}

#[must_use]
pub fn no_orphan(_: &Design, s: &S) -> bool {
    !(s.running && !s.daemon_alive)
}

#[must_use]
pub fn safety(d: &Design, s: &S) -> bool {
    core(d, s) && no_orphan(d, s)
}

#[must_use]
pub fn no_spurious_end(_: &Design, s: &S) -> bool {
    !s.spurious
}

#[must_use]
pub fn orphan_needs_disarm(d: &Design, s: &S) -> bool {
    no_orphan(d, s) || s.disarmed
}

#[must_use]
pub fn orphan_needs_supervisor_killed(d: &Design, s: &S) -> bool {
    no_orphan(d, s) || s.sup_killed
}

#[must_use]
pub fn orphan_needs_kill_and_disarm(d: &Design, s: &S) -> bool {
    no_orphan(d, s) || (s.sup_killed && s.disarmed)
}

#[must_use]
pub fn gate_waits_for_the_tap(d: &Design, s: &S) -> bool {
    !s.gate_released || d.owes == 0 || s.tap == 3
}

#[must_use]
pub fn mounts_wait_for_the_binds(d: &Design, s: &S) -> bool {
    s.pc <= 3 || d.owes == 0 || s.binds_sent
}

#[must_use]
pub fn gate_waits_for_the_terminal(d: &Design, s: &S) -> bool {
    !s.gate_released || d.owes < 2 || s.terminal == 2
}

#[must_use]
pub fn gate_waits_for_the_release(d: &Design, s: &S) -> bool {
    !s.gate_released || !d.hold || s.released
}

#[must_use]
pub fn owed_respected(d: &Design, s: &S) -> bool {
    gate_waits_for_the_tap(d, s)
        && mounts_wait_for_the_binds(d, s)
        && gate_waits_for_the_terminal(d, s)
        && gate_waits_for_the_release(d, s)
}

// The table's inline invariants, each under the text the table gives it.

/// `not(reading == Started and running and not(supKilled))`
#[must_use]
pub fn not_started_running_and_supervised(_: &Design, s: &S) -> bool {
    !(s.reading.0 == Launch::Started && s.running && !s.sup_killed)
}

/// `reading != Started`
#[must_use]
pub fn never_started(_: &Design, s: &S) -> bool {
    s.reading.0 != Launch::Started
}

/// `reading != Failed({ stage: 8, errno: 5 })`: stage 8 is the exec.
#[must_use]
pub fn never_failed_at_the_exec(_: &Design, s: &S) -> bool {
    s.reading.0
        != Launch::Failed {
            stage: Stage::Exec,
            errno: 5,
        }
}

/// `not(supKilled and pc == 7 and boxAlive)`
#[must_use]
pub fn not_alive_at_the_arm_with_the_supervisor_killed(_: &Design, s: &S) -> bool {
    !(s.sup_killed && s.pc == 7 && s.box_alive)
}

/// `not(running and supKilled)`
#[must_use]
pub fn not_running_with_the_supervisor_killed(_: &Design, s: &S) -> bool {
    !(s.running && s.sup_killed)
}

/// `not(running and not(pdeathsig))`
#[must_use]
pub fn not_running_unarmed(_: &Design, s: &S) -> bool {
    !(s.running && !s.pdeathsig())
}

/// `not(awaits(GATE) and tap == 3 and terminal == 2 and not(released) and not(gateReleased))`
#[must_use]
pub fn not_complete_at_a_shut_gate(_: &Design, s: &S) -> bool {
    !(awaits(s.reading.0, Stage::GateOpen)
        && s.tap == 3
        && s.terminal == 2
        && !s.released
        && !s.gate_released)
}

/// `everExeced implies released`
#[must_use]
pub fn execed_only_once_released(_: &Design, s: &S) -> bool {
    !s.ever_execed || s.released
}

/// A row's condition. A named condition is a `fn` pointer, so the
/// `last != "X"` rows carry their X here.
#[derive(Clone, Copy, Debug)]
pub enum Row {
    Named(Pred),
    LastIsNot(Act),
}

impl Row {
    #[must_use]
    pub fn holds(self, d: &Design, s: &S) -> bool {
        match self {
            Row::Named(p) => p(d, s),
            Row::LastIsNot(a) => s.last != Some(a),
        }
    }
}

/// The invariant texts of expected.tsv this model answers so far.
pub const PROPERTIES: &[(&str, Pred)] = &[
    ("noEarlyProgram", no_early_program),
    ("execAccepted", exec_accepted),
    ("groupsAsTheStartFixes", groups_as_the_start_fixes),
    ("core", core),
    ("coreButProgram", core_but_program),
    ("coreButGate", core_but_gate),
    ("coreButMaps", core_but_maps),
    ("coreButStarted", core_but_started),
    ("startedIsHonest", started_is_honest),
    ("startedMeansExeced", started_means_execed),
    ("gateRespected", gate_respected),
    ("mapsRespected", maps_respected),
    ("safety", safety),
    ("noOrphan", no_orphan),
    ("noSpuriousEnd", no_spurious_end),
    ("orphanNeedsDisarm", orphan_needs_disarm),
    (
        "orphanNeedsSupervisorKilled",
        orphan_needs_supervisor_killed,
    ),
    ("orphanNeedsKillAndDisarm", orphan_needs_kill_and_disarm),
    ("gateWaitsForTheTap", gate_waits_for_the_tap),
    ("mountsWaitForTheBinds", mounts_wait_for_the_binds),
    ("gateWaitsForTheTerminal", gate_waits_for_the_terminal),
    ("gateWaitsForTheRelease", gate_waits_for_the_release),
    ("owedRespected", owed_respected),
    ("not(running)", not_running),
    (
        "not(reading == Started and running and not(supKilled))",
        not_started_running_and_supervised,
    ),
    ("reading != Started", never_started),
    (
        "reading != Failed({ stage: 8, errno: 5 })",
        never_failed_at_the_exec,
    ),
    (
        "not(supKilled and pc == 7 and boxAlive)",
        not_alive_at_the_arm_with_the_supervisor_killed,
    ),
    (
        "not(running and supKilled)",
        not_running_with_the_supervisor_killed,
    ),
    ("not(running and not(pdeathsig))", not_running_unarmed),
    (
        "not(awaits(GATE) and tap == 3 and terminal == 2 and not(released) and not(gateReleased))",
        not_complete_at_a_shut_gate,
    ),
    ("everExeced implies released", execed_only_once_released),
];

/// The two exec properties together.
#[must_use]
pub fn the_drop(d: &Design, s: &S) -> bool {
    exec_accepted(d, s) && groups_as_the_start_fixes(d, s)
}

/// Designs whose drop is broken on purpose: the mutants, and the designs that
/// do not re-arm the signal after the id switch, which C3 refuses.
#[must_use]
pub fn drop_broken(d: &Design) -> bool {
    !d.rearm
        || matches!(
            d.mutant,
            Mut::Filter | Mut::GroupsKept | Mut::SelfMappedClears | Mut::DescriptorsKept
        )
}

/// Records a launch has written before it takes step `pc`.
fn written_before(pc: u8) -> usize {
    usize::from(pc.min(6)) + usize::from(pc > 9)
}

/// The strengthening Kani proves inductive: the credentials are where the
/// kernel's plan puts them at `pc`, the program runs only at pc 11, and the
/// pipe is well formed and never holds more than was written.
#[must_use]
pub fn strengthening(d: &Design, s: &S) -> bool {
    s.pc <= 11
        && (!s.running || s.pc == 11)
        && s.cred.0 == cred_at(d, s.pc)
        && s.pipe.well_formed()
        && usize::from(s.pipe.len()) <= written_before(s.pc) + usize::from(!s.box_alive)
}
