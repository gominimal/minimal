//! The order a box process gives up its privileges in, and sheds what it
//! was born with.
//!
//! The last thing a launch does before it execs the box's program is drop to
//! the box's credentials. Each step needs something an earlier step must not
//! have removed, and one kernel rule cuts across them: a change of uid or gid
//! clears the parent-death signal, and may make the process dumpable again.
//!
//! A process also keeps a great deal across a clone and an exec that is not
//! a credential: its resource limits, its file-creation mask, the signals it
//! blocks and ignores, its session, its session keyring, its working
//! directory, every descriptor that is not close-on-exec. A launch is a copy
//! of the daemon, so each of these is the daemon's until the launch replaces
//! it, and a box must be given none of them by accident. (A daemon written in
//! Rust ignores `SIGPIPE`. A program that inherits that never dies of a
//! closed pipe.)
//!
//! This module fixes the order once ([`drop_plan`]) and carries a small model
//! of the kernel's rules ([`apply`]) that the order is checked against, for
//! every sequence of steps, not only the planned one.

// Checked by Verus against this file as compiled; see `src/ids.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// [`CredState::fully_dropped`], as a specification.
pub open spec fn state_fully_dropped(state: CredState) -> bool {
    &&& state.uid_is_box
    &&& state.gid_is_box
    &&& !(state.groups is Inherited)
    &&& !state.capabilities
    &&& !state.permitted
    &&& state.sets_cleared
    &&& state.bounding_dropped
    &&& state.no_new_privs
    &&& state.undumpable
    &&& state.parent_death_signal
    &&& state.seccomp
}

/// [`CredState::inherits_nothing`], as a specification.
pub open spec fn state_inherits_nothing(state: CredState) -> bool {
    &&& state.limits_set
    &&& state.umask_set
    &&& state.signals_reset
    &&& state.own_session
    &&& state.own_keyring
    &&& state.in_working_directory
    &&& state.descriptors_marked
}

/// What C2 to C4, C7 and C8 say of one state: a process that has exec'd was
/// fully dropped, parent-death signal included, and had replaced everything
/// it was born with; a keyring that counts as the box's own was made as the
/// box user; and an init stands only where the program was exec'd. [`apply`] keeps it; so every state reached by any number of
/// steps has it.
pub open spec fn exec_only_when_dropped(state: CredState) -> bool {
    &&& (state.execed ==> state_fully_dropped(state) && state_inherits_nothing(state))
    &&& (state.own_keyring ==> state.uid_is_box)
    &&& (state.under_init ==> state.execed)
    &&& (state.sets_cleared ==> state.undumpable && !state.capabilities && !state.permitted)
    &&& (state.capabilities ==> state.permitted)
    &&& (state.uid_is_box ==> state.permitted || state.undumpable)
}


/// The kernel's rules for one step, as far as the drop depends on them: the
/// violation the step would be in `state`, if it is one.
pub open spec fn step_refused(state: CredState, step: DropStep) -> Option<Violation> {
    if state.execed {
        Some(Violation::AfterExec(step))
    } else if state.seccomp && !(step is Exec || step is ExecUnderInit) {
        Some(Violation::AfterTheFilter(step))
    } else {
        match step {
            DropStep::DropBoundingSet => if !state.capabilities {
                Some(Violation::NeedsCapability(step))
            } else {
                None
            },
            DropStep::ClearGroups => if state.groups is DaemonsHeld {
                Some(Violation::SetgroupsDenied)
            } else if !state.capabilities {
                Some(Violation::NeedsCapability(step))
            } else {
                None
            },
            DropStep::SetGid => if !state.gid_is_box && !state.capabilities {
                Some(Violation::NeedsCapability(step))
            } else {
                None
            },
            DropStep::SetUid => if state.uid_is_box {
                None
            } else if !state.capabilities {
                Some(Violation::NeedsCapability(step))
            } else if !state.gid_is_box {
                Some(Violation::UidBeforeGid)
            } else if !state.keep_capabilities {
                Some(Violation::UidWithoutKeptCapabilities)
            } else {
                None
            },
            DropStep::InstallSeccomp => if !state.no_new_privs && !state.capabilities {
                Some(Violation::SeccompWithoutNoNewPrivs)
            } else {
                None
            },
            DropStep::ClearCapabilitySets => if !state.undumpable {
                Some(Violation::CapabilitiesClearedWhileDumpable)
            } else {
                None
            },
            DropStep::Exec | DropStep::ExecUnderInit => if !state_fully_dropped(state) {
                Some(Violation::ExecBeforeFullyDropped)
            } else if !state_inherits_nothing(state) {
                Some(Violation::ExecWithInheritedState)
            } else {
                None
            },
            DropStep::NoNewPrivs
            | DropStep::KeepCapabilities
            | DropStep::ClearDumpable
            | DropStep::ArmParentDeathSignal
            | DropStep::SetLimits
            | DropStep::SetUmask
            | DropStep::ResetSignals
            | DropStep::NewSession
            | DropStep::NewKeyring
            | DropStep::EnterWorkingDirectory
            | DropStep::MarkDescriptors => None,
        }
    }
}

/// The state a step leaves when it is not refused.
pub open spec fn state_after(state: CredState, step: DropStep) -> CredState {
    match step {
        DropStep::NoNewPrivs => CredState { no_new_privs: true, ..state },
        DropStep::DropBoundingSet => CredState { bounding_dropped: true, ..state },
        DropStep::ClearGroups => CredState { groups: Groups::Cleared, ..state },
        DropStep::SetGid => if state.gid_is_box {
            state
        } else {
            CredState { gid_is_box: true, undumpable: false, parent_death_signal: false, ..state }
        },
        DropStep::SetUid => if state.uid_is_box {
            state
        } else {
            CredState { uid_is_box: true, capabilities: false, undumpable: false, parent_death_signal: false, ..state }
        },
        DropStep::KeepCapabilities => CredState { keep_capabilities: true, ..state },
        DropStep::ClearDumpable => CredState { undumpable: true, ..state },
        DropStep::ClearCapabilitySets => CredState {
            permitted: false,
            capabilities: false,
            sets_cleared: true,
            ..state
        },
        DropStep::ArmParentDeathSignal => CredState { parent_death_signal: true, ..state },
        DropStep::SetLimits => CredState { limits_set: true, ..state },
        DropStep::SetUmask => CredState { umask_set: true, ..state },
        DropStep::ResetSignals => CredState { signals_reset: true, ..state },
        DropStep::NewSession => CredState { own_session: true, ..state },
        DropStep::NewKeyring => CredState { own_keyring: state.uid_is_box, ..state },
        DropStep::EnterWorkingDirectory => CredState { in_working_directory: true, ..state },
        DropStep::MarkDescriptors => CredState { descriptors_marked: true, ..state },
        DropStep::InstallSeccomp => CredState { seccomp: true, ..state },
        DropStep::Exec => CredState { execed: true, ..state },
        DropStep::ExecUnderInit => CredState { execed: true, under_init: true, ..state },
    }
}

/// What [`apply`] returns: the step refused as the rules say, or the state
/// it leaves.
pub open spec fn step_result(state: CredState, step: DropStep) -> Result<CredState, Violation> {
    match step_refused(state, step) {
        Some(violation) => Err(violation),
        None => Ok(state_after(state, step)),
    }
}

/// Only the exec execs, in either of its forms: no step is accepted after
/// it, and no other accepted step changes whether the process has exec'd.
proof fn lemma_only_the_exec_execs(state: CredState, step: DropStep)
    ensures
        step_refused(state, step) is None ==> !state.execed,
        step_refused(state, step) is None && !(step is Exec || step is ExecUnderInit)
            ==> state_after(state, step).execed == state.execed,
{
}

/// C8 of one step: an accepted step leaves an init standing only where it
/// stood already or the step is the exec under one.
proof fn lemma_an_init_stands_only_by_the_exec_under_one(state: CredState, step: DropStep)
    ensures
        step_refused(state, step) is None ==> (state_after(state, step).under_init
            ==> state.under_init || (step is ExecUnderInit && state_after(state, step).execed)),
{
}

/// C2 and C3 of one step: an accepted step leaves a state that has exec'd
/// only if it is fully dropped and inherits nothing.
proof fn lemma_an_exec_is_fully_dropped(state: CredState, step: DropStep)
    ensures
        step_refused(state, step) is None ==> (state_after(state, step).execed
            ==> state_fully_dropped(state_after(state, step)) && state_inherits_nothing(
            state_after(state, step),
        )),
{
}

/// C4 of one step: a keyring that counts stays one made as the box user.
proof fn lemma_a_keyring_that_counts_stays_one_made_as_the_box_user(state: CredState, step: DropStep)
    ensures
        step_refused(state, step) is None ==> ((state.own_keyring ==> state.uid_is_box) ==> (
        state_after(state, step).own_keyring ==> state_after(state, step).uid_is_box)),
{
}

/// C7 of one step: a process whose sets were cleared stays without its
/// capabilities and not dumpable.
proof fn lemma_cleared_sets_stay_undumpable(state: CredState, step: DropStep)
    ensures
        step_refused(state, step) is None ==> ((state.sets_cleared ==> state.undumpable
            && !state.capabilities && !state.permitted) ==> (state_after(state, step).sets_cleared
            ==> state_after(state, step).undumpable && !state_after(state, step).capabilities
            && !state_after(state, step).permitted)),
{
}

/// C7 of one step: a process with the box uid stays one that holds its
/// permitted set or is not dumpable.
proof fn lemma_the_box_uid_stays_closed(state: CredState, step: DropStep)
    ensures
        step_refused(state, step) is None ==> ((state.capabilities ==> state.permitted) && (
        state.uid_is_box ==> state.permitted || state.undumpable) ==> (state_after(
            state,
            step,
        ).capabilities ==> state_after(state, step).permitted) && (state_after(state, step).uid_is_box
            ==> state_after(state, step).permitted || state_after(state, step).undumpable)),
{
}

/// C3 of one step: an accepted change of id leaves the signal unarmed.
pub proof fn lemma_a_change_of_id_disarms_the_signal(state: CredState, step: DropStep)
    ensures
        step_refused(state, step) is None ==> (state_after(state, step).uid_is_box != state.uid_is_box
            || state_after(state, step).gid_is_box != state.gid_is_box
            ==> !state_after(state, step).parent_death_signal),
{
}

/// C7 of one step: an accepted change of id leaves the process counted as
/// dumpable.
pub proof fn lemma_a_change_of_id_makes_it_dumpable(state: CredState, step: DropStep)
    ensures
        step_refused(state, step) is None ==> (state_after(state, step).uid_is_box != state.uid_is_box
            || state_after(state, step).gid_is_box != state.gid_is_box
            ==> !state_after(state, step).undumpable),
{
}

/// C2 to C4, C7 and C8 as one invariant: kept by every accepted step.
proof fn lemma_the_invariant_is_kept(state: CredState, step: DropStep)
    ensures
        step_refused(state, step) is None ==> (exec_only_when_dropped(state)
            ==> exec_only_when_dropped(state_after(state, step))),
{
    lemma_cleared_sets_stay_undumpable(state, step);
    lemma_the_box_uid_stays_closed(state, step);
    lemma_only_the_exec_execs(state, step);
    lemma_an_exec_is_fully_dropped(state, step);
    lemma_a_keyring_that_counts_stays_one_made_as_the_box_user(state, step);
    lemma_an_init_stands_only_by_the_exec_under_one(state, step);
}

/// C2 to C8, A5 and A38 of one step, as the rules give it.
pub proof fn lemma_one_step(state: CredState, step: DropStep)
    ensures
        match step_result(state, step) {
            Ok(next) => {
                // C2 to C4, one step, from any state at all: an accepted
                // step leaves a state that has exec'd only if it is fully
                // dropped, signal included, with nothing of the daemon's.
                &&& (next.execed ==> state_fully_dropped(next) && state_inherits_nothing(next))
                // C8: an init is made by the exec under one and by no other
                // step, so it is a copy of the fully dropped state.
                &&& (next.under_init && !state.under_init ==> step is ExecUnderInit
                    && state_fully_dropped(state) && state_inherits_nothing(state))
                // C2 to C4, C7 and C8 as one invariant: kept by every
                // accepted step.
                &&& (exec_only_when_dropped(state) ==> exec_only_when_dropped(next))
                // C6: the daemon's groups held for good are neither gained
                // nor lost.
                &&& ((next.groups is DaemonsHeld) <==> (state.groups is DaemonsHeld))
            },
            Err(_) => true,
        },
        // A38: the groups held for good are never cleared.
        step is ClearGroups && state.groups is DaemonsHeld ==> step_result(state, step) is Err,
        // Nothing is accepted after the exec.
        state.execed ==> step_result(state, step) is Err,
        // C5: nothing is accepted after the filter but the exec, as the
        // first process or under an init.
        state.seccomp && !(step is Exec || step is ExecUnderInit) ==> step_result(state, step) is Err,
        // A5, as the kernel asks it: a filter is installed only by a process
        // that has no_new_privs or still holds its capabilities.
        step is InstallSeccomp && step_result(state, step) is Ok ==> state.no_new_privs
            || state.capabilities,
        // C7: the capability sets are cleared only of a process that is not
        // dumpable.
        step is ClearCapabilitySets && step_result(state, step) is Ok ==> state.undumpable,
        // C7: the uid is switched only with keep-caps set.
        step is SetUid && step_result(state, step) is Ok && !state.uid_is_box
            ==> state.keep_capabilities,
{
    lemma_the_invariant_is_kept(state, step);
    lemma_only_the_exec_execs(state, step);
    lemma_an_exec_is_fully_dropped(state, step);
    lemma_an_init_stands_only_by_the_exec_under_one(state, step);
}


/// What [`run`] returns: the steps taken in order from `state`, up to the
/// first that is refused.
pub open spec fn run_result(state: CredState, steps: Seq<DropStep>) -> Result<CredState, Violation>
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


/// The state a launch that `starts_as` begins its drop in.
pub open spec fn initial_state(starts_as: StartsAs) -> CredState {
    match starts_as {
        StartsAs::NamespaceRoot => CredState {
            uid_is_box: false,
            gid_is_box: false,
            groups: Groups::Inherited,
            capabilities: true,
            permitted: true,
            keep_capabilities: false,
            sets_cleared: false,
            bounding_dropped: false,
            no_new_privs: false,
            undumpable: false,
            parent_death_signal: true,
            seccomp: false,
            limits_set: false,
            umask_set: false,
            signals_reset: false,
            own_session: false,
            own_keyring: false,
            in_working_directory: false,
            descriptors_marked: false,
            execed: false,
            under_init: false,
        },
        StartsAs::BoxUser => CredState {
            uid_is_box: true,
            gid_is_box: true,
            groups: Groups::DaemonsHeld,
            capabilities: true,
            permitted: true,
            keep_capabilities: false,
            sets_cleared: false,
            bounding_dropped: false,
            no_new_privs: false,
            undumpable: false,
            parent_death_signal: true,
            seccomp: false,
            limits_set: false,
            umask_set: false,
            signals_reset: false,
            own_session: false,
            own_keyring: false,
            in_working_directory: false,
            descriptors_marked: false,
            execed: false,
            under_init: false,
        },
    }
}


/// The steps of the drop for a launch that `starts_as`, in order.
pub open spec fn planned_drop(starts_as: StartsAs) -> Seq<DropStep> {
    match starts_as {
        StartsAs::NamespaceRoot => Seq::empty()
            .push(DropStep::NoNewPrivs)
            .push(DropStep::SetLimits)
            .push(DropStep::SetUmask)
            .push(DropStep::ResetSignals)
            .push(DropStep::NewSession)
            .push(DropStep::EnterWorkingDirectory)
            .push(DropStep::DropBoundingSet)
            .push(DropStep::ClearGroups)
            .push(DropStep::KeepCapabilities)
            .push(DropStep::SetGid)
            .push(DropStep::SetUid)
            .push(DropStep::ClearDumpable)
            .push(DropStep::NewKeyring)
            .push(DropStep::ClearCapabilitySets)
            .push(DropStep::ArmParentDeathSignal)
            .push(DropStep::MarkDescriptors)
            .push(DropStep::InstallSeccomp)
            .push(DropStep::Exec)
        ,
        StartsAs::BoxUser => Seq::empty()
            .push(DropStep::NoNewPrivs)
            .push(DropStep::SetLimits)
            .push(DropStep::SetUmask)
            .push(DropStep::ResetSignals)
            .push(DropStep::NewSession)
            .push(DropStep::EnterWorkingDirectory)
            .push(DropStep::DropBoundingSet)
            .push(DropStep::ClearDumpable)
            .push(DropStep::NewKeyring)
            .push(DropStep::ClearCapabilitySets)
            .push(DropStep::ArmParentDeathSignal)
            .push(DropStep::MarkDescriptors)
            .push(DropStep::InstallSeccomp)
            .push(DropStep::Exec)
        ,
    }
}

/// C1: run from the initial state, every step of the plan is accepted and
/// the run ends exec'd. Nothing is accepted after the exec, so the exec is
/// the last step.
pub proof fn lemma_the_planned_drop_reaches_the_exec(starts_as: StartsAs)
    ensures
        run_result(initial_state(starts_as), planned_drop(starts_as)) is Ok,
        run_result(initial_state(starts_as), planned_drop(starts_as))->Ok_0.execed,
{
    match starts_as {
        StartsAs::NamespaceRoot => {
            assert(run_result(
                initial_state(StartsAs::NamespaceRoot),
                planned_drop(StartsAs::NamespaceRoot),
            ) is Ok && run_result(
                initial_state(StartsAs::NamespaceRoot),
                planned_drop(StartsAs::NamespaceRoot),
            )->Ok_0.execed) by (compute);
        },
        StartsAs::BoxUser => {
            assert(run_result(
                initial_state(StartsAs::BoxUser),
                planned_drop(StartsAs::BoxUser),
            ) is Ok && run_result(
                initial_state(StartsAs::BoxUser),
                planned_drop(StartsAs::BoxUser),
            )->Ok_0.execed) by (compute);
        },
    }
}

/// What `step` is in the drop of a launch that stays in the box as its
/// program's init: the exec under an init for the exec, and the step itself
/// otherwise.
pub open spec fn step_as_under_init(step: DropStep) -> DropStep {
    if step is Exec {
        DropStep::ExecUnderInit
    } else {
        step
    }
}

/// `steps`, each as [`step_as_under_init`] gives it.
pub open spec fn steps_under_init(steps: Seq<DropStep>) -> Seq<DropStep>
    decreases steps.len(),
{
    if steps.len() == 0 {
        steps
    } else {
        steps_under_init(steps.drop_last()).push(step_as_under_init(steps.last()))
    }
}

/// The steps of the drop for a launch that `starts_as` and stays in the box
/// as its program's init, in order: those of [`planned_drop`], with the exec
/// under an init for the exec.
pub open spec fn planned_drop_under_init(starts_as: StartsAs) -> Seq<DropStep> {
    steps_under_init(planned_drop(starts_as))
}

/// C1 for a launch that stays as an init: run from the initial state, every
/// step of the plan is accepted, and the run ends exec'd with the init
/// standing.
pub proof fn lemma_the_planned_drop_under_init_reaches_the_exec(starts_as: StartsAs)
    ensures
        run_result(initial_state(starts_as), planned_drop_under_init(starts_as)) is Ok,
        run_result(initial_state(starts_as), planned_drop_under_init(starts_as))->Ok_0.execed,
        run_result(initial_state(starts_as), planned_drop_under_init(starts_as))->Ok_0.under_init,
{
    match starts_as {
        StartsAs::NamespaceRoot => {
            assert(run_result(
                initial_state(StartsAs::NamespaceRoot),
                planned_drop_under_init(StartsAs::NamespaceRoot),
            ) is Ok && run_result(
                initial_state(StartsAs::NamespaceRoot),
                planned_drop_under_init(StartsAs::NamespaceRoot),
            )->Ok_0.execed && run_result(
                initial_state(StartsAs::NamespaceRoot),
                planned_drop_under_init(StartsAs::NamespaceRoot),
            )->Ok_0.under_init) by (compute);
        },
        StartsAs::BoxUser => {
            assert(run_result(
                initial_state(StartsAs::BoxUser),
                planned_drop_under_init(StartsAs::BoxUser),
            ) is Ok && run_result(
                initial_state(StartsAs::BoxUser),
                planned_drop_under_init(StartsAs::BoxUser),
            )->Ok_0.execed && run_result(
                initial_state(StartsAs::BoxUser),
                planned_drop_under_init(StartsAs::BoxUser),
            )->Ok_0.under_init) by (compute);
        },
    }
}

} // verus!

/// One step of the credential drop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum DropStep {
    /// Set `no_new_privs`: nothing the box execs later can gain a privilege.
    NoNewPrivs,
    /// Drop the capabilities no box may hold from the bounding set.
    DropBoundingSet,
    /// Clear the supplementary groups.
    ClearGroups,
    /// Switch to the box gid.
    SetGid,
    /// Switch to the box uid.
    SetUid,
    /// Set keep-caps: the permitted set then stays across the switch to the
    /// box uid, until the step that clears the sets.
    KeepCapabilities,
    /// Clear the dumpable flag: until the exec, no process of the same id
    /// opens this one's `/proc` files, its descriptors among them, or
    /// attaches to it. A change of id sets the flag to the machine's
    /// `fs.suid_dumpable`, so this follows the last one.
    ClearDumpable,
    /// Clear the inheritable, permitted, effective and ambient sets.
    ClearCapabilitySets,
    /// Arm the parent-death signal, and then look whether the parent is
    /// still there: a signal armed after the parent died never fires.
    ArmParentDeathSignal,
    /// Set the box's resource limits, each at or below the daemon's own: a
    /// hard limit can be lowered without a privilege and not raised.
    SetLimits,
    /// Set the file-creation mask.
    SetUmask,
    /// Unblock every signal and give every signal its default action: both
    /// the mask and an ignored signal survive an exec.
    ResetSignals,
    /// Start a session of the box's own, with no controlling terminal.
    NewSession,
    /// Join a new session keyring, leaving the daemon's.
    NewKeyring,
    /// Enter the box's working directory, resolved inside the box's root.
    EnterWorkingDirectory,
    /// Mark every descriptor but the standard streams close-on-exec, whatever
    /// it is and wherever it came from.
    MarkDescriptors,
    /// Install the box's system-call filter.
    InstallSeccomp,
    /// Exec the box's program.
    Exec,
    /// Make the program's process, exec the box's program there, and exec
    /// the init's own program here, in the box's first process: each from
    /// the state the exec is accepted from. The init passes signals on,
    /// reaps, and ends with the program.
    ExecUnderInit,
}

impl DropStep {
    /// Every step, for a harness that ranges over them.
    pub const ALL: [DropStep; 19] = [
        DropStep::NoNewPrivs,
        DropStep::DropBoundingSet,
        DropStep::ClearGroups,
        DropStep::SetGid,
        DropStep::SetUid,
        DropStep::KeepCapabilities,
        DropStep::ClearDumpable,
        DropStep::ClearCapabilitySets,
        DropStep::ArmParentDeathSignal,
        DropStep::SetLimits,
        DropStep::SetUmask,
        DropStep::ResetSignals,
        DropStep::NewSession,
        DropStep::NewKeyring,
        DropStep::EnterWorkingDirectory,
        DropStep::MarkDescriptors,
        DropStep::InstallSeccomp,
        DropStep::Exec,
        DropStep::ExecUnderInit,
    ];
}

/// The identity a launch process holds when the drop begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum StartsAs {
    /// The namespace's root, with every capability in it: a box with an id
    /// range ([`crate::ids::Identity::Range`]).
    NamespaceRoot,
    /// Already the box user, with every capability in the namespace: a
    /// self-mapped box, whose map holds the box ids alone. It cannot change
    /// ids, and it holds its daemon's supplementary groups, which it cannot
    /// clear: its namespace denies `setgroups` for good (A38).
    BoxUser,
}

/// The supplementary groups a launch process holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Groups {
    /// Its daemon's, which it may clear: the namespace's root of a box with
    /// an id range holds them until it does.
    Inherited,
    /// None from outside the box.
    Cleared,
    /// Its daemon's, which nothing in the box can clear: a self-mapped box's
    /// namespace denies `setgroups`, and the kernel still grants access
    /// through every group the daemon's user holds (A38). The residual of
    /// C6, named rather than assumed away.
    DaemonsHeld,
}

/// The state a launch for `identity` begins its drop in. A self-mapped box
/// has one id to be, and its launch is that id from its first instruction. A
/// box with a range of ids has a root of its own, which its supervisor
/// becomes once the maps are written and its launch is born as.
#[must_use]
pub fn starts_as(identity: crate::ids::Identity) -> StartsAs {
    match identity {
        crate::ids::Identity::SelfMapped { .. } => StartsAs::BoxUser,
        crate::ids::Identity::Range { .. } => StartsAs::NamespaceRoot,
    }
}

/// The steps of the drop for a launch that `starts_as`, in order.
///
/// THEOREM C1: run from [`CredState::initial`] for the same
/// `starts_as`, every step is accepted by [`apply`] and the last is the exec.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // The plan is the one the specification gives, of which C1 is
        // proved (`lemma_the_planned_drop_reaches_the_exec`).
        result@ == planned_drop(starts_as),
))]
pub fn drop_plan(starts_as: StartsAs) -> &'static [DropStep] {
    match starts_as {
        StartsAs::NamespaceRoot => &[
            DropStep::NoNewPrivs,
            DropStep::SetLimits,
            DropStep::SetUmask,
            DropStep::ResetSignals,
            DropStep::NewSession,
            DropStep::EnterWorkingDirectory,
            DropStep::DropBoundingSet,
            DropStep::ClearGroups,
            DropStep::KeepCapabilities,
            DropStep::SetGid,
            DropStep::SetUid,
            DropStep::ClearDumpable,
            DropStep::NewKeyring,
            DropStep::ClearCapabilitySets,
            DropStep::ArmParentDeathSignal,
            DropStep::MarkDescriptors,
            DropStep::InstallSeccomp,
            DropStep::Exec,
        ],
        StartsAs::BoxUser => &[
            DropStep::NoNewPrivs,
            DropStep::SetLimits,
            DropStep::SetUmask,
            DropStep::ResetSignals,
            DropStep::NewSession,
            DropStep::EnterWorkingDirectory,
            DropStep::DropBoundingSet,
            DropStep::ClearDumpable,
            DropStep::NewKeyring,
            DropStep::ClearCapabilitySets,
            DropStep::ArmParentDeathSignal,
            DropStep::MarkDescriptors,
            DropStep::InstallSeccomp,
            DropStep::Exec,
        ],
    }
}

/// What `step` is in the drop of a launch that stays in the box as its
/// program's init: the exec under an init for the exec, and the step itself
/// otherwise.
///
/// THEOREM C1, for such a launch: run from [`CredState::initial`], the steps
/// of [`drop_plan`] for the same `starts_as`, each as this function gives
/// it, are every one accepted by [`apply`], and the last is the exec under
/// an init.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // The step is the one the specification gives, of whose plan C1 is
        // proved (`lemma_the_planned_drop_under_init_reaches_the_exec`).
        result == step_as_under_init(step),
))]
pub fn under_init(step: DropStep) -> DropStep {
    if matches!(step, DropStep::Exec) {
        DropStep::ExecUnderInit
    } else {
        step
    }
}

/// What the model tracks about a launch process's credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct CredState {
    /// Its uid is the box uid.
    pub uid_is_box: bool,
    /// Its gid is the box gid.
    pub gid_is_box: bool,
    /// The supplementary groups it holds.
    pub groups: Groups,
    /// It holds capabilities in the box's namespace.
    pub capabilities: bool,
    /// Its permitted set is not empty. A change of uid takes the effective
    /// set and leaves this one where keep-caps is set.
    pub permitted: bool,
    /// Keep-caps is set.
    pub keep_capabilities: bool,
    /// Its capability sets were cleared by the step that clears them. A
    /// change of uid is not counted: it clears the sets only of a process
    /// that leaves uid 0 of its namespace, and a box user may be that id.
    pub sets_cleared: bool,
    /// Its bounding set no longer holds the capabilities no box may hold.
    pub bounding_dropped: bool,
    /// `no_new_privs` is set.
    pub no_new_privs: bool,
    /// Its dumpable flag is clear, by the step that clears it. A change of
    /// id is not counted: it leaves the flag as `fs.suid_dumpable` has it.
    pub undumpable: bool,
    /// The parent-death signal is armed.
    pub parent_death_signal: bool,
    /// The system-call filter is installed.
    pub seccomp: bool,
    /// Its resource limits are the box's.
    pub limits_set: bool,
    /// Its file-creation mask is the box's.
    pub umask_set: bool,
    /// It blocks no signal and ignores none.
    pub signals_reset: bool,
    /// It leads a session of its own.
    pub own_session: bool,
    /// Its session keyring is a new one, made as the box user.
    pub own_keyring: bool,
    /// Its working directory is the box's, inside the box's root.
    pub in_working_directory: bool,
    /// Every descriptor but the standard streams is close-on-exec.
    pub descriptors_marked: bool,
    /// The box's program has been exec'd.
    pub execed: bool,
    /// The launch stayed in the box as the program's init.
    pub under_init: bool,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl CredState {
    /// The state a launch process is in when the drop begins: the launcher
    /// armed the parent-death signal when it created the process. A launch
    /// that starts as the namespace's root holds its daemon's groups and may
    /// clear them; one that starts as the box user holds them for good.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == initial_state(starts_as),
            starts_as is NamespaceRoot ==> result.groups is Inherited,
            starts_as is BoxUser ==> result.groups is DaemonsHeld,
            !result.execed,
            result.capabilities,
            result.parent_death_signal,
            // Nothing is the box's own yet: everything is the daemon's.
            !result.own_keyring,
            !result.descriptors_marked,
            !result.seccomp,
    ))]
    pub fn initial(starts_as: StartsAs) -> Self {
        match starts_as {
            StartsAs::NamespaceRoot => Self {
                uid_is_box: false,
                gid_is_box: false,
                groups: Groups::Inherited,
                capabilities: true,
                permitted: true,
                keep_capabilities: false,
                sets_cleared: false,
                bounding_dropped: false,
                no_new_privs: false,
                undumpable: false,
                parent_death_signal: true,
                seccomp: false,
                limits_set: false,
                umask_set: false,
                signals_reset: false,
                own_session: false,
                own_keyring: false,
                in_working_directory: false,
                descriptors_marked: false,
                execed: false,
                under_init: false,
            },
            StartsAs::BoxUser => Self {
                uid_is_box: true,
                gid_is_box: true,
                groups: Groups::DaemonsHeld,
                capabilities: true,
                permitted: true,
                keep_capabilities: false,
                sets_cleared: false,
                bounding_dropped: false,
                no_new_privs: false,
                undumpable: false,
                parent_death_signal: true,
                seccomp: false,
                limits_set: false,
                umask_set: false,
                signals_reset: false,
                own_session: false,
                own_keyring: false,
                in_working_directory: false,
                descriptors_marked: false,
                execed: false,
                under_init: false,
            },
        }
    }

    /// Whether the box's program may be exec'd from this state: the box's
    /// ids, no supplementary group it could have cleared, no capability, nothing that could grant one back,
    /// the filter in place, and the process tied to its parent's life.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == state_fully_dropped(self),
    ))]
    pub fn fully_dropped(self) -> bool {
        self.uid_is_box
            && self.gid_is_box
            && !matches!(self.groups, Groups::Inherited)
            && !self.capabilities
            && !self.permitted
            && self.sets_cleared
            && self.bounding_dropped
            && self.no_new_privs
            && self.undumpable
            && self.parent_death_signal
            && self.seccomp
    }

    /// Whether the process has replaced each of the things it was born with
    /// that this model follows and that is not a credential: limits,
    /// file-creation mask, signals, session, session keyring, working
    /// directory, and every descriptor but the standard streams marked to
    /// close at the exec.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == state_inherits_nothing(self),
    ))]
    pub fn inherits_nothing(self) -> bool {
        self.limits_set
            && self.umask_set
            && self.signals_reset
            && self.own_session
            && self.own_keyring
            && self.in_working_directory
            && self.descriptors_marked
    }
}

/// Why the model refuses a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Violation {
    /// The step needs a capability the process no longer holds.
    NeedsCapability(DropStep),
    /// The uid was switched before the gid, which the kernel then refuses.
    UidBeforeGid,
    /// The uid was switched without keep-caps: the process would then hold
    /// the box uid and no capability while a change of id counts it
    /// dumpable.
    UidWithoutKeptCapabilities,
    /// The supplementary groups were to be cleared in a namespace that
    /// denies `setgroups` for good, which the kernel refuses (A38).
    SetgroupsDenied,
    /// The filter was installed with neither `no_new_privs` nor a capability.
    SeccompWithoutNoNewPrivs,
    /// An exec from a state that is not fully dropped.
    ExecBeforeFullyDropped,
    /// An exec by a process that still has something of the daemon's: a
    /// limit, a mask, a session, a keyring, a directory, a descriptor.
    ExecWithInheritedState,
    /// The capability sets were cleared of a process that is dumpable: a
    /// process of the box with the same id could then open its descriptors.
    CapabilitiesClearedWhileDumpable,
    /// A step after the filter was installed: the box's filter may refuse
    /// any system call but the exec, so nothing else comes after it.
    AfterTheFilter(DropStep),
    /// A step after the exec.
    AfterExec(DropStep),
}

/// The kernel's rules for one step, as far as the drop depends on them.
///
/// * Dropping from the bounding set and changing ids need a capability,
///   unless the id is already the box's. Clearing the supplementary groups
///   needs one whatever they are, and is refused for good in a namespace
///   that denies `setgroups`.
/// * A change of uid or gid clears the parent-death signal.
/// * Leaving the namespace's root for another uid clears the effective
///   set, and the permitted set too unless keep-caps is set.
/// * A filter needs `no_new_privs` or a capability.
/// * A dumpable process with an empty permitted set is open to every
///   process of its id in its namespaces, through `/proc`; one whose
///   permitted set the other's does not hold is not. A change of id may
///   make a process dumpable again.
/// * A session keyring belongs to the id that made it: one made as the
///   namespace's root is not the box user's.
/// * Once the box's filter is installed it judges every system call, the
///   launch's own included.
///
/// THEOREM C2: for every state reachable from an initial state by
/// any sequence of steps, `execed` implies the state before the exec was
/// [`CredState::fully_dropped`]. No ordering of steps execs a program early.
///
/// THEOREM C3: in every such state, `execed` implies the
/// parent-death signal is armed, and an accepted change of id leaves it
/// unarmed (`lemma_a_change_of_id_disarms_the_signal`, of one step). That
/// the arming follows the last change of id is not stated over runs.
///
/// THEOREM C4: in every such state, `execed` implies the process had
/// replaced each of the things it was born with that the model follows: its
/// limits, file-creation mask, signal mask and actions, session, session
/// keyring and working directory were set by the launch, its keyring was
/// made as the box user, and every descriptor but the standard streams was
/// marked to close at the exec. The model follows no more: a launch's
/// out-of-memory score adjustment, nice value, scheduling policy, CPU
/// affinity and I/O priority are its daemon's, and pass to the program.
///
/// THEOREM C5: no step is accepted after the filter but the exec.
///
/// THEOREM C6: no step gives a launch its daemon's groups for good or takes
/// them away. With [`CredState::initial`] and C2: a launch that starts as the
/// namespace's root execs holding no supplementary group from outside the
/// box, and one that starts as the box user execs holding exactly its
/// daemon's. The first is of a box with a range of ids, which is planned
/// only where its groups can be cleared (I5). The second is a residual of a
/// self-mapped box, not a guarantee.
///
/// THEOREM C7: in every such state, a process whose capability sets were
/// cleared holds no capability and is not dumpable, and so is one that has
/// exec'd, up to its exec: from the step that clears the sets to the exec, a
/// process of the box with the launch's id does not reach its descriptors
/// through `/proc`. An accepted change of id leaves the process counted as
/// dumpable (`lemma_a_change_of_id_makes_it_dumpable`, of one step), so the
/// flag is cleared after the last one. Before the sets are cleared, a
/// process with the box uid holds its permitted set or is not dumpable: the
/// uid is switched only with keep-caps set, so no state of any run is one
/// a process of the box reaches.
///
/// # Errors
///
/// Returns the [`Violation`] the step would be.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // The step is refused exactly as the kernel's rules say, for the
        // reason they give, and an accepted one leaves exactly their state.
        result == step_result(state, step),
))]
pub fn apply(state: CredState, step: DropStep) -> Result<CredState, Violation> {
    match refused(state, step) {
        Some(violation) => Err(violation),
        None => Ok(after(state, step)),
    }
}

/// The violation `step` would be in `state`, if it is one.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result == step_refused(state, step),
))]
fn refused(state: CredState, step: DropStep) -> Option<Violation> {
    if state.execed {
        Some(Violation::AfterExec(step))
    } else if state.seccomp && !matches!(step, DropStep::Exec | DropStep::ExecUnderInit) {
        Some(Violation::AfterTheFilter(step))
    } else {
        match step {
            DropStep::DropBoundingSet => {
                if !state.capabilities {
                    Some(Violation::NeedsCapability(step))
                } else {
                    None
                }
            }
            DropStep::ClearGroups => {
                if matches!(state.groups, Groups::DaemonsHeld) {
                    Some(Violation::SetgroupsDenied)
                } else if !state.capabilities {
                    Some(Violation::NeedsCapability(step))
                } else {
                    None
                }
            }
            DropStep::SetGid => {
                if !state.gid_is_box && !state.capabilities {
                    Some(Violation::NeedsCapability(step))
                } else {
                    None
                }
            }
            DropStep::SetUid => {
                if state.uid_is_box {
                    None
                } else if !state.capabilities {
                    Some(Violation::NeedsCapability(step))
                } else if !state.gid_is_box {
                    Some(Violation::UidBeforeGid)
                } else if !state.keep_capabilities {
                    Some(Violation::UidWithoutKeptCapabilities)
                } else {
                    None
                }
            }
            DropStep::InstallSeccomp => {
                if !state.no_new_privs && !state.capabilities {
                    Some(Violation::SeccompWithoutNoNewPrivs)
                } else {
                    None
                }
            }
            DropStep::ClearCapabilitySets => {
                if !state.undumpable {
                    Some(Violation::CapabilitiesClearedWhileDumpable)
                } else {
                    None
                }
            }
            DropStep::Exec | DropStep::ExecUnderInit => {
                if !state.fully_dropped() {
                    Some(Violation::ExecBeforeFullyDropped)
                } else if !state.inherits_nothing() {
                    Some(Violation::ExecWithInheritedState)
                } else {
                    None
                }
            }
            DropStep::NoNewPrivs
            | DropStep::KeepCapabilities
            | DropStep::ClearDumpable
            | DropStep::ArmParentDeathSignal
            | DropStep::SetLimits
            | DropStep::SetUmask
            | DropStep::ResetSignals
            | DropStep::NewSession
            | DropStep::NewKeyring
            | DropStep::EnterWorkingDirectory
            | DropStep::MarkDescriptors => None,
        }
    }
}

/// The state `step` leaves when it is not refused.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result == state_after(state, step),
))]
fn after(state: CredState, step: DropStep) -> CredState {
    match step {
        DropStep::NoNewPrivs => CredState {
            no_new_privs: true,
            ..state
        },
        DropStep::DropBoundingSet => CredState {
            bounding_dropped: true,
            ..state
        },
        DropStep::ClearGroups => CredState {
            groups: Groups::Cleared,
            ..state
        },
        DropStep::SetGid => {
            if state.gid_is_box {
                state
            } else {
                CredState {
                    gid_is_box: true,
                    undumpable: false,
                    parent_death_signal: false,
                    ..state
                }
            }
        }
        DropStep::SetUid => {
            if state.uid_is_box {
                state
            } else {
                CredState {
                    uid_is_box: true,
                    capabilities: false,
                    undumpable: false,
                    parent_death_signal: false,
                    ..state
                }
            }
        }
        DropStep::KeepCapabilities => CredState {
            keep_capabilities: true,
            ..state
        },
        DropStep::ClearDumpable => CredState {
            undumpable: true,
            ..state
        },
        DropStep::ClearCapabilitySets => CredState {
            permitted: false,
            capabilities: false,
            sets_cleared: true,
            ..state
        },
        DropStep::ArmParentDeathSignal => CredState {
            parent_death_signal: true,
            ..state
        },
        DropStep::SetLimits => CredState {
            limits_set: true,
            ..state
        },
        DropStep::SetUmask => CredState {
            umask_set: true,
            ..state
        },
        DropStep::ResetSignals => CredState {
            signals_reset: true,
            ..state
        },
        DropStep::NewSession => CredState {
            own_session: true,
            ..state
        },
        // A keyring made before the id switch is the namespace root's: it
        // replaces the daemon's, and does not count as the box's.
        DropStep::NewKeyring => CredState {
            own_keyring: state.uid_is_box,
            ..state
        },
        DropStep::EnterWorkingDirectory => CredState {
            in_working_directory: true,
            ..state
        },
        DropStep::MarkDescriptors => CredState {
            descriptors_marked: true,
            ..state
        },
        DropStep::InstallSeccomp => CredState {
            seccomp: true,
            ..state
        },
        DropStep::Exec => CredState {
            execed: true,
            ..state
        },
        DropStep::ExecUnderInit => CredState {
            execed: true,
            under_init: true,
            ..state
        },
    }
}

/// Runs `steps` from `state`, stopping at the first violation.
///
/// # Errors
///
/// Returns the first [`Violation`].
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    requires
        exec_only_when_dropped(state),
    ensures
        // Every step is taken, in order, until one is refused.
        result == run_result(state, steps@),
        // C2 and C3 for runs of any length: whatever the steps, a state that
        // has exec'd is fully dropped.
        match result {
            Ok(end) => exec_only_when_dropped(end),
            Err(_) => true,
        },
        // C6 for runs of any length.
        match result {
            Ok(end) => (end.groups is DaemonsHeld) <==> (state.groups is DaemonsHeld),
            Err(_) => true,
        },
))]
pub fn run(state: CredState, steps: &[DropStep]) -> Result<CredState, Violation> {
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
            exec_only_when_dropped(current),
            (current.groups is DaemonsHeld) <==> (state.groups is DaemonsHeld),
        decreases
            steps.len() - index,
    ))]
    while index < steps.len() {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(steps@.skip(index as int).skip(1) =~= steps@.skip(index as int + 1));
            lemma_one_step(current, steps@[index as int]);
        }
        current = apply(current, steps[index])?;
        index += 1;
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::{
        CredState, DropStep, Groups, StartsAs, Violation, apply, drop_plan, run, under_init,
    };

    /// The plan of a launch that stays as an init is the other plan with
    /// its exec under one, and an init is refused wherever the exec is.
    #[test]
    fn the_plan_under_an_init_is_the_plan_with_its_exec_under_one() {
        for starts_as in [StartsAs::NamespaceRoot, StartsAs::BoxUser] {
            let first = drop_plan(starts_as);
            let under: Vec<DropStep> = first.iter().copied().map(under_init).collect();
            let under = under.as_slice();
            assert_eq!(first[..first.len() - 1], under[..under.len() - 1]);
            assert_eq!(under.last(), Some(&DropStep::ExecUnderInit));
            let end = run(CredState::initial(starts_as), under).unwrap();
            assert!(end.execed && end.under_init, "{starts_as:?}");
            assert!(end.fully_dropped() && end.inherits_nothing());
            assert!(
                !run(CredState::initial(starts_as), first)
                    .unwrap()
                    .under_init
            );
            for done in 0..under.len() - 1 {
                let state = run(CredState::initial(starts_as), &under[..done]).unwrap();
                assert_eq!(
                    apply(state, DropStep::ExecUnderInit).map(|_| ()),
                    apply(state, DropStep::Exec).map(|_| ()),
                    "after {:?}",
                    &under[..done]
                );
                assert!(apply(state, DropStep::ExecUnderInit).is_err());
            }
        }
    }

    /// C6: a launch that starts as the namespace's root execs with no group
    /// from outside the box; one that starts as the box user execs holding
    /// its daemon's, and asking to clear them is refused (A38), before and
    /// after anything else in the plan.
    #[test]
    fn the_groups_a_launch_execs_with_are_fixed_by_how_it_starts() {
        let range = run(
            CredState::initial(StartsAs::NamespaceRoot),
            drop_plan(StartsAs::NamespaceRoot),
        )
        .unwrap();
        assert!(range.execed);
        assert_eq!(range.groups, Groups::Cleared);

        let own = drop_plan(StartsAs::BoxUser);
        let execed = run(CredState::initial(StartsAs::BoxUser), own).unwrap();
        assert!(execed.execed);
        assert_eq!(execed.groups, Groups::DaemonsHeld);
        for done in 0..own.len() - 1 {
            let state = run(CredState::initial(StartsAs::BoxUser), &own[..done]).unwrap();
            assert_eq!(
                apply(state, DropStep::ClearGroups),
                Err(Violation::SetgroupsDenied),
                "after {:?}",
                &own[..done]
            );
        }
    }

    /// A range launch that has not cleared its groups is not fully dropped:
    /// leaving the step out of its plan leaves the exec refused, and clearing
    /// them needs a capability whatever they are.
    #[test]
    fn a_range_launch_must_clear_its_groups_while_it_still_can() {
        let plan: Vec<DropStep> = drop_plan(StartsAs::NamespaceRoot)
            .iter()
            .copied()
            .filter(|step| *step != DropStep::ClearGroups && *step != DropStep::Exec)
            .collect();
        let state = run(CredState::initial(StartsAs::NamespaceRoot), &plan).unwrap();
        assert_eq!(state.groups, Groups::Inherited);
        assert!(!state.fully_dropped());
        assert_eq!(
            apply(state, DropStep::Exec),
            Err(Violation::ExecBeforeFullyDropped)
        );
        let cleared_then_powerless = CredState {
            groups: Groups::Cleared,
            capabilities: false,
            ..CredState::initial(StartsAs::NamespaceRoot)
        };
        assert_eq!(
            apply(cleared_then_powerless, DropStep::ClearGroups),
            Err(Violation::NeedsCapability(DropStep::ClearGroups))
        );
    }

    #[test]
    fn both_plans_end_in_an_exec_from_the_fully_dropped_state() {
        for starts_as in [StartsAs::NamespaceRoot, StartsAs::BoxUser] {
            let plan = drop_plan(starts_as);
            let before_exec = run(CredState::initial(starts_as), &plan[..plan.len() - 1]).unwrap();
            assert!(before_exec.fully_dropped(), "{starts_as:?}");
            assert!(before_exec.inherits_nothing(), "{starts_as:?}");
            // The filter is the last step before the exec.
            assert_eq!(
                plan[plan.len() - 2],
                DropStep::InstallSeccomp,
                "{starts_as:?}"
            );
            assert_eq!(plan.last(), Some(&DropStep::Exec));
            assert!(run(CredState::initial(starts_as), plan).unwrap().execed);
        }
    }

    #[test]
    fn an_id_change_after_arming_leaves_the_exec_refused() {
        // The order that lost the signal: armed first, ids switched after.
        let state = run(
            CredState::initial(StartsAs::NamespaceRoot),
            &[
                DropStep::NoNewPrivs,
                DropStep::DropBoundingSet,
                DropStep::ClearGroups,
                DropStep::ArmParentDeathSignal,
                DropStep::KeepCapabilities,
                DropStep::SetGid,
                DropStep::SetUid,
                DropStep::ClearDumpable,
                DropStep::ClearCapabilitySets,
                DropStep::InstallSeccomp,
            ],
        )
        .unwrap();
        assert!(!state.parent_death_signal);
        assert_eq!(
            apply(state, DropStep::Exec),
            Err(Violation::ExecBeforeFullyDropped)
        );
    }

    /// Every step of the plan but one, in the plan's order: the exec is
    /// refused whichever one is left out, with one exception the plan keeps
    /// on purpose. A launch that starts as the box user changes no id, so
    /// its signal is still armed from its first instruction. Its plan arms
    /// it all the same: one order to read, and the step can do no harm. The
    /// step that clears the capability sets is no exception: a change of uid
    /// clears them only for a process that leaves uid 0 of its namespace
    /// (A2), so the exec waits for the step itself.
    #[test]
    fn the_exec_is_refused_with_any_needed_step_left_out() {
        for starts_as in [StartsAs::NamespaceRoot, StartsAs::BoxUser] {
            let plan = drop_plan(starts_as);
            for left_out in 0..plan.len() - 1 {
                let mut state = CredState::initial(starts_as);
                let mut refused = false;
                for (index, step) in plan.iter().enumerate() {
                    if index == left_out {
                        continue;
                    }
                    match apply(state, *step) {
                        Ok(next) => state = next,
                        Err(_) => refused = true,
                    }
                }
                let redundant = matches!(
                    (starts_as, plan[left_out]),
                    (StartsAs::BoxUser, DropStep::ArmParentDeathSignal)
                );
                assert_eq!(
                    (refused, state.execed),
                    (!redundant, redundant),
                    "{starts_as:?} without {:?}",
                    plan[left_out]
                );
            }
        }
    }

    /// A session keyring made as the namespace's root is not the box's: the
    /// order that makes it before the id switch is refused at the exec.
    #[test]
    fn a_keyring_made_before_the_id_switch_does_not_count() {
        let early = run(
            CredState::initial(StartsAs::NamespaceRoot),
            &[
                DropStep::NewKeyring,
                DropStep::KeepCapabilities,
                DropStep::SetGid,
                DropStep::SetUid,
            ],
        )
        .unwrap();
        assert!(early.uid_is_box && !early.own_keyring);
        let late = apply(early, DropStep::NewKeyring).unwrap();
        assert!(late.own_keyring);
        // A box that starts as the box user makes it at any time.
        let own = apply(CredState::initial(StartsAs::BoxUser), DropStep::NewKeyring).unwrap();
        assert!(own.own_keyring);
    }

    /// The box's filter judges every call after it is installed, so nothing
    /// but the exec is accepted after it; and an exec with anything of the
    /// daemon's still in place says so.
    #[test]
    fn nothing_follows_the_filter_but_the_exec() {
        let plan = drop_plan(StartsAs::BoxUser);
        let filtered = run(
            CredState::initial(StartsAs::BoxUser),
            &plan[..plan.len() - 1],
        )
        .unwrap();
        for step in DropStep::ALL {
            if !matches!(step, DropStep::Exec | DropStep::ExecUnderInit) {
                assert_eq!(apply(filtered, step), Err(Violation::AfterTheFilter(step)));
            }
        }
        let under = apply(filtered, DropStep::ExecUnderInit).unwrap();
        assert!(under.execed && under.under_init);
        assert!(apply(filtered, DropStep::Exec).unwrap().execed);

        let unmarked: Vec<DropStep> = plan[..plan.len() - 1]
            .iter()
            .copied()
            .filter(|step| *step != DropStep::MarkDescriptors)
            .collect();
        let state = run(CredState::initial(StartsAs::BoxUser), &unmarked).unwrap();
        assert!(state.fully_dropped() && !state.inherits_nothing());
        assert_eq!(
            apply(state, DropStep::Exec),
            Err(Violation::ExecWithInheritedState)
        );
    }

    /// A5: the kernel installs a filter only for a process that has
    /// `no_new_privs` or still holds its capabilities. Either is enough, and
    /// with neither the step is refused.
    #[test]
    fn a_filter_needs_no_new_privs_or_a_capability() {
        let with = |no_new_privs: bool, capabilities: bool| CredState {
            no_new_privs,
            capabilities,
            ..CredState::initial(StartsAs::BoxUser)
        };
        assert_eq!(
            apply(with(false, false), DropStep::InstallSeccomp),
            Err(Violation::SeccompWithoutNoNewPrivs)
        );
        for (no_new_privs, capabilities) in [(true, false), (false, true), (true, true)] {
            let filtered = apply(with(no_new_privs, capabilities), DropStep::InstallSeccomp);
            assert!(
                filtered.is_ok_and(|state| state.seccomp),
                "no_new_privs {no_new_privs}, capabilities {capabilities}"
            );
        }
    }

    /// An identity decides the state its launch starts in, and the plan for
    /// that state runs from it to the exec.
    #[test]
    fn an_identity_starts_in_the_state_its_plan_is_for() {
        use crate::ids::Identity;
        let own = Identity::SelfMapped {
            box_uid: 1000,
            box_gid: 1000,
            daemon_uid: 1000,
            daemon_gid: 1000,
        };
        let range = Identity::Range {
            box_uid: 1000,
            box_gid: 1000,
            base: 100_000,
            len: 65_536,
            daemon_uid: 0,
            daemon_gid: 0,
        };
        assert_eq!(super::starts_as(own), StartsAs::BoxUser);
        assert_eq!(super::starts_as(range), StartsAs::NamespaceRoot);
        for identity in [own, range] {
            let begins = super::starts_as(identity);
            assert!(
                run(CredState::initial(begins), drop_plan(begins))
                    .unwrap()
                    .execed
            );
        }
    }

    #[test]
    fn clearing_the_sets_first_leaves_the_id_switch_refused() {
        let state = run(
            CredState::initial(StartsAs::NamespaceRoot),
            &[
                DropStep::NoNewPrivs,
                DropStep::ClearDumpable,
                DropStep::ClearCapabilitySets,
            ],
        )
        .unwrap();
        assert_eq!(
            apply(state, DropStep::SetGid),
            Err(Violation::NeedsCapability(DropStep::SetGid))
        );
    }

    /// C7: the capability sets are cleared only of a process that is not
    /// dumpable, and a change of id counts as making it dumpable again, so
    /// the step that clears the flag is taken after the last one.
    #[test]
    fn the_sets_are_cleared_only_of_a_process_that_is_not_dumpable() {
        for starts_as in [StartsAs::NamespaceRoot, StartsAs::BoxUser] {
            assert_eq!(
                apply(CredState::initial(starts_as), DropStep::ClearCapabilitySets),
                Err(Violation::CapabilitiesClearedWhileDumpable),
                "{starts_as:?}"
            );
        }
        let early = run(
            CredState::initial(StartsAs::NamespaceRoot),
            &[
                DropStep::ClearDumpable,
                DropStep::KeepCapabilities,
                DropStep::SetGid,
                DropStep::SetUid,
            ],
        )
        .unwrap();
        assert!(!early.undumpable);
        assert_eq!(
            apply(early, DropStep::ClearCapabilitySets),
            Err(Violation::CapabilitiesClearedWhileDumpable)
        );
        let late = run(
            early,
            &[DropStep::ClearDumpable, DropStep::ClearCapabilitySets],
        )
        .unwrap();
        assert!(late.undumpable && late.sets_cleared && !late.capabilities);
        // A launch that is the box user already changes no id.
        let own = run(
            CredState::initial(StartsAs::BoxUser),
            &[DropStep::ClearDumpable, DropStep::SetGid, DropStep::SetUid],
        )
        .unwrap();
        assert!(own.undumpable);
    }

    /// C7: the uid is switched only with keep-caps set, so the process holds
    /// its permitted set from the switch to the step that clears the sets,
    /// and at every step of both plans it holds that set or is not dumpable
    /// once its uid is the box's.
    #[test]
    fn a_process_with_the_box_uid_holds_its_permitted_set_or_is_not_dumpable() {
        let ready = run(
            CredState::initial(StartsAs::NamespaceRoot),
            &[DropStep::SetGid],
        )
        .unwrap();
        assert_eq!(
            apply(ready, DropStep::SetUid),
            Err(Violation::UidWithoutKeptCapabilities)
        );
        let switched = run(ready, &[DropStep::KeepCapabilities, DropStep::SetUid]).unwrap();
        assert!(switched.uid_is_box && !switched.capabilities);
        assert!(switched.permitted && !switched.undumpable);
        let cleared = run(
            switched,
            &[DropStep::ClearDumpable, DropStep::ClearCapabilitySets],
        )
        .unwrap();
        assert!(!cleared.permitted && cleared.undumpable);
        for starts_as in [StartsAs::NamespaceRoot, StartsAs::BoxUser] {
            let plan = drop_plan(starts_as);
            for done in 0..=plan.len() {
                let state = run(CredState::initial(starts_as), &plan[..done]).unwrap();
                assert!(
                    !state.uid_is_box || state.permitted || state.undumpable,
                    "{starts_as:?} after {:?}",
                    &plan[..done]
                );
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{CredState, DropStep, Groups, StartsAs, apply, drop_plan, run, under_init};

    /// The groups C6 says a launch that `starts_as` execs with.
    fn groups_at_exec(starts_as: StartsAs) -> Groups {
        match starts_as {
            StartsAs::NamespaceRoot => Groups::Cleared,
            StartsAs::BoxUser => Groups::DaemonsHeld,
        }
    }

    fn any_starts_as() -> StartsAs {
        if kani::any() {
            StartsAs::NamespaceRoot
        } else {
            StartsAs::BoxUser
        }
    }

    fn any_step() -> DropStep {
        let index: usize = kani::any();
        kani::assume(index < DropStep::ALL.len());
        DropStep::ALL[index]
    }

    /// C1 for a launch that stays as an init: the planned order, each step
    /// as [`under_init`] gives it, is accepted step by step and ends in the
    /// exec with the init standing.
    #[kani::proof]
    #[kani::unwind(19)]
    fn the_planned_drop_under_an_init_reaches_the_exec() {
        let starts_as = any_starts_as();
        let mut state = CredState::initial(starts_as);
        for &step in drop_plan(starts_as) {
            let next = apply(state, under_init(step));
            assert!(next.is_ok());
            if let Ok(next) = next {
                state = next;
            }
        }
        assert!(state.execed && state.under_init);
        kani::cover!(
            state.under_init,
            "the plan that stays as an init ends accepted"
        );
        assert!(state.fully_dropped());
        assert!(state.inherits_nothing());
        assert_eq!(state.groups, groups_at_exec(starts_as));
    }

    /// C1: the planned order is accepted step by step and ends in the exec.
    #[kani::proof]
    #[kani::unwind(19)]
    fn the_planned_drop_reaches_the_exec() {
        let starts_as = any_starts_as();
        let end = run(CredState::initial(starts_as), drop_plan(starts_as));
        assert!(end.is_ok());
        if let Ok(state) = end {
            assert!(state.execed);
            assert!(!state.under_init);
            assert!(state.fully_dropped());
            assert!(state.inherits_nothing());
            assert_eq!(state.groups, groups_at_exec(starts_as));
            kani::cover!(
                starts_as == StartsAs::BoxUser,
                "the plan of a launch that starts as the box user ends accepted"
            );
            kani::cover!(
                starts_as == StartsAs::NamespaceRoot,
                "the plan of a launch that starts as the namespace's root ends accepted"
            );
        }
    }

    /// C2 to C8: whatever twenty steps are run, in whatever order, a
    /// process that has exec'd was fully dropped, signal included, had
    /// replaced everything it was born with, took no step after its filter
    /// but the exec, and holds the groups its start fixes; and one whose
    /// capability sets were cleared is not dumpable, and one with the box
    /// uid holds its permitted set or is not dumpable. Twenty is more than
    /// the nineteen distinct steps, so every order of every subset with
    /// repeats up to that length is covered.
    #[kani::proof]
    #[kani::unwind(21)]
    fn no_order_of_steps_execs_before_the_full_drop() {
        let starts_as = any_starts_as();
        let mut state = CredState::initial(starts_as);
        let mut taken = 0;
        while taken < 20 {
            let step = any_step();
            let before = state;
            match apply(state, step) {
                Ok(next) => {
                    assert!(!before.seccomp || next.execed);
                    // C8: an init stands only where the program was exec'd.
                    assert!(!next.under_init || next.execed);
                    assert!(!next.own_keyring || next.uid_is_box);
                    // C7.
                    assert!(!next.sets_cleared || (next.undumpable && !next.capabilities));
                    assert!(!next.sets_cleared || !next.permitted);
                    assert!(!next.uid_is_box || next.permitted || next.undumpable);
                    if next.execed {
                        assert!(before.fully_dropped());
                        assert!(before.inherits_nothing());
                        assert!(next.fully_dropped());
                        assert!(next.parent_death_signal);
                        assert!(!next.capabilities);
                        assert!(next.sets_cleared);
                        assert!(next.undumpable);
                        assert!(next.uid_is_box && next.gid_is_box);
                        // C6: the groups are the ones the start fixes.
                        assert_eq!(next.groups, groups_at_exec(starts_as));
                        kani::cover!(starts_as == StartsAs::BoxUser);
                        kani::cover!(starts_as == StartsAs::NamespaceRoot);
                    }
                    state = next;
                }
                Err(_) => {
                    // A refused step changes nothing.
                }
            }
            taken += 1;
        }
    }
}
