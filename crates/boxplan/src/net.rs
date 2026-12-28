//! The order a box's network is built in.
//!
//! A box is connected in one of the architecture's three ways: no network,
//! the host's, or an address of its own. For the last the launch builds a
//! tap inside the box's network namespace and hands its descriptor to the
//! daemon, which then holds the only way out of the box. The launch does
//! this before it has dropped anything and long before the box's program
//! exists. This module fixes the order once ([`net_plan`]) and carries a
//! small model of the kernel's rules ([`apply`]) that the order is checked
//! against, for every sequence of steps, not only the planned one.
//!
//! Whether the box's own interface carries IPv6 is a parameter of the plan
//! ([`Ipv6`]), not a constant: a box is planned with it or without it.

// Checked by Verus against this file as compiled; see `src/ids.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// [`NetState::as_planned`], as a specification: what the box's network must
/// be when the launch reports the stage.
pub open spec fn network_as_planned(state: NetState) -> bool {
    &&& state.own_namespace ==> state.loopback_up
    &&& state.wants_tap ==> {
        &&& state.tap_exists
        &&& state.address_set
        &&& state.tap_up
        &&& state.routed
        &&& state.handed_over
        &&& !state.own_copy_open
        &&& (state.wants_ipv6 || state.tap_born_without_ipv6)
    }
    &&& !state.wants_tap ==> !state.tap_exists
}

/// What N2 says of one state: a launch that has reported its network stage
/// has the network the plan asked for. [`apply`] keeps it; so every state
/// reached by any number of steps has it.
pub open spec fn report_only_when_as_planned(state: NetState) -> bool {
    state.reported ==> network_as_planned(state)
}

/// What N4 says of one state: a tap that exists is held by someone. A tap
/// lives only while a descriptor for it is open (axiom A22).
pub open spec fn tap_is_held(state: NetState) -> bool {
    state.tap_exists ==> (state.own_copy_open || state.handed_over)
}


/// The kernel's rules for one step, as far as the plan depends on them: the
/// violation the step would be in `state`, if it is one.
pub open spec fn step_refused(state: NetState, step: NetStep) -> Option<NetViolation> {
    if state.reported {
        Some(NetViolation::AfterReport(step))
    } else if !state.own_namespace && !(step is Report) {
        Some(NetViolation::NotOurNamespace(step))
    } else {
        match step {
            NetStep::Report => if !network_as_planned(state) {
                Some(NetViolation::ReportBeforeAsPlanned)
            } else {
                None
            },
            NetStep::CreateTap => if !state.wants_tap {
                Some(NetViolation::NoTapInThisMode)
            } else if state.tap_exists {
                Some(NetViolation::TapExists)
            } else {
                None
            },
            NetStep::SetAddress | NetStep::TapUp => if !state.tap_exists {
                Some(NetViolation::NeedsTap(step))
            } else {
                None
            },
            NetStep::AddDefaultRoute => if !state.tap_exists {
                Some(NetViolation::NeedsTap(step))
            } else if !state.tap_up || !state.address_set {
                Some(NetViolation::RouteBeforeLinkUp)
            } else {
                None
            },
            NetStep::HandOver => if !state.tap_exists || !state.own_copy_open {
                Some(NetViolation::NoDescriptor(step))
            } else {
                None
            },
            NetStep::CloseOwnCopy => if !state.own_copy_open {
                Some(NetViolation::NoDescriptor(step))
            } else if !state.handed_over {
                Some(NetViolation::CloseWouldDestroyTheTap)
            } else {
                None
            },
            NetStep::DisableIpv6ForNewDevices | NetStep::LoopbackUp => None,
        }
    }
}

/// The state a step leaves when it is not refused.
pub open spec fn state_after(state: NetState, step: NetStep) -> NetState {
    match step {
        NetStep::Report => NetState { reported: true, ..state },
        NetStep::DisableIpv6ForNewDevices => NetState { ipv6_off_for_new_devices: true, ..state },
        NetStep::CreateTap => NetState {
            tap_exists: true,
            tap_born_without_ipv6: state.ipv6_off_for_new_devices,
            own_copy_open: true,
            ..state
        },
        NetStep::SetAddress => NetState { address_set: true, ..state },
        NetStep::LoopbackUp => NetState { loopback_up: true, ..state },
        NetStep::TapUp => NetState { tap_up: true, ..state },
        NetStep::AddDefaultRoute => NetState { routed: true, ..state },
        NetStep::HandOver => NetState { handed_over: true, ..state },
        NetStep::CloseOwnCopy => NetState { own_copy_open: false, ..state },
    }
}

/// What [`apply`] returns: the step refused as the rules say, or the state
/// it leaves.
pub open spec fn step_result(state: NetState, step: NetStep) -> Result<NetState, NetViolation> {
    match step_refused(state, step) {
        Some(violation) => Err(violation),
        None => Ok(state_after(state, step)),
    }
}

/// N2 to N4 and A23 of one step, as the rules give it.
pub proof fn lemma_one_step(state: NetState, step: NetStep)
    ensures
        match step_result(state, step) {
            Ok(next) => {
                // N2, one step.
                &&& report_only_when_as_planned(next)
                // N3.
                &&& (!state.own_namespace ==> step is Report
                        && next == NetState { reported: true, ..state })
                // N4.
                &&& (tap_is_held(state) ==> tap_is_held(next))
                &&& (state.tap_exists ==> next.tap_exists
                        && next.tap_born_without_ipv6 == state.tap_born_without_ipv6)
                // N2: what the plan asked for is not a step's to change.
                &&& next.own_namespace == state.own_namespace
                &&& next.wants_tap == state.wants_tap
                &&& next.wants_ipv6 == state.wants_ipv6
            },
            Err(_) => true,
        },
        // Nothing is accepted after the report.
        state.reported ==> step_result(state, step) is Err,
        // A23, as the kernel asks it: a route is added only through a device
        // that is up and has its address.
        step is AddDefaultRoute && step_result(state, step) is Ok ==> state.tap_up
            && state.address_set,
{
}


/// What [`run`] returns: the steps taken in order from `state`, up to the
/// first that is refused.
pub open spec fn run_result(state: NetState, steps: Seq<NetStep>) -> Result<NetState, NetViolation>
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


/// The state a launch is in when the network stage begins.
pub open spec fn initial_state(mode: Mode, ipv6: Ipv6) -> NetState {
    NetState {
        own_namespace: !(mode is HostIp),
        wants_tap: mode is OwnIp,
        wants_ipv6: ipv6 is On,
        ipv6_off_for_new_devices: false,
        loopback_up: false,
        tap_exists: false,
        tap_born_without_ipv6: false,
        address_set: false,
        tap_up: false,
        routed: false,
        handed_over: false,
        own_copy_open: false,
        reported: false,
    }
}

/// The steps that build the network of a box connected by `mode`, in order.
pub open spec fn planned_network(mode: Mode, ipv6: Ipv6) -> Seq<NetStep> {
    match (mode, ipv6) {
        (Mode::HostIp, _) => Seq::empty().push(NetStep::Report),
        (Mode::None, _) => Seq::empty().push(NetStep::LoopbackUp).push(NetStep::Report),
        (Mode::OwnIp, Ipv6::Off) => Seq::empty()
            .push(NetStep::DisableIpv6ForNewDevices)
            .push(NetStep::CreateTap)
            .push(NetStep::SetAddress)
            .push(NetStep::LoopbackUp)
            .push(NetStep::TapUp)
            .push(NetStep::AddDefaultRoute)
            .push(NetStep::HandOver)
            .push(NetStep::CloseOwnCopy)
            .push(NetStep::Report)
        ,
        (Mode::OwnIp, Ipv6::On) => Seq::empty()
            .push(NetStep::CreateTap)
            .push(NetStep::SetAddress)
            .push(NetStep::LoopbackUp)
            .push(NetStep::TapUp)
            .push(NetStep::AddDefaultRoute)
            .push(NetStep::HandOver)
            .push(NetStep::CloseOwnCopy)
            .push(NetStep::Report)
        ,
    }
}

/// N1: run from the initial state, every step of the plan is accepted and
/// the run ends reported. Nothing is accepted after the report, so the
/// report is the last step.
pub proof fn lemma_the_planned_network_is_reported(mode: Mode, ipv6: Ipv6)
    ensures
        run_result(initial_state(mode, ipv6), planned_network(mode, ipv6)) is Ok,
        run_result(initial_state(mode, ipv6), planned_network(mode, ipv6))->Ok_0.reported,
{
    match (mode, ipv6) {
        (Mode::None, Ipv6::Off) => {
            assert(run_result(
                initial_state(Mode::None, Ipv6::Off),
                planned_network(Mode::None, Ipv6::Off),
            ) is Ok && run_result(
                initial_state(Mode::None, Ipv6::Off),
                planned_network(Mode::None, Ipv6::Off),
            )->Ok_0.reported) by (compute);
        },
        (Mode::None, Ipv6::On) => {
            assert(run_result(
                initial_state(Mode::None, Ipv6::On),
                planned_network(Mode::None, Ipv6::On),
            ) is Ok && run_result(
                initial_state(Mode::None, Ipv6::On),
                planned_network(Mode::None, Ipv6::On),
            )->Ok_0.reported) by (compute);
        },
        (Mode::HostIp, Ipv6::Off) => {
            assert(run_result(
                initial_state(Mode::HostIp, Ipv6::Off),
                planned_network(Mode::HostIp, Ipv6::Off),
            ) is Ok && run_result(
                initial_state(Mode::HostIp, Ipv6::Off),
                planned_network(Mode::HostIp, Ipv6::Off),
            )->Ok_0.reported) by (compute);
        },
        (Mode::HostIp, Ipv6::On) => {
            assert(run_result(
                initial_state(Mode::HostIp, Ipv6::On),
                planned_network(Mode::HostIp, Ipv6::On),
            ) is Ok && run_result(
                initial_state(Mode::HostIp, Ipv6::On),
                planned_network(Mode::HostIp, Ipv6::On),
            )->Ok_0.reported) by (compute);
        },
        (Mode::OwnIp, Ipv6::Off) => {
            assert(run_result(
                initial_state(Mode::OwnIp, Ipv6::Off),
                planned_network(Mode::OwnIp, Ipv6::Off),
            ) is Ok && run_result(
                initial_state(Mode::OwnIp, Ipv6::Off),
                planned_network(Mode::OwnIp, Ipv6::Off),
            )->Ok_0.reported) by (compute);
        },
        (Mode::OwnIp, Ipv6::On) => {
            assert(run_result(
                initial_state(Mode::OwnIp, Ipv6::On),
                planned_network(Mode::OwnIp, Ipv6::On),
            ) is Ok && run_result(
                initial_state(Mode::OwnIp, Ipv6::On),
                planned_network(Mode::OwnIp, Ipv6::On),
            )->Ok_0.reported) by (compute);
        },
    }
}

} // verus!

/// How a box is connected. The names are the architecture's. The variants
/// match those of `boxtypes::NetworkMode` (`NoNet`, `HostNet`, `OwnIp`),
/// which `crates/boxtypes/src/network.rs` defines. This crate has no
/// dependencies, so it does not name that type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Mode {
    /// `none`: a network namespace of its own, holding loopback and nothing
    /// else.
    None,
    /// `host_ip`: the host's network namespace. The launch builds nothing and
    /// touches nothing.
    HostIp,
    /// `own_ip`: a network namespace of its own with one interface, a tap
    /// whose other end the daemon holds.
    OwnIp,
}

/// Whether the box's own interface carries IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Ipv6 {
    /// The interface has no IPv6 address and sends no IPv6 frame.
    Off,
    /// The interface is left as the kernel makes it.
    On,
}

/// One step of building a box's network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum NetStep {
    /// Turn IPv6 off for devices not yet made: one write, to the namespace's
    /// `default` setting. Devices that exist keep what they have, loopback's
    /// `::1` included.
    DisableIpv6ForNewDevices,
    /// Make the tap. It is born down and sends nothing.
    CreateTap,
    /// Set the tap's address and netmask.
    SetAddress,
    /// Bring loopback up.
    LoopbackUp,
    /// Bring the tap up.
    TapUp,
    /// Add the default route through the tap.
    AddDefaultRoute,
    /// Send the tap's descriptor to the daemon.
    HandOver,
    /// Close the launch's own descriptor for the tap.
    CloseOwnCopy,
    /// Report the network stage as done.
    Report,
}

impl NetStep {
    /// Every step, for a harness that ranges over them.
    pub const ALL: [NetStep; 9] = [
        NetStep::DisableIpv6ForNewDevices,
        NetStep::CreateTap,
        NetStep::SetAddress,
        NetStep::LoopbackUp,
        NetStep::TapUp,
        NetStep::AddDefaultRoute,
        NetStep::HandOver,
        NetStep::CloseOwnCopy,
        NetStep::Report,
    ];
}

/// The steps that build the network of a box connected by `mode`, in order.
///
/// THEOREM N1: run from [`NetState::initial`] for the same `mode`
/// and `ipv6`, every step is accepted by [`apply`] and the last is the
/// report.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // The plan is the one the specification gives, of which N1 is
        // proved (`lemma_the_planned_network_is_reported`).
        result@ == planned_network(mode, ipv6),
))]
pub fn net_plan(mode: Mode, ipv6: Ipv6) -> &'static [NetStep] {
    match (mode, ipv6) {
        (Mode::HostIp, _) => &[NetStep::Report],
        (Mode::None, _) => &[NetStep::LoopbackUp, NetStep::Report],
        (Mode::OwnIp, Ipv6::Off) => &[
            NetStep::DisableIpv6ForNewDevices,
            NetStep::CreateTap,
            NetStep::SetAddress,
            NetStep::LoopbackUp,
            NetStep::TapUp,
            NetStep::AddDefaultRoute,
            NetStep::HandOver,
            NetStep::CloseOwnCopy,
            NetStep::Report,
        ],
        (Mode::OwnIp, Ipv6::On) => &[
            NetStep::CreateTap,
            NetStep::SetAddress,
            NetStep::LoopbackUp,
            NetStep::TapUp,
            NetStep::AddDefaultRoute,
            NetStep::HandOver,
            NetStep::CloseOwnCopy,
            NetStep::Report,
        ],
    }
}

/// What the model tracks about a box's network while the launch builds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct NetState {
    /// The box has a network namespace of its own: every mode but `host_ip`.
    pub own_namespace: bool,
    /// The box is to have an interface of its own: `own_ip`.
    pub wants_tap: bool,
    /// That interface is to carry IPv6.
    pub wants_ipv6: bool,
    /// IPv6 is off for devices made from now on.
    pub ipv6_off_for_new_devices: bool,
    /// Loopback is up.
    pub loopback_up: bool,
    /// The tap exists.
    pub tap_exists: bool,
    /// The tap was made while IPv6 was off for new devices.
    pub tap_born_without_ipv6: bool,
    /// The tap has its address.
    pub address_set: bool,
    /// The tap is up.
    pub tap_up: bool,
    /// The default route goes through the tap.
    pub routed: bool,
    /// The daemon holds a descriptor for the tap.
    pub handed_over: bool,
    /// The launch holds a descriptor for the tap.
    pub own_copy_open: bool,
    /// The launch has reported the stage.
    pub reported: bool,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl NetState {
    /// The state a launch is in when the network stage begins: its namespace
    /// is new and holds a loopback device that is down, or it is the host's.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == initial_state(mode, ipv6),
            !result.reported,
            !result.tap_exists,
            result.wants_tap ==> result.own_namespace,
    ))]
    pub fn initial(mode: Mode, ipv6: Ipv6) -> Self {
        let (own_namespace, wants_tap) = match mode {
            Mode::None => (true, false),
            Mode::HostIp => (false, false),
            Mode::OwnIp => (true, true),
        };
        let wants_ipv6 = match ipv6 {
            Ipv6::Off => false,
            Ipv6::On => true,
        };
        Self {
            own_namespace,
            wants_tap,
            wants_ipv6,
            ipv6_off_for_new_devices: false,
            loopback_up: false,
            tap_exists: false,
            tap_born_without_ipv6: false,
            address_set: false,
            tap_up: false,
            routed: false,
            handed_over: false,
            own_copy_open: false,
            reported: false,
        }
    }

    /// Whether the network is what the plan asked for, so that the stage may
    /// be reported: loopback up in a namespace of the box's own; for a box
    /// with an interface, the tap made, addressed, up and routed, its
    /// descriptor with the daemon and with nobody else, and no IPv6 on it
    /// unless the plan said so; for any other box, no tap at all.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == network_as_planned(self),
    ))]
    pub fn as_planned(self) -> bool {
        let loopback = !self.own_namespace || self.loopback_up;
        let tap = if self.wants_tap {
            self.tap_exists
                && self.address_set
                && self.tap_up
                && self.routed
                && self.handed_over
                && !self.own_copy_open
                && (self.wants_ipv6 || self.tap_born_without_ipv6)
        } else {
            !self.tap_exists
        };
        loopback && tap
    }
}

/// Why the model refuses a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum NetViolation {
    /// The box shares the host's network namespace, where the launch has no
    /// say and must have none.
    NotOurNamespace(NetStep),
    /// A tap in a mode that has none.
    NoTapInThisMode,
    /// A second tap.
    TapExists,
    /// The step needs the tap.
    NeedsTap(NetStep),
    /// A route through a device that is down or has no address.
    RouteBeforeLinkUp,
    /// Nothing to hand over, or nothing of the launch's own to close.
    NoDescriptor(NetStep),
    /// The launch would close the only descriptor for the tap, which
    /// destroys it.
    CloseWouldDestroyTheTap,
    /// A report of a network that is not what the plan asked for.
    ReportBeforeAsPlanned,
    /// A step after the report.
    AfterReport(NetStep),
}

/// The kernel's rules for one step, as far as the plan depends on them.
///
/// * In the host's network namespace the launch may do nothing: it holds no
///   capability there.
/// * The `default` IPv6 setting applies to devices made after the write and
///   to no other (axiom A21). So a tap carries no IPv6 only if the write
///   came first.
/// * A tap lives while a descriptor for it is open, whoever holds it (A22).
/// * A route needs its device up and addressed (A23).
///
/// THEOREM N2: for every state reachable from an initial state by
/// any sequence of steps, `reported` implies the network is as planned. No
/// ordering of steps reports a network early, and none reports a tap that
/// carries IPv6 when the plan said it must not. Of a box that is to have
/// IPv6 the theorem says nothing about IPv6.
///
/// THEOREM N3: in the host's network namespace no step but the
/// report is accepted, and the report changes nothing else.
///
/// THEOREM N4: a tap that exists is held: no accepted step
/// leaves it without a descriptor. And how a tap was born never changes.
///
/// # Errors
///
/// Returns the [`NetViolation`] the step would be.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // The step is refused exactly as the kernel's rules say, for the
        // reason they give, and an accepted one leaves exactly their state.
        result == step_result(state, step),
))]
pub fn apply(state: NetState, step: NetStep) -> Result<NetState, NetViolation> {
    if state.reported {
        return Err(NetViolation::AfterReport(step));
    }
    if !state.own_namespace && !matches!(step, NetStep::Report) {
        return Err(NetViolation::NotOurNamespace(step));
    }
    let next = match step {
        NetStep::Report => {
            if !state.as_planned() {
                return Err(NetViolation::ReportBeforeAsPlanned);
            }
            NetState {
                reported: true,
                ..state
            }
        }
        NetStep::DisableIpv6ForNewDevices => NetState {
            ipv6_off_for_new_devices: true,
            ..state
        },
        NetStep::CreateTap => {
            if !state.wants_tap {
                return Err(NetViolation::NoTapInThisMode);
            }
            if state.tap_exists {
                return Err(NetViolation::TapExists);
            }
            NetState {
                tap_exists: true,
                tap_born_without_ipv6: state.ipv6_off_for_new_devices,
                own_copy_open: true,
                ..state
            }
        }
        NetStep::SetAddress => {
            if !state.tap_exists {
                return Err(NetViolation::NeedsTap(step));
            }
            NetState {
                address_set: true,
                ..state
            }
        }
        NetStep::LoopbackUp => NetState {
            loopback_up: true,
            ..state
        },
        NetStep::TapUp => {
            if !state.tap_exists {
                return Err(NetViolation::NeedsTap(step));
            }
            NetState {
                tap_up: true,
                ..state
            }
        }
        NetStep::AddDefaultRoute => {
            if !state.tap_exists {
                return Err(NetViolation::NeedsTap(step));
            }
            if !state.tap_up || !state.address_set {
                return Err(NetViolation::RouteBeforeLinkUp);
            }
            NetState {
                routed: true,
                ..state
            }
        }
        NetStep::HandOver => {
            if !state.tap_exists || !state.own_copy_open {
                return Err(NetViolation::NoDescriptor(step));
            }
            NetState {
                handed_over: true,
                ..state
            }
        }
        NetStep::CloseOwnCopy => {
            if !state.own_copy_open {
                return Err(NetViolation::NoDescriptor(step));
            }
            if !state.handed_over {
                return Err(NetViolation::CloseWouldDestroyTheTap);
            }
            NetState {
                own_copy_open: false,
                ..state
            }
        }
    };
    Ok(next)
}

/// Runs `steps` from `state`, stopping at the first violation.
///
/// # Errors
///
/// Returns the first [`NetViolation`].
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    requires
        report_only_when_as_planned(state),
        tap_is_held(state),
    ensures
        // Every step is taken, in order, until one is refused.
        result == run_result(state, steps@),
        // N2 and N4 for runs of any length: whatever the steps, a network
        // that was reported is as planned, and a tap that exists is held.
        match result {
            Ok(end) => report_only_when_as_planned(end) && tap_is_held(end)
                && end.own_namespace == state.own_namespace
                && end.wants_tap == state.wants_tap
                && end.wants_ipv6 == state.wants_ipv6,
            Err(_) => true,
        },
))]
pub fn run(state: NetState, steps: &[NetStep]) -> Result<NetState, NetViolation> {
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
            report_only_when_as_planned(current),
            tap_is_held(current),
            current.own_namespace == state.own_namespace,
            current.wants_tap == state.wants_tap,
            current.wants_ipv6 == state.wants_ipv6,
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
    use super::{Ipv6, Mode, NetState, NetStep, NetViolation, apply, net_plan, run};

    const MODES: [Mode; 3] = [Mode::None, Mode::HostIp, Mode::OwnIp];
    const IPV6: [Ipv6; 2] = [Ipv6::Off, Ipv6::On];

    #[test]
    fn every_planned_order_is_accepted_and_ends_in_the_report() {
        for mode in MODES {
            for ipv6 in IPV6 {
                let end = run(NetState::initial(mode, ipv6), net_plan(mode, ipv6));
                let end =
                    end.unwrap_or_else(|violation| panic!("{mode:?} {ipv6:?}: {violation:?}"));
                assert!(end.reported && end.as_planned(), "{mode:?} {ipv6:?}");
                assert_eq!(net_plan(mode, ipv6).last(), Some(&NetStep::Report));
            }
        }
    }

    #[test]
    fn a_tap_without_ipv6_is_one_made_after_the_switch() {
        // The same steps with the switch moved after the tap: every step is
        // accepted by the kernel, and the report is refused.
        let late = [
            NetStep::CreateTap,
            NetStep::DisableIpv6ForNewDevices,
            NetStep::SetAddress,
            NetStep::LoopbackUp,
            NetStep::TapUp,
            NetStep::AddDefaultRoute,
            NetStep::HandOver,
            NetStep::CloseOwnCopy,
        ];
        let built = run(NetState::initial(Mode::OwnIp, Ipv6::Off), &late).unwrap();
        assert!(built.ipv6_off_for_new_devices && !built.tap_born_without_ipv6);
        assert_eq!(
            apply(built, NetStep::Report),
            Err(NetViolation::ReportBeforeAsPlanned)
        );
        // Where the plan allows IPv6 the same network is as planned.
        let built = run(NetState::initial(Mode::OwnIp, Ipv6::On), &late).unwrap();
        assert!(apply(built, NetStep::Report).is_ok());
    }

    #[test]
    fn the_launch_does_nothing_in_the_hosts_namespace() {
        let host = NetState::initial(Mode::HostIp, Ipv6::Off);
        for step in NetStep::ALL {
            match apply(host, step) {
                Ok(next) => {
                    assert_eq!(step, NetStep::Report);
                    assert_eq!(
                        next,
                        NetState {
                            reported: true,
                            ..host
                        }
                    );
                }
                Err(violation) => assert_eq!(violation, NetViolation::NotOurNamespace(step)),
            }
        }
    }

    #[test]
    fn the_launch_keeps_its_descriptor_until_the_daemon_has_one() {
        let made = apply(NetState::initial(Mode::OwnIp, Ipv6::On), NetStep::CreateTap).unwrap();
        assert_eq!(
            apply(made, NetStep::CloseOwnCopy),
            Err(NetViolation::CloseWouldDestroyTheTap)
        );
        let handed = apply(made, NetStep::HandOver).unwrap();
        let closed = apply(handed, NetStep::CloseOwnCopy).unwrap();
        assert!(closed.tap_exists && closed.handed_over && !closed.own_copy_open);
        assert_eq!(
            apply(closed, NetStep::HandOver),
            Err(NetViolation::NoDescriptor(NetStep::HandOver))
        );
    }

    #[test]
    fn what_the_kernel_would_refuse_is_refused() {
        let empty = NetState::initial(Mode::OwnIp, Ipv6::On);
        assert_eq!(
            apply(empty, NetStep::SetAddress),
            Err(NetViolation::NeedsTap(NetStep::SetAddress))
        );
        assert_eq!(
            apply(empty, NetStep::TapUp),
            Err(NetViolation::NeedsTap(NetStep::TapUp))
        );
        let made = apply(empty, NetStep::CreateTap).unwrap();
        assert_eq!(
            apply(made, NetStep::CreateTap),
            Err(NetViolation::TapExists)
        );
        assert_eq!(
            apply(made, NetStep::AddDefaultRoute),
            Err(NetViolation::RouteBeforeLinkUp)
        );
        // A23: the route needs the device up and addressed, both. One of
        // the two is not enough, whichever it is.
        let up_only = apply(made, NetStep::TapUp).unwrap();
        assert_eq!(
            apply(up_only, NetStep::AddDefaultRoute),
            Err(NetViolation::RouteBeforeLinkUp)
        );
        let addressed_only = apply(made, NetStep::SetAddress).unwrap();
        assert_eq!(
            apply(addressed_only, NetStep::AddDefaultRoute),
            Err(NetViolation::RouteBeforeLinkUp)
        );
        let both = apply(up_only, NetStep::SetAddress).unwrap();
        assert!(apply(both, NetStep::AddDefaultRoute).unwrap().routed);
        let none = NetState::initial(Mode::None, Ipv6::Off);
        assert_eq!(
            apply(none, NetStep::CreateTap),
            Err(NetViolation::NoTapInThisMode)
        );
        assert_eq!(
            apply(none, NetStep::Report),
            Err(NetViolation::ReportBeforeAsPlanned)
        );
    }

    #[test]
    fn nothing_is_accepted_after_the_report() {
        let done = run(
            NetState::initial(Mode::None, Ipv6::Off),
            net_plan(Mode::None, Ipv6::Off),
        )
        .unwrap();
        for step in NetStep::ALL {
            assert_eq!(apply(done, step), Err(NetViolation::AfterReport(step)));
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{Ipv6, Mode, NetState, NetStep, apply, net_plan, run};

    fn any_mode() -> Mode {
        if kani::any() {
            Mode::None
        } else if kani::any() {
            Mode::HostIp
        } else {
            Mode::OwnIp
        }
    }

    fn any_ipv6() -> Ipv6 {
        if kani::any() { Ipv6::Off } else { Ipv6::On }
    }

    fn any_step() -> NetStep {
        let index: usize = kani::any();
        kani::assume(index < NetStep::ALL.len());
        NetStep::ALL[index]
    }

    /// N1: every planned order is accepted step by step and ends in the
    /// report, with the network as planned.
    #[kani::proof]
    #[kani::unwind(11)]
    fn every_planned_order_reaches_the_report() {
        let mode = any_mode();
        let ipv6 = any_ipv6();
        let end = run(NetState::initial(mode, ipv6), net_plan(mode, ipv6));
        assert!(end.is_ok());
        if let Ok(state) = end {
            assert!(state.reported);
            assert!(state.as_planned());
            kani::cover!(
                state.wants_tap && !state.wants_ipv6,
                "the longest planned order ends in the report"
            );
            kani::cover!(
                !state.own_namespace,
                "the shortest planned order ends in the report"
            );
        }
    }

    /// N2 and N4: whatever twelve steps are run, in whatever order, a
    /// reported network is as planned and an existing tap is held. Twelve is
    /// more than the nine distinct steps.
    #[kani::proof]
    #[kani::unwind(13)]
    fn no_order_of_steps_reports_a_network_that_is_not_as_planned() {
        let mut state = NetState::initial(any_mode(), any_ipv6());
        let mut taken = 0;
        while taken < 12 {
            if let Ok(next) = apply(state, any_step()) {
                state = next;
            }
            assert!(!state.reported || state.as_planned());
            assert!(!state.tap_exists || state.own_copy_open || state.handed_over);
            taken += 1;
            kani::cover!(
                state.reported && state.wants_tap && !state.wants_ipv6,
                "the report of the longest planned order is inside the walk"
            );
            kani::cover!(
                state.tap_exists && state.handed_over && !state.own_copy_open,
                "a tap held by the daemon alone is inside the walk"
            );
        }
    }
}
