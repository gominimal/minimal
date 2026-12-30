//! The eight switches of a design, and the instances the table names.

use boxplan::creds::{DropStep, StartsAs};

/// The broken variants of the design, one defect each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Mut {
    None = 0,
    Gate,
    Maps,
    Filter,
    Started,
    SilentStage,
    NoLook,
    KeepsStatus,
    LeaksLifeline,
    GateBeforeAttach,
    MountsBeforeBinds,
    GateBeforeTerminal,
    GateBeforeRelease,
    GroupsKept,
    SelfMappedClears,
    DescriptorsKept,
}

/// One instance: the design switches and the mutant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Design {
    pub supervised: bool,
    pub rearm: bool,
    pub lifeline: bool,
    /// SELFMAPPED, as the kernel's type: `BoxUser` for a self-mapped box.
    pub starts_as: StartsAs,
    pub place: u8,
    pub mutant: Mut,
    pub owes: u8,
    pub hold: bool,
}

impl Design {
    /// Whether the launch takes `step` of the kernel's plan. Leaving one out is
    /// how a design without the re-arm, and `Filter`, `GroupsKept` and
    /// `DescriptorsKept`, are written: the plan changes, the kernel does
    /// not.
    #[must_use]
    pub fn keeps(&self, step: DropStep) -> bool {
        match step {
            DropStep::ArmParentDeathSignal => self.rearm,
            DropStep::InstallSeccomp => self.mutant != Mut::Filter,
            DropStep::ClearGroups => self.mutant != Mut::GroupsKept,
            DropStep::MarkDescriptors => self.mutant != Mut::DescriptorsKept,
            _ => true,
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "one argument per switch, in the order of `Design`'s fields"
)]
const fn d(
    s: bool,
    r: bool,
    l: bool,
    sm: bool,
    place: u8,
    mutant: Mut,
    owes: u8,
    hold: bool,
) -> Design {
    let starts_as = if sm {
        StartsAs::BoxUser
    } else {
        StartsAs::NamespaceRoot
    };
    Design {
        supervised: s,
        rearm: r,
        lifeline: l,
        starts_as,
        place,
        mutant,
        owes,
        hold,
    }
}
const T: bool = true;
const F: bool = false;
use Mut as M;

/// The instances, by the names `model/expected.tsv` gives them.
pub const INSTANCES: [(&str, Design); 30] = [
    ("launchOutside", d(T, T, T, F, 1, M::None, 0, F)),
    ("launchOutsideAutokill", d(T, T, T, F, 2, M::None, 0, F)),
    ("launchOutsideNoRearm", d(T, F, T, F, 1, M::None, 0, F)),
    ("launchSupervised", d(T, T, T, F, 0, M::None, 0, F)),
    ("launchSupervisedNoRearm", d(T, F, T, F, 0, M::None, 0, F)),
    ("launchSupervisedSignal", d(T, T, F, F, 0, M::None, 0, F)),
    (
        "launchSupervisedSignalNoRearm",
        d(T, F, F, F, 0, M::None, 0, F),
    ),
    ("launchRearm", d(F, T, F, F, 0, M::None, 0, F)),
    ("launchNaive", d(F, F, F, F, 0, M::None, 0, F)),
    ("launchRearmLifeline", d(F, T, T, F, 0, M::None, 0, F)),
    ("launchNaiveLifeline", d(F, F, T, F, 0, M::None, 0, F)),
    ("launchMutNoLook", d(T, T, T, F, 1, M::NoLook, 0, F)),
    ("launchMutGate", d(T, T, T, F, 1, M::Gate, 0, F)),
    ("launchMutMaps", d(T, T, T, F, 1, M::Maps, 0, F)),
    ("launchMutFilter", d(T, T, T, F, 1, M::Filter, 0, F)),
    ("launchMutStarted", d(T, T, T, F, 1, M::Started, 0, F)),
    (
        "launchMutKeepsStatus",
        d(T, T, T, F, 1, M::KeepsStatus, 0, F),
    ),
    (
        "launchMutLeaksLifeline",
        d(T, T, T, F, 1, M::LeaksLifeline, 0, F),
    ),
    (
        "launchMutSilentStage",
        d(T, T, T, F, 1, M::SilentStage, 0, F),
    ),
    ("launchOutsideOwes", d(T, T, T, F, 1, M::None, 1, F)),
    (
        "launchMutGateBeforeAttach",
        d(T, T, T, F, 1, M::GateBeforeAttach, 1, F),
    ),
    (
        "launchMutMountsBeforeBinds",
        d(T, T, T, F, 1, M::MountsBeforeBinds, 1, F),
    ),
    ("launchOutsideTerminal", d(T, T, T, F, 1, M::None, 2, F)),
    (
        "launchMutGateBeforeTerminal",
        d(T, T, T, F, 1, M::GateBeforeTerminal, 2, F),
    ),
    ("launchOutsideHeld", d(T, T, T, F, 1, M::None, 2, T)),
    (
        "launchMutGateBeforeRelease",
        d(T, T, T, F, 1, M::GateBeforeRelease, 2, T),
    ),
    ("launchOutsideSelfMapped", d(T, T, T, T, 1, M::None, 0, F)),
    ("launchMutGroupsKept", d(T, T, T, F, 1, M::GroupsKept, 0, F)),
    (
        "launchMutSelfMappedClears",
        d(T, T, T, T, 1, M::SelfMappedClears, 0, F),
    ),
    (
        "launchMutDescriptorsKept",
        d(T, T, T, F, 1, M::DescriptorsKept, 0, F),
    ),
];

/// The instance of that name. A `const fn`, so a proof can name its
/// instance in a constant and pay nothing for the lookup.
#[must_use]
pub const fn instance(name: &str) -> Option<Design> {
    let name = name.as_bytes();
    let mut i = 0;
    while i < INSTANCES.len() {
        let n = INSTANCES[i].0.as_bytes();
        if n.len() == name.len() {
            let mut k = 0;
            while k < n.len() && n[k] == name[k] {
                k += 1;
            }
            if k == n.len() {
                return Some(INSTANCES[i].1);
            }
        }
        i += 1;
    }
    None
}
