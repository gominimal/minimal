//! Kani over the same `step` the explorer searches: an inductive
//! strengthening for runs of any length.

use crate::design::{Design, INSTANCES, Mut, instance};
use crate::launch::{Act, CAP, ERRNO, Keyed, S, init, step};
use crate::props;
use boxplan::creds::{CredState, Groups, StartsAs};
use boxplan::status::{Launch, Stage};

fn outside(starts_as: StartsAs, rearm: bool, mutant: Mut) -> Design {
    Design {
        supervised: true,
        rearm,
        lifeline: true,
        starts_as,
        place: 1,
        mutant,
        owes: 0,
        hold: false,
    }
}

/// The inductive proof's negative controls, one per broken design: the
/// strengthening must not give the drop to the design that breaks it.
macro_rules! inductive_controls {
    ($($name:ident: $design:expr;)*) => {$(
        #[kani::proof]
        #[kani::unwind(18)]
        #[kani::should_panic]
        fn $name() {
            let d = $design;
            let s = any_state();
            kani::assume(props::strengthening(&d, &s));
            assert!(props::the_drop(&d, &s), "the property");
        }
    )*};
}

inductive_controls! {
    no_rearm_is_caught: outside(StartsAs::NamespaceRoot, false, Mut::None);
    filter_is_caught: outside(StartsAs::NamespaceRoot, true, Mut::Filter);
    groups_kept_is_caught: outside(StartsAs::NamespaceRoot, true, Mut::GroupsKept);
    self_mapped_clears_is_caught: outside(StartsAs::BoxUser, true, Mut::SelfMappedClears);
    descriptors_kept_is_caught: outside(StartsAs::NamespaceRoot, true, Mut::DescriptorsKept);
}

fn any_stage() -> Stage {
    let t: u8 = kani::any();
    let s = Stage::from_tag(t);
    kani::assume(s.is_some());
    s.unwrap_or(Stage::Cloned)
}

/// Any reading at all. The kernel's types derive nothing a verifier need not
/// ingest, so the two generators of them are written here, and
/// `the_generator_makes_every_variant` holds them to the types.
impl kani::Arbitrary for Keyed<Launch> {
    fn any() -> Self {
        Keyed(match kani::any::<u8>() {
            0 => Launch::Expecting(any_stage()),
            1 => Launch::Ready,
            2 => Launch::Started,
            3 => Launch::Failed {
                stage: any_stage(),
                errno: kani::any(),
            },
            4 => Launch::Broken { expecting: None },
            _ => Launch::Broken {
                expecting: Some(any_stage()),
            },
        })
    }
}

/// Any credentials at all.
impl kani::Arbitrary for Keyed<CredState> {
    fn any() -> Self {
        let groups = match kani::any::<u8>() {
            0 => Groups::Inherited,
            1 => Groups::Cleared,
            _ => Groups::DaemonsHeld,
        };
        Keyed(CredState {
            uid_is_box: kani::any(),
            gid_is_box: kani::any(),
            groups,
            capabilities: kani::any(),
            permitted: kani::any(),
            keep_capabilities: kani::any(),
            sets_cleared: kani::any(),
            bounding_dropped: kani::any(),
            no_new_privs: kani::any(),
            undumpable: kani::any(),
            parent_death_signal: kani::any(),
            seccomp: kani::any(),
            limits_set: kani::any(),
            umask_set: kani::any(),
            signals_reset: kani::any(),
            own_session: kani::any(),
            own_keyring: kani::any(),
            in_working_directory: kani::any(),
            descriptors_marked: kani::any(),
            execed: kani::any(),
            under_init: kani::any(),
        })
    }
}

/// The states the inductive proofs range over: every value of `S` that
/// `generated` admits, and nothing else is assumed of it here.
pub(crate) fn any_state() -> S {
    let s: S = kani::any();
    kani::assume(generated(&s));
    s
}

/// What `any_state` keeps of all the values of `S`: a `Broken` reading
/// carries no stage, and the pipe has at most `CAP` records, each with
/// errno 0 or `ERRNO`, and is zero past its length. A proof by induction
/// over `any_state` covers every reachable state only if the start is such
/// a state and every step it checks ends in one, which the start and step
/// harnesses assert.
pub(crate) fn generated(s: &S) -> bool {
    let len = usize::from(s.pipe.len);
    let mut pipe = len <= CAP;
    for i in 0..CAP {
        let (tag, errno) = s.pipe.recs[i];
        pipe = pipe
            && if i < len {
                errno == 0 || errno == ERRNO
            } else {
                (tag, errno) == (0, 0)
            };
    }
    pipe && !matches!(s.reading.0, Launch::Broken { expecting: Some(_) })
}

fn cover_stage(s: Stage) {
    match s {
        Stage::Cloned => kani::cover!(true, "a stage: Cloned"),
        Stage::Mapped => kani::cover!(true, "a stage: Mapped"),
        Stage::NetworkReady => kani::cover!(true, "a stage: NetworkReady"),
        Stage::Mounted => kani::cover!(true, "a stage: Mounted"),
        Stage::Pivoted => kani::cover!(true, "a stage: Pivoted"),
        Stage::GateOpen => kani::cover!(true, "a stage: GateOpen"),
        Stage::Dropped => kani::cover!(true, "a stage: Dropped"),
        Stage::Exec => kani::cover!(true, "a stage: Exec"),
    }
}

/// The two generators written by hand make every variant of the kernel's
/// enums: each match here is exhaustive, so a variant added to the kernel
/// breaks this build, and each arm is a cover the generator must reach.
#[kani::proof]
fn the_generator_makes_every_variant() {
    match kani::any::<Keyed<CredState>>().0.groups {
        Groups::Inherited => kani::cover!(true, "groups: Inherited"),
        Groups::Cleared => kani::cover!(true, "groups: Cleared"),
        Groups::DaemonsHeld => kani::cover!(true, "groups: DaemonsHeld"),
    }
    match kani::any::<Keyed<Launch>>().0 {
        Launch::Expecting(s) => cover_stage(s),
        Launch::Ready => kani::cover!(true, "a reading: Ready"),
        Launch::Started => kani::cover!(true, "a reading: Started"),
        Launch::Failed { errno, .. } => {
            kani::cover!(errno == 0, "a reading: Failed, errno zero");
            kani::cover!(errno != 0, "a reading: Failed, errno not zero");
        }
        Launch::Broken { expecting: None } => kani::cover!(true, "a reading: Broken, no stage"),
        Launch::Broken { expecting: Some(_) } => kani::cover!(true, "a reading: Broken, a stage"),
    }
}

const RANGE: Design = named("launchOutside");
const SELF_MAPPED: Design = named("launchOutsideSelfMapped");
const AUTOKILL: Design = named("launchOutsideAutokill");

pub(crate) const fn named(name: &str) -> Design {
    match instance(name) {
        Some(d) => d,
        None => panic!("the instance"),
    }
}

/// The shortest run to the exec.
const A_GOOD_LAUNCH: [Act; 18] = [
    Act::ChildReports,
    Act::DaemonReads,
    Act::DaemonWritesMaps,
    Act::ChildReports,
    Act::ChildReports,
    Act::ChildReports,
    Act::ChildReports,
    Act::DaemonReads,
    Act::DaemonReads,
    Act::DaemonReads,
    Act::DaemonReads,
    Act::DaemonOpensGate,
    Act::ChildReports,
    Act::ChildSwitchesIds,
    Act::ChildArms,
    Act::ChildFilters,
    Act::ChildReports,
    Act::ChildExecs,
];

/// From the start, trusting nothing: on each proposed design every action
/// of a good launch is enabled in turn, and the program then runs. The
/// states the inductive proofs call running are not all unreachable.
#[kani::proof]
#[kani::unwind(19)]
fn a_good_launch_reaches_the_exec() {
    let d = match kani::any::<u8>() {
        0 => RANGE,
        1 => SELF_MAPPED,
        _ => AUTOKILL,
    };
    a_good_launch(&d);
}

fn a_good_launch(d: &Design) {
    let mut s = init(d);
    for a in A_GOOD_LAUNCH {
        let n = step(d, &s, a);
        assert!(n.is_some(), "the action is enabled");
        s = n.unwrap_or(s);
        assert!(props::the_drop(d, &s), "the property");
    }
    assert!(s.running, "the program runs");
}

/// Its control: the same launch of a design that keeps its daemon's groups
/// runs to the exec and fails the property there, from the start.
#[kani::proof]
#[kani::unwind(19)]
#[kani::should_panic]
fn a_good_launch_of_groups_kept_is_caught() {
    a_good_launch(&outside(StartsAs::NamespaceRoot, true, Mut::GroupsKept));
}

/// `SelfMappedClears` breaks C6 alone: its groups are written, not stepped,
/// and the kernel's exec gate accepts what it then holds, for runs of any
/// length.
#[kani::proof]
#[kani::unwind(18)]
fn self_mapped_clears_passes_the_exec_gate() {
    let d = outside(StartsAs::BoxUser, true, Mut::SelfMappedClears);
    let s = any_state();
    kani::assume(props::strengthening(&d, &s));
    assert!(props::exec_accepted(&d, &s));
    kani::cover!(s.running, "a running program is among the states checked");
}

fn any_instance() -> Design {
    let i: usize = kani::any();
    kani::assume(i < INSTANCES.len());
    INSTANCES[i].1
}

/// (a) Every instance starts inside the strengthening.
#[kani::proof]
#[kani::unwind(18)]
fn the_strengthening_holds_at_init() {
    let d = any_instance();
    assert!(props::strengthening(&d, &init(&d)));
    assert!(generated(&init(&d)), "the generator makes the start");
    kani::cover!(
        d == INSTANCES[INSTANCES.len() - 1].1,
        "the last instance of the table is among those checked"
    );
}

/// (b) No step of any instance leaves it, from any state at all.
#[kani::proof]
#[kani::unwind(18)]
fn the_strengthening_is_inductive() {
    let d = any_instance();
    let s = any_state();
    kani::assume(props::strengthening(&d, &s));
    let a: Act = kani::any();
    if let Some(n) = step(&d, &s, a) {
        assert!(props::strengthening(&d, &n));
        assert!(generated(&n), "the generator makes the state stepped into");
        kani::cover!(
            n.running && !s.running,
            "the exec is among the steps checked"
        );
    }
}

/// (c) It gives the kernel's whole exec gate and C6, for runs of any
/// length, on every instance whose drop is not broken on purpose: a
/// running program was exec'd from a state `creds::apply` accepts the exec
/// in.
#[kani::proof]
#[kani::unwind(18)]
fn the_strengthening_gives_the_drop() {
    let d = any_instance();
    kani::assume(!props::drop_broken(&d));
    let s = any_state();
    kani::assume(props::strengthening(&d, &s));
    assert!(props::the_drop(&d, &s));
    kani::cover!(s.running, "a running program is among the states checked");
}
