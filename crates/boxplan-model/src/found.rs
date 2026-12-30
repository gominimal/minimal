//! Recorded invariants of `launchOutside`, for `core` and for
//! `orphanNeedsKillAndDisarm`, and of `launchOutsideAutokill`, for `safety`:
//! a predicate over the model's state, and the harnesses that hold it to
//! the model's own `step`.
//!
//! For each property: the predicate holds at the start, every step keeps it,
//! and it gives the property. A fourth harness is the control: the same
//! check with one clause left out, which must fail. `cargo fv invariant
//! check` runs the four by name. The control fails by design, so the module
//! is behind the `kani-found` feature, and a lane that builds it expects
//! each control to fail by its one check (`scripts/kani.sh` does).
//!
//! A predicate here is a proof artefact, free to change. The property it
//! gives is `props`'s.

use crate::design::Design;
use crate::launch::{Act, S, cred_at, init, step};
use crate::proofs::{any_state, generated, named};
use crate::props;
use boxplan::status::Launch;

const OUTSIDE: Design = named("launchOutside");
const AUTOKILL: Design = named("launchOutsideAutokill");
const DESCRIPTORS_KEPT: Design = named("launchMutDescriptorsKept");

fn design() -> Design {
    OUTSIDE
}

/// Which of the drop's three cuts the credentials are at, 0 to 3, or 4 for
/// anything else.
fn cut(d: &Design, s: &S) -> u8 {
    if s.cred.0 == cred_at(d, 0) {
        0
    } else if s.cred.0 == cred_at(d, 7) {
        1
    } else if s.cred.0 == cred_at(d, 8) {
        2
    } else if s.cred.0 == cred_at(d, 9) {
        3
    } else {
        4
    }
}

/// The daemon's reading as a number: a stage's tag, or 10 to 13.
fn reading(s: &S) -> u8 {
    match s.reading.0 {
        Launch::Expecting(stage) => stage.tag(),
        Launch::Ready => 10,
        Launch::Started => 11,
        Launch::Failed { .. } => 12,
        Launch::Broken { .. } => 13,
    }
}

fn bit(x: u8, i: u8) -> bool {
    (x >> i) & 1 == 1
}

/// How many records a launch at `pc` has written.
fn written_before(pc: u8) -> usize {
    usize::from(pc.min(6)) + usize::from(pc > 9)
}

/// What a found predicate needs of the Rust state beyond its clauses: the
/// range `pc` was searched in, and the pipe's bound, without which `step`'s
/// push can panic.
fn in_range(s: &S) -> bool {
    s.pc < 64 && usize::from(s.pipe.len()) <= written_before(s.pc) + usize::from(!s.box_alive)
}

/// The invariant found for `core`. `a_running_program_has_cut_3` is false
/// only in the control.
fn found_for_core(d: &Design, s: &S, a_running_program_has_cut_3: bool) -> bool {
    let c = cut(d, s);
    let r = reading(s);
    let pc = s.pc;
    let (b0, b1, b2, b3) = (bit(pc, 0), bit(pc, 1), bit(pc, 2), bit(pc, 3));
    let above_bit_0 = (pc >> 1) & 0x1f;
    let above_bit_2 = (pc >> 3) & 0x07;
    (c == 0 || b2 || b3)
        && (above_bit_0 == 0 || s.maps_written)
        && (!b2 || s.gate_released || !b1)
        && (above_bit_2 == 0 || s.gate_released)
        && (c == 1 || !b2 || !b1 || !b0)
        && (c == 3 || !b0 || !b3)
        && (c == 3 || !b1 || !b3)
        && (!a_running_program_has_cut_3 || c == 3 || !s.running)
        && (s.ever_execed || !s.box_alive || s.writer_open)
        && (s.ever_execed || !s.box_alive || !bit(r, 3) || !bit(r, 0) || bit(r, 2))
        && (!b3 || c == 2 || b0 || b1)
        && (c == 0 || b1 || b3)
        && (s.running || !s.box_alive || s.writer_open)
        && (c == 0 || !b1 || b3 || b0)
        && (!s.box_alive || !bit(c, 2) || !b1 || !b0)
        && in_range(s)
}

#[kani::proof]
#[kani::unwind(17)]
fn core_start() {
    let d = design();
    assert!(found_for_core(&d, &init(&d), true));
    assert!(generated(&init(&d)), "the generator makes the start");
}

#[kani::proof]
#[kani::unwind(17)]
fn core_step() {
    let d = design();
    let s = any_state();
    kani::assume(found_for_core(&d, &s, true));
    let a: Act = kani::any();
    if let Some(n) = step(&d, &s, a) {
        assert!(found_for_core(&d, &n, true), "the invariant is kept");
        assert!(generated(&n), "the generator makes the state stepped into");
        kani::cover!(
            n.running && !s.running,
            "the exec is among the steps checked"
        );
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn core_goal() {
    let d = design();
    let s = any_state();
    kani::assume(found_for_core(&d, &s, true));
    assert!(props::core(&d, &s), "the property");
    kani::cover!(s.running, "a running program is among the states checked");
}

/// The control: without "a running program has cut 3" the predicate does
/// not give the property.
#[kani::proof]
#[kani::unwind(17)]
fn core_control() {
    let d = design();
    let s = any_state();
    kani::assume(found_for_core(&d, &s, false));
    assert!(props::core(&d, &s), "the property");
}

/// A control of the property's exec clause: on the design that leaves its
/// descriptors unmarked the same predicate does not give `core`, which
/// holds the exec to the kernel's whole gate.
#[kani::proof]
#[kani::unwind(17)]
fn core_control_descriptors_kept() {
    let d = DESCRIPTORS_KEPT;
    let s = any_state();
    kani::assume(found_for_core(&d, &s, true));
    assert!(props::core(&d, &s), "the property");
}

/// The invariant found for `orphanNeedsKillAndDisarm`.
/// `alive_past_its_daemon_means_the_supervisor_was_killed` is false only in
/// the control.
fn found_for_orphan(
    d: &Design,
    s: &S,
    alive_past_its_daemon_means_the_supervisor_was_killed: bool,
) -> bool {
    let c = cut(d, s);
    let pc = s.pc;
    let (b0, b1, b2, b3) = (bit(pc, 0), bit(pc, 1), bit(pc, 2), bit(pc, 3));
    let (alive, running, writer_open, daemon_alive, disarmed, sup_killed) = (
        s.box_alive,
        s.running,
        s.writer_open,
        s.daemon_alive,
        s.disarmed,
        s.sup_killed,
    );
    let cut_2_or_3 = bit(c, 1) && !bit(c, 2) && !bit(c, 3) && !bit(c, 4) && !bit(c, 5);
    (c == 0 || b2 || b3)
        && (alive || !running)
        && (!alive_past_its_daemon_means_the_supervisor_was_killed
            || daemon_alive
            || !alive
            || sup_killed)
        && (!alive || disarmed || b2 || !b1 || !sup_killed)
        && (!running || !writer_open)
        && (!alive || disarmed || !cut_2_or_3 || !sup_killed)
        && (!alive || disarmed || b1 || !sup_killed)
        && (running || !alive || writer_open)
        && (c == 3 || !b0 || !b3)
        && (c == 3 || !b3 || !b1)
        && (!running || c == 3)
        && (c == 1 || !b0 || !b2 || !b1)
        && (!b3 || c == 2 || b0 || b1)
        && (c == 0 || b0 || b3)
        && (c == 0 || !b0 || b3 || b1)
        && (!alive || disarmed || !b3 || !sup_killed)
        && in_range(s)
}

#[kani::proof]
#[kani::unwind(17)]
fn orphan_start() {
    let d = design();
    assert!(found_for_orphan(&d, &init(&d), true));
    assert!(generated(&init(&d)), "the generator makes the start");
}

#[kani::proof]
#[kani::unwind(17)]
fn orphan_step() {
    let d = design();
    let s = any_state();
    kani::assume(found_for_orphan(&d, &s, true));
    let a: Act = kani::any();
    if let Some(n) = step(&d, &s, a) {
        assert!(found_for_orphan(&d, &n, true), "the invariant is kept");
        assert!(generated(&n), "the generator makes the state stepped into");
        kani::cover!(
            n.running && !n.daemon_alive,
            "a program that outlives its daemon is among the states stepped into"
        );
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn orphan_goal() {
    let d = design();
    let s = any_state();
    kani::assume(found_for_orphan(&d, &s, true));
    assert!(props::orphan_needs_kill_and_disarm(&d, &s), "the property");
    kani::cover!(
        s.running && !s.daemon_alive,
        "a program that outlives its daemon is among the states checked"
    );
}

/// The control: without "a box alive past its daemon means the supervisor
/// was killed" the predicate does not give the property.
#[kani::proof]
#[kani::unwind(17)]
fn orphan_control() {
    let d = design();
    let s = any_state();
    kani::assume(found_for_orphan(&d, &s, false));
    assert!(props::orphan_needs_kill_and_disarm(&d, &s), "the property");
}

/// The invariant for `safety` on `launchOutsideAutokill`: the two above and
/// one clause more. `the_kernel_ends_the_box` is false only in the control.
fn found_for_safety(d: &Design, s: &S, the_kernel_ends_the_box: bool) -> bool {
    found_for_core(d, s, true)
        && found_for_orphan(d, s, true)
        && (!the_kernel_ends_the_box || !(s.sup_killed && s.box_alive))
}

#[kani::proof]
#[kani::unwind(17)]
fn safety_start() {
    let d = AUTOKILL;
    assert!(found_for_safety(&d, &init(&d), true));
    assert!(generated(&init(&d)), "the generator makes the start");
}

#[kani::proof]
#[kani::unwind(17)]
fn safety_step() {
    let d = AUTOKILL;
    let s = any_state();
    kani::assume(found_for_safety(&d, &s, true));
    let a: Act = kani::any();
    if let Some(n) = step(&d, &s, a) {
        assert!(found_for_safety(&d, &n, true), "the invariant is kept");
        assert!(generated(&n), "the generator makes the state stepped into");
        kani::cover!(
            n.running && !s.running,
            "the exec is among the steps checked"
        );
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn safety_goal() {
    let d = AUTOKILL;
    let s = any_state();
    kani::assume(found_for_safety(&d, &s, true));
    assert!(props::safety(&d, &s), "the property");
    kani::cover!(s.running, "a running program is among the states checked");
}

/// The control: without "the kernel ends the box with its supervisor" the
/// predicate does not give the property.
#[kani::proof]
#[kani::unwind(17)]
fn safety_control() {
    let d = AUTOKILL;
    let s = any_state();
    kani::assume(found_for_safety(&d, &s, false));
    assert!(props::safety(&d, &s), "the property");
}
