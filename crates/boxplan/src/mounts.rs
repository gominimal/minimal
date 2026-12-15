//! The order a box's mounts are made in, and the links of its root.
//!
//! The daemon resolves every source to an open file before the launch, under
//! its own policy, and names it here by its index in that table. The plan
//! never holds a host path, so nothing after planning can resolve one again.
//!
//! A box's root also has links: `/bin` to `/usr/bin`, `/lib64` to
//! `/usr/lib`. A link is a name directly in the root, with no mount at it or
//! below it, so no mount is ever reached through one. What it points to is
//! bytes this crate does not read: only the box's own programs follow a
//! link, inside the box.

use core::cmp::Ordering;

use crate::path::BoxPath;

// Checked by Verus against this file as compiled; see `src/ids.rs`.
#[cfg(verus_keep_ghost)]
use crate::path::{
    lemma_an_ancestor_sorts_first, lemma_path_le_is_transitive, lemma_path_lt_is_irreflexive,
    lemma_path_lt_is_transitive, path_le, path_lt, path_starts_with, path_strictly_below,
    path_view,
};
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// A request's target, as mathematics sees it.
pub open spec fn target_of(request: MountRequest) -> Seq<Seq<u8>> {
    path_view(request.target)
}

/// Whether a mount is a bind that asks for the mount id map.
pub open spec fn kind_is_idmapped(kind: MountKind) -> bool {
    match kind {
        MountKind::Bind { idmapped, .. } => idmapped,
        _ => false,
    }
}

/// Each target is the next one or sorts before it.
pub open spec fn sorted_by_target(steps: Seq<MountRequest>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < steps.len() ==> path_le(
            target_of(#[trigger] steps[i]),
            target_of(#[trigger] steps[j]),
        )
}

/// Each target sorts strictly before every later one. So no two steps share
/// a target (M3), and the order is the one M2 needs.
pub open spec fn strictly_increasing(steps: Seq<MountRequest>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < steps.len() ==> path_lt(
            target_of(#[trigger] steps[i]),
            target_of(#[trigger] steps[j]),
        )
}

/// The steps of a plan.
pub closed spec fn plan_steps(plan: MountPlan) -> Seq<MountRequest> {
    plan.steps@
}

/// How many times `request` is among `steps`.
pub open spec fn times_in(steps: Seq<MountRequest>, request: MountRequest) -> nat
    decreases steps.len(),
{
    if steps.len() == 0 {
        0
    } else {
        times_in(steps.drop_last(), request) + if steps.last() == request {
            1nat
        } else {
            0nat
        }
    }
}

/// What M1 says: `steps` holds the requests and nothing else. Each request
/// is among the steps as many times as it was asked for, so none is added,
/// dropped or changed.
pub open spec fn same_requests(steps: Seq<MountRequest>, requests: Seq<MountRequest>) -> bool {
    forall|request: MountRequest|
        times_in(steps, request) == #[trigger] times_in(requests, request)
}

/// One more at the end is one more of it, and no more of anything else.
pub proof fn lemma_one_more_at_the_end(
    steps: Seq<MountRequest>,
    added: MountRequest,
    request: MountRequest,
)
    ensures
        times_in(steps.push(added), request) == times_in(steps, request) + if added == request {
            1nat
        } else {
            0nat
        },
{
    assert(steps.push(added).drop_last() =~= steps);
}

/// One more anywhere is one more of it, and no more of anything else.
pub proof fn lemma_one_more_anywhere(
    steps: Seq<MountRequest>,
    at: int,
    added: MountRequest,
    request: MountRequest,
)
    requires
        0 <= at <= steps.len(),
    ensures
        times_in(steps.insert(at, added), request) == times_in(steps, request) + if added
            == request {
            1nat
        } else {
            0nat
        },
    decreases steps.len(),
{
    if at == steps.len() {
        assert(steps.insert(at, added) =~= steps.push(added));
        lemma_one_more_at_the_end(steps, added, request);
    } else {
        assert(steps.insert(at, added).drop_last() =~= steps.drop_last().insert(at, added));
        assert(steps.insert(at, added).last() == steps.last());
        lemma_one_more_anywhere(steps.drop_last(), at, added, request);
    }
}

/// A request that is among the steps is one of them.
pub proof fn lemma_among_is_at(steps: Seq<MountRequest>, request: MountRequest) -> (at: int)
    requires
        times_in(steps, request) > 0,
    ensures
        0 <= at < steps.len(),
        steps[at] == request,
    decreases steps.len(),
{
    if steps.last() == request {
        steps.len() - 1
    } else {
        lemma_among_is_at(steps.drop_last(), request)
    }
}

/// One of the steps is among them.
pub proof fn lemma_at_is_among(steps: Seq<MountRequest>, at: int)
    requires
        0 <= at < steps.len(),
    ensures
        times_in(steps, steps[at]) > 0,
    decreases steps.len(),
{
    if at < steps.len() - 1 {
        lemma_at_is_among(steps.drop_last(), at);
        assert(steps.drop_last()[at] == steps[at]);
    }
}

/// A request at two places among the steps is among them twice.
pub proof fn lemma_at_two_is_among_twice(steps: Seq<MountRequest>, first: int, second: int)
    requires
        0 <= first < second < steps.len(),
        steps[first] == steps[second],
    ensures
        times_in(steps, steps[first]) >= 2,
    decreases steps.len(),
{
    assert(steps.drop_last()[first] == steps[first]);
    if second < steps.len() - 1 {
        assert(steps.drop_last()[second] == steps[second]);
        lemma_at_two_is_among_twice(steps.drop_last(), first, second);
    } else {
        lemma_at_is_among(steps.drop_last(), first);
    }
}

/// A request among the steps twice is at two places.
pub proof fn lemma_among_twice_is_at_two(
    steps: Seq<MountRequest>,
    request: MountRequest,
) -> (at: (int, int))
    requires
        times_in(steps, request) >= 2,
    ensures
        0 <= at.0 < at.1 < steps.len(),
        steps[at.0] == request,
        steps[at.1] == request,
    decreases steps.len(),
{
    if steps.last() == request {
        let first = lemma_among_is_at(steps.drop_last(), request);
        (first, steps.len() - 1)
    } else {
        lemma_among_twice_is_at_two(steps.drop_last(), request)
    }
}

/// Two of the requests, at two places, are for one target.
pub open spec fn two_share_a_target(requests: Seq<MountRequest>) -> bool {
    exists|a: int, b: int|
        0 <= a < requests.len() && 0 <= b < requests.len() && a != b && target_of(
            #[trigger] requests[a],
        ) == target_of(#[trigger] requests[b])
}

/// One of the requests is for the box's root.
pub open spec fn one_is_for_the_root(requests: Seq<MountRequest>) -> bool {
    exists|p: int| 0 <= p < requests.len() && target_of(#[trigger] requests[p]).len() == 0
}

/// One of the requests is an idmapped bind.
pub open spec fn one_is_idmapped(requests: Seq<MountRequest>) -> bool {
    exists|p: int| 0 <= p < requests.len() && kind_is_idmapped((#[trigger] requests[p]).kind)
}

/// THEOREM M4, for the plans that are made: the requests decide the plan,
/// whatever order they were asked in. Two sets of steps that hold the same
/// requests, each in strictly increasing target order, are the same steps.
pub proof fn theorem_the_requests_decide_the_plan(
    first: Seq<MountRequest>,
    second: Seq<MountRequest>,
)
    requires
        strictly_increasing(first),
        strictly_increasing(second),
        same_requests(first, second),
    ensures
        first =~= second,
    decreases first.len(),
{
    if first.len() == 0 {
        if second.len() > 0 {
            // Then `second`'s last step is among `first`, which has none.
            assert(times_in(second, second.last()) > 0);
        }
    } else {
        let last = first.last();
        assert(times_in(first, last) > 0);
        let at = lemma_among_is_at(second, last);
        if at + 1 < second.len() {
            // `second` goes on past `last`, to a step with a later target.
            // That step is among `first`, where no target is later than
            // `last`'s.
            let later = second.last();
            assert(path_lt(target_of(second[at]), target_of(second[second.len() - 1])));
            assert(times_in(second, later) > 0);
            let back = lemma_among_is_at(first, later);
            if back + 1 < first.len() {
                assert(path_lt(target_of(first[back]), target_of(first[first.len() - 1])));
                lemma_path_lt_is_transitive(target_of(last), target_of(later), target_of(last));
            }
            lemma_path_lt_is_irreflexive(target_of(last));
        }
        assert(second.last() == last);
        assert forall|request: MountRequest|
            times_in(first.drop_last(), request) == #[trigger] times_in(
                second.drop_last(),
                request,
            ) by {
            assert(times_in(first, request) == times_in(second, request));
        }
        theorem_the_requests_decide_the_plan(first.drop_last(), second.drop_last());
        assert(first =~= first.drop_last().push(last));
        assert(second =~= second.drop_last().push(last));
    }
}

/// What [`plan_mounts`] promises of every plan it makes.
pub open spec fn plan_is_sound(steps: Seq<MountRequest>, has_mount_map: bool) -> bool {
    // M3, and the order M2 follows from.
    &&& strictly_increasing(steps)
    // M3: never the box's root.
    &&& forall|i: int| 0 <= i < steps.len() ==> target_of(#[trigger] steps[i]).len() > 0
    // M5.
    &&& forall|i: int|
        0 <= i < steps.len() ==> (kind_is_idmapped((#[trigger] steps[i]).kind) ==> has_mount_map)
}

/// Sorted steps whose neighbours differ are strictly increasing.
pub proof fn lemma_distinct_neighbours_increase(steps: Seq<MountRequest>, i: int, j: int)
    requires
        sorted_by_target(steps),
        forall|k: int|
            0 <= k && k + 1 < steps.len() ==> target_of(#[trigger] steps[k]) != target_of(
                steps[k + 1],
            ),
        0 <= i < j < steps.len(),
    ensures
        path_lt(target_of(steps[i]), target_of(steps[j])),
    decreases j - i,
{
    assert(path_le(target_of(steps[i]), target_of(steps[i + 1])));
    assert(path_lt(target_of(steps[i]), target_of(steps[i + 1])));
    if i + 1 < j {
        lemma_distinct_neighbours_increase(steps, i + 1, j);
        lemma_path_lt_is_transitive(
            target_of(steps[i]),
            target_of(steps[i + 1]),
            target_of(steps[j]),
        );
    }
}

/// THEOREM M2: in a plan, no mount comes before a mount it lies strictly
/// inside. So every mount is made before the mounts inside it, and none is
/// hidden by a later mount above it.
pub proof fn theorem_parents_are_mounted_first(steps: Seq<MountRequest>, i: int, j: int)
    requires
        strictly_increasing(steps),
        0 <= i < j < steps.len(),
    ensures
        !path_strictly_below(target_of(steps[i]), target_of(steps[j])),
{
    let earlier = target_of(steps[i]);
    let later = target_of(steps[j]);
    if path_strictly_below(earlier, later) {
        // Then `later` sorts before `earlier` (P3), yet the plan has it after.
        lemma_an_ancestor_sorts_first(earlier, later);
        lemma_path_lt_is_transitive(earlier, later, earlier);
        lemma_path_lt_is_irreflexive(earlier);
    }
}

/// THEOREM M3: no two steps of a plan share a target.
pub proof fn theorem_no_target_twice(steps: Seq<MountRequest>, i: int, j: int)
    requires
        strictly_increasing(steps),
        0 <= i < j < steps.len(),
    ensures
        target_of(steps[i]) != target_of(steps[j]),
{
    lemma_path_lt_is_irreflexive(target_of(steps[i]));
}

/// Where a link goes, as mathematics sees it.
pub open spec fn place_of(link: LinkRequest) -> Seq<Seq<u8>> {
    path_view(link.place)
}

/// A mount at a link's name or below it: the mount's target starts with the
/// name the link's place starts with.
pub open spec fn mount_is_under(step: MountRequest, link: LinkRequest) -> bool {
    &&& target_of(step).len() > 0
    &&& place_of(link).len() > 0
    &&& target_of(step)[0] == place_of(link)[0]
}

/// What a link points to, as the kernel takes it: some bytes, none of them
/// NUL.
pub open spec fn text_is_plain(text: Seq<u8>) -> bool {
    &&& text.len() > 0
    &&& forall|i: int| 0 <= i < text.len() ==> #[trigger] text[i] != 0u8
}

/// What [`plan_links`] promises of every plan it makes, beside the mounts
/// `steps` of the same root (M6).
pub open spec fn links_are_sound(links: Seq<LinkRequest>, steps: Seq<MountRequest>) -> bool {
    // A link is a name directly in the root.
    &&& forall|i: int| 0 <= i < links.len() ==> place_of(#[trigger] links[i]).len() == 1
    // No mount is at a link or below one.
    &&& forall|i: int, k: int|
        0 <= i < links.len() && 0 <= k < steps.len() ==> !#[trigger] mount_is_under(
            steps[k],
            links[i],
        )
    // No two links share a name.
    &&& forall|i: int, j: int|
        0 <= i < j < links.len() ==> place_of(#[trigger] links[i]) != place_of(
            #[trigger] links[j],
        )
    // What a link points to can be written as one.
    &&& forall|i: int| 0 <= i < links.len() ==> text_is_plain((#[trigger] links[i]).text@)
}

/// What each link points to is no longer than a link's text may be.
pub open spec fn texts_fit(links: Seq<LinkRequest>) -> bool {
    forall|i: int| 0 <= i < links.len() ==> (#[trigger] links[i]).text@.len() <= MAX_LINK_TEXT
}

/// The links of a plan.
pub closed spec fn plan_links_of(plan: LinkPlan) -> Seq<LinkRequest> {
    plan.links@
}

/// THEOREM M6: in a root planned with its links, no mount's target is a
/// link or lies below one. So attaching a mount never walks a link, whatever
/// the link points to, and a link never hides a mount.
pub proof fn theorem_no_mount_is_reached_through_a_link(
    links: Seq<LinkRequest>,
    steps: Seq<MountRequest>,
    i: int,
    k: int,
)
    requires
        links_are_sound(links, steps),
        0 <= i < links.len(),
        0 <= k < steps.len(),
    ensures
        !path_starts_with(target_of(steps[k]), place_of(links[i])),
{
    if path_starts_with(target_of(steps[k]), place_of(links[i])) {
        // A link's place is one name, so the target has it as its first.
        assert(place_of(links[i]).len() == 1);
        assert(target_of(steps[k])[0] == place_of(links[i])[0]);
        assert(mount_is_under(steps[k], links[i]));
    }
}

/// `name` is the name of one of [`DEVICE_LINKS`]: `fd`, `stdin`, `stdout`,
/// `stderr`, `ptmx` or `core`, as mathematics sees them.
pub open spec fn is_device_link_name(name: Seq<u8>) -> bool {
    ||| name == Seq::<u8>::empty().push(102u8).push(100u8)
    ||| name == Seq::<u8>::empty().push(115u8).push(116u8).push(100u8).push(105u8).push(110u8)
    ||| name == Seq::<u8>::empty().push(115u8).push(116u8).push(100u8).push(111u8).push(117u8).push(
        116u8,
    )
    ||| name == Seq::<u8>::empty().push(115u8).push(116u8).push(100u8).push(101u8).push(114u8).push(
        114u8,
    )
    ||| name == Seq::<u8>::empty().push(112u8).push(116u8).push(109u8).push(120u8)
    ||| name == Seq::<u8>::empty().push(99u8).push(111u8).push(114u8).push(101u8)
}

/// `target` is a link of the device directory at `directory`, or lies below
/// one: it is strictly below `directory`, and its next name is a link's.
pub open spec fn at_a_device_link(target: Seq<Seq<u8>>, directory: Seq<Seq<u8>>) -> bool {
    &&& directory.is_prefix_of(target)
    &&& directory.len() < target.len()
    &&& is_device_link_name(target[directory.len() as int])
}

/// What [`plan_mounts`] promises of the links of every device directory of
/// a plan (M6): no step is at one or below one.
pub open spec fn device_links_are_free(steps: Seq<MountRequest>) -> bool {
    forall|i: int, k: int|
        0 <= i < steps.len() && 0 <= k < steps.len() && (#[trigger] steps[i]).kind
            == MountKind::Devices ==> !at_a_device_link(
            target_of(#[trigger] steps[k]),
            target_of(steps[i]),
        )
}

/// One of the requests is at a link of a device directory among them, or
/// below one.
pub open spec fn one_is_at_a_device_link(requests: Seq<MountRequest>) -> bool {
    exists|i: int, k: int|
        0 <= i < requests.len() && 0 <= k < requests.len() && (#[trigger] requests[i]).kind
            == MountKind::Devices && at_a_device_link(
            target_of(#[trigger] requests[k]),
            target_of(requests[i]),
        )
}

/// THEOREM M6, for the links of a device directory: in a plan, no mount's
/// target is a link of a device directory of the plan or lies below one.
pub proof fn theorem_no_mount_is_reached_through_a_device_link(
    steps: Seq<MountRequest>,
    i: int,
    k: int,
    name: Seq<u8>,
)
    requires
        device_links_are_free(steps),
        0 <= i < steps.len(),
        0 <= k < steps.len(),
        steps[i].kind == MountKind::Devices,
        is_device_link_name(name),
    ensures
        !path_starts_with(target_of(steps[k]), target_of(steps[i]).push(name)),
{
    let (target, directory) = (target_of(steps[k]), target_of(steps[i]));
    let link = directory.push(name);
    if path_starts_with(target, link) {
        assert forall|j: int| 0 <= j < directory.len() implies target[j] == directory[j] by {
            assert(target[j] == link[j]);
        }
        assert(directory =~= target.subrange(0, directory.len() as int));
        assert(target[directory.len() as int] == link[directory.len() as int]);
        assert(at_a_device_link(target, directory));
    }
}

/// `dev`, the device directory's name, as mathematics sees it.
pub open spec fn device_directory_name() -> Seq<u8> {
    Seq::empty().push(100u8).push(101u8).push(118u8)
}

/// `console`, the console's name in the device directory.
pub open spec fn console_name() -> Seq<u8> {
    Seq::empty().push(99u8).push(111u8).push(110u8).push(115u8).push(111u8).push(108u8).push(
        101u8,
    )
}

/// `/dev`.
pub open spec fn device_directory() -> Seq<Seq<u8>> {
    Seq::empty().push(device_directory_name())
}

/// `/dev/console`.
pub open spec fn console() -> Seq<Seq<u8>> {
    Seq::empty().push(device_directory_name()).push(console_name())
}

/// What M7 says of a plan whose box is given a terminal and of the step
/// `at` the console is made in: that step is the device directory at
/// `/dev`, and no step's target is `/dev/console` or below it.
pub open spec fn console_is_sound(steps: Seq<MountRequest>, at: int) -> bool {
    &&& 0 <= at < steps.len()
    &&& steps[at].kind == MountKind::Devices
    &&& target_of(steps[at]) == device_directory()
    &&& forall|k: int|
        0 <= k < steps.len() ==> !path_starts_with(target_of(#[trigger] steps[k]), console())
}

/// THEOREM M7, read off the plan: in a sound plan with its console at
/// `at`, no other step's target is `/dev/console` or above it. So no
/// mount of the plan hides the console, whichever order they are made in.
pub proof fn theorem_nothing_hides_the_console(
    steps: Seq<MountRequest>,
    has_mount_map: bool,
    at: int,
    k: int,
)
    requires
        plan_is_sound(steps, has_mount_map),
        console_is_sound(steps, at),
        0 <= k < steps.len(),
        k != at,
    ensures
        !path_starts_with(console(), target_of(steps[k])),
{
    let target = target_of(steps[k]);
    if path_starts_with(console(), target) {
        // Above `/dev/console` are the root, `/dev` and itself.
        assert(target.len() > 0);
        if target.len() == 1 {
            assert(target =~= device_directory());
            if k < at {
                theorem_no_target_twice(steps, k, at);
            } else {
                theorem_no_target_twice(steps, at, k);
            }
        } else {
            assert(target =~= console());
            assert(path_starts_with(target, console()));
        }
    }
}

/// Step `at`'s target lies strictly inside step `k`'s: `k`'s target is the
/// start of it and shorter, which is what [`BoxPath::is_strictly_below`]
/// answers.
pub open spec fn lies_inside(steps: Seq<MountRequest>, at: int, k: int) -> bool {
    target_of(steps[k]).is_prefix_of(target_of(steps[at])) && target_of(steps[k]).len()
        < target_of(steps[at]).len()
}

/// Whether a mount is a filesystem the launch makes, empty, for the box: a
/// tmpfs or the device directory. A bind shows a directory of the host's,
/// and a procfs and a cgroup filesystem are the kernel's own.
pub open spec fn kind_is_made_empty(kind: MountKind) -> bool {
    match kind {
        MountKind::Tmpfs { .. } => true,
        MountKind::Devices => true,
        _ => false,
    }
}

/// Step `k` is the mount step `at`'s target lies in: its target is
/// strictly above, and no step's target strictly above is longer.
pub open spec fn nearest_above(steps: Seq<MountRequest>, at: int, k: int) -> bool {
    &&& 0 <= k < steps.len()
    &&& lies_inside(steps, at, k)
    &&& forall|j: int|
        0 <= j < steps.len() && #[trigger] lies_inside(steps, at, j) ==> target_of(steps[j]).len()
            <= target_of(steps[k]).len()
}

/// What M8 says of step `at` and the number `present` of its target's
/// leading components that must be there already. With no step above the
/// target, none: it lies in the root, which the launch made. Else, by the
/// mount it lies in: that mount's own target when the launch made it empty,
/// and the whole target when it did not.
pub open spec fn must_exist_is(steps: Seq<MountRequest>, at: int, present: int) -> bool {
    &&& 0 <= at < steps.len()
    &&& {
        ||| (present == 0 && forall|j: int|
            0 <= j < steps.len() ==> !#[trigger] lies_inside(steps, at, j))
        ||| exists|k: int|
            #[trigger] nearest_above(steps, at, k) && present == if kind_is_made_empty(
                steps[k].kind,
            ) {
                target_of(steps[k]).len() as int
            } else {
                target_of(steps[at]).len() as int
            }
    }
}

/// Two steps a target lies in, neither nearer than the other, are one step.
pub proof fn lemma_the_nearest_above_is_one(steps: Seq<MountRequest>, at: int, j: int, k: int)
    requires
        strictly_increasing(steps),
        0 <= at < steps.len(),
        nearest_above(steps, at, j),
        nearest_above(steps, at, k),
    ensures
        j == k,
{
    assert(lies_inside(steps, at, j));
    assert(lies_inside(steps, at, k));
    // Equally long, and each the start of one target: the same target.
    assert(target_of(steps[j]) =~= target_of(steps[k]));
    if j < k {
        theorem_no_target_twice(steps, j, k);
    } else if k < j {
        theorem_no_target_twice(steps, k, j);
    }
}

/// THEOREM M8, read off the plan: nothing is created below a mount the
/// launch did not make. For a step `at` and a step `j` its target lies
/// inside: `j`'s own target is never among what may be created; when `j`
/// is the mount the target lies in and the launch did not make it empty (a
/// bind, a procfs, a cgroup filesystem), the whole target must be there;
/// and when the launch did make it, exactly what lies below it may be
/// created.
pub proof fn theorem_nothing_is_created_below_a_bind(
    steps: Seq<MountRequest>,
    at: int,
    present: int,
    j: int,
)
    requires
        strictly_increasing(steps),
        must_exist_is(steps, at, present),
        0 <= j < steps.len(),
        lies_inside(steps, at, j),
    ensures
        target_of(steps[j]).len() <= present <= target_of(steps[at]).len(),
        nearest_above(steps, at, j) && !kind_is_made_empty(steps[j].kind) ==> present == target_of(
            steps[at],
        ).len(),
        nearest_above(steps, at, j) && kind_is_made_empty(steps[j].kind) ==> present == target_of(
            steps[j],
        ).len(),
{
    let k = choose|k: int|
        #[trigger] nearest_above(steps, at, k) && present == if kind_is_made_empty(steps[k].kind) {
            target_of(steps[k]).len() as int
        } else {
            target_of(steps[at]).len() as int
        };
    assert(lies_inside(steps, at, k));
    if nearest_above(steps, at, j) {
        lemma_the_nearest_above_is_one(steps, at, j, k);
    }
}

/// M8 decides the number: two answers for one step are the same answer.
pub proof fn theorem_what_must_exist_is_decided(
    steps: Seq<MountRequest>,
    at: int,
    first: int,
    second: int,
)
    requires
        strictly_increasing(steps),
        must_exist_is(steps, at, first),
        must_exist_is(steps, at, second),
    ensures
        first == second,
{
    if exists|j: int| 0 <= j < steps.len() && #[trigger] lies_inside(steps, at, j) {
        let a = choose|k: int|
            #[trigger] nearest_above(steps, at, k) && first == if kind_is_made_empty(
                steps[k].kind,
            ) {
                target_of(steps[k]).len() as int
            } else {
                target_of(steps[at]).len() as int
            };
        let b = choose|k: int|
            #[trigger] nearest_above(steps, at, k) && second == if kind_is_made_empty(
                steps[k].kind,
            ) {
                target_of(steps[k]).len() as int
            } else {
                target_of(steps[at]).len() as int
            };
        lemma_the_nearest_above_is_one(steps, at, a, b);
    } else {
        // Nothing above: neither answer has a nearest step to go by.
        assert forall|k: int| !#[trigger] nearest_above(steps, at, k) by {
            if nearest_above(steps, at, k) {
                assert(lies_inside(steps, at, k));
            }
        }
    }
}

} // verus!

/// The most mounts one box may have.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_MOUNTS: usize = 4096;

/// The device files of a box's device directory ([`MountKind::Devices`]),
/// each the host's own, bound in. These and no others: none of them reaches
/// hardware, and `tty` is whatever terminal the process that opens it has.
pub const DEVICE_NODES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];

/// The links of a box's device directory: name, then what it points to.
pub const DEVICE_LINKS: [(&str, &str); 6] = [
    ("fd", "/proc/self/fd"),
    ("stdin", "/proc/self/fd/0"),
    ("stdout", "/proc/self/fd/1"),
    ("stderr", "/proc/self/fd/2"),
    ("ptmx", "pts/ptmx"),
    ("core", "/proc/kcore"),
];

/// The name, in the device directory, of the terminal the daemon gave a box
/// ([`plan_console`]): the box's console. Not made for any other box.
pub const DEVICE_CONSOLE: &str = "console";

/// How the box's own instance of the terminal filesystem is mounted at
/// `pts`: option, then value. The box's terminals are its own, at most this
/// many, and any process of the box may open a new one.
pub const DEVICE_PTS_OPTIONS: [(&str, &str); 3] =
    [("mode", "620"), ("ptmxmode", "666"), ("max", "1024")];

/// An already-open source in the daemon's table for this launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct SourceId(pub u32);

/// What is mounted at a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum MountKind {
    /// A bind of an open source.
    Bind {
        /// The source in the daemon's table.
        source: SourceId,
        /// Whether the box may write through it.
        read_only: bool,
        /// Whether on-disk ids are shown through the box's mount id map.
        idmapped: bool,
    },
    /// A fresh tmpfs with the given mode on its root.
    Tmpfs {
        /// The permission bits of the mount's root directory.
        mode: u16,
    },
    /// A fresh procfs for the box's pid namespace.
    Proc,
    /// The box's device directory: a tmpfs holding [`DEVICE_NODES`],
    /// [`DEVICE_LINKS`], the box's own terminals at `pts`
    /// ([`DEVICE_PTS_OPTIONS`]) and an empty `shm`.
    Devices,
    /// The box's own cgroup, read-only: the cgroup filesystem as the box's
    /// cgroup namespace shows it, whose root is the cgroup the box was born
    /// in. The box reads its own limits there and reaches no other cgroup.
    Cgroup,
}

/// One requested mount.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(
    verus_keep_ghost,
    verus_verify,
    verifier::allow(autoderive_clone_without_spec)
)]
pub struct MountRequest {
    /// Where in the box it goes.
    pub target: BoxPath,
    /// What goes there.
    pub kind: MountKind,
}

/// Why a set of requests cannot be planned.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    verus_keep_ghost,
    verus_verify,
    verifier::allow(autoderive_clone_without_spec)
)]
pub enum MountError {
    /// A request names the box's root, which the launcher builds itself.
    TargetIsRoot,
    /// Two requests name this target.
    DuplicateTarget(BoxPath),
    /// A bind at this target asks for the mount id map, and the box's
    /// identity has none.
    IdmappedWithoutMountMap(BoxPath),
    /// There are more than [`MAX_MOUNTS`] requests.
    TooManyMounts,
    /// This target is one of the [`DEVICE_LINKS`] of a device directory
    /// among the requests, or lies below one.
    DeviceLinkTaken(BoxPath),
    /// This target lies below a file of a device directory among the
    /// requests ([`DEVICE_NODES`]) or below its `pts`, where no directory
    /// can be made. What lies below its console is [`plan_console`]'s.
    BelowDeviceFile(BoxPath),
}

/// The mounts of a box, in the order the shell makes them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    verus_keep_ghost,
    verus_verify,
    verifier::allow(autoderive_clone_without_spec)
)]
pub struct MountPlan {
    steps: Vec<MountRequest>,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl MountPlan {
    /// The mounts, first to last.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result@ == plan_steps(*self),
    ))]
    pub fn steps(&self) -> &[MountRequest] {
        self.steps.as_slice()
    }
}

/// The most links one root may have.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_LINKS: usize = 64;

/// The most bytes a link may point to: what the kernel takes as one path.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_LINK_TEXT: usize = 4095;

/// One requested link of a box's root.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    verus_keep_ghost,
    verus_verify,
    verifier::allow(autoderive_clone_without_spec)
)]
pub struct LinkRequest {
    /// Where in the box it is: a name directly in the root.
    pub place: BoxPath,
    /// What it points to, as the box's programs will read it.
    pub text: Vec<u8>,
}

/// Why a set of links cannot be planned.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    verus_keep_ghost,
    verus_verify,
    verifier::allow(autoderive_clone_without_spec)
)]
pub enum LinkError {
    /// There are more than [`MAX_LINKS`] links.
    TooManyLinks,
    /// A link at this place is not a name directly in the box's root.
    NotInTheRoot(BoxPath),
    /// The link at this place points to nothing, to more than
    /// [`MAX_LINK_TEXT`] bytes, or to bytes that hold a NUL.
    BadText(BoxPath),
    /// A mount is at this link's place or below it.
    MountUnderLink(BoxPath),
    /// Two links are at this place.
    DuplicateLink(BoxPath),
}

/// The links of a box's root, as they were asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    verus_keep_ghost,
    verus_verify,
    verifier::allow(autoderive_clone_without_spec)
)]
pub struct LinkPlan {
    links: Vec<LinkRequest>,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl LinkPlan {
    /// The links, in the order they were asked for.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result@ == plan_links_of(*self),
    ))]
    pub fn links(&self) -> &[LinkRequest] {
        self.links.as_slice()
    }
}

/// Whether `text` is what a link may point to.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // Not empty, no NUL, and no longer than a link's text may be: these
        // and nothing else.
        result == (text_is_plain(text@) && text@.len() <= MAX_LINK_TEXT),
))]
fn text_can_be_written(text: &[u8]) -> bool {
    if text.is_empty() || text.len() > MAX_LINK_TEXT {
        return false;
    }
    let mut index = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= text.len(),
            forall|i: int| 0 <= i < index ==> #[trigger] text@[i] != 0u8,
        decreases
            text.len() - index,
    ))]
    while index < text.len() {
        if text[index] == 0 {
            return false;
        }
        index += 1;
    }
    true
}

/// Checks the links asked for a root against the root's `mounts`.
///
/// THEOREM M6: every link of the plan is a name directly in the box's root;
/// no mount of `mounts` is at that name or below it; no two links share a
/// name; and what each points to is not empty and holds no NUL
/// (`links_are_sound`). The plan's links are the requests, in the order
/// asked for: none is added, dropped or changed. So the shell makes the
/// links in a root whose mounts none of them can redirect
/// (`theorem_no_mount_is_reached_through_a_link`). The links of a device
/// directory are not requests: they are six fixed names in it
/// ([`DEVICE_LINKS`]), and [`plan_mounts`] refuses a mount at or below one.
///
/// # Errors
///
/// Returns the [`LinkError`] for the first rule the first offending request
/// breaks, in the order asked for.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(plan) => {
                &&& links_are_sound(plan_links_of(plan), plan_steps(*mounts))
                &&& plan_links_of(plan) == requests@
            },
            Err(_) => true,
        },
        // A refusal for the number of links is for that.
        result == Err::<LinkPlan, LinkError>(LinkError::TooManyLinks) ==> requests@.len() > MAX_LINKS,
        requests@.len() > MAX_LINKS ==> result is Err,
        // Links are refused only for a rule they break: sound links, few
        // enough and each of a text short enough, are planned.
        result is Err ==> !(requests@.len() <= MAX_LINKS
            && links_are_sound(requests@, plan_steps(*mounts))
            && texts_fit(requests@)),
))]
pub fn plan_links(requests: Vec<LinkRequest>, mounts: &MountPlan) -> Result<LinkPlan, LinkError> {
    if requests.len() > MAX_LINKS {
        return Err(LinkError::TooManyLinks);
    }
    let steps = mounts.steps();
    let mut index = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= requests.len(),
            steps@ == plan_steps(*mounts),
            forall|i: int| 0 <= i < index ==> place_of(#[trigger] requests@[i]).len() == 1,
            forall|i: int, k: int|
                0 <= i < index && 0 <= k < steps@.len() ==> !#[trigger] mount_is_under(
                    steps@[k],
                    requests@[i],
                ),
            forall|i: int, j: int|
                0 <= i < j < index ==> place_of(#[trigger] requests@[i]) != place_of(
                    #[trigger] requests@[j],
                ),
            forall|i: int| 0 <= i < index ==> text_is_plain((#[trigger] requests@[i]).text@),
        decreases
            requests.len() - index,
    ))]
    while index < requests.len() {
        let request = &requests[index];
        if request.place.depth() != 1 {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(place_of(requests@[index as int]).len() != 1);
            }
            return Err(LinkError::NotInTheRoot(request.place.clone()));
        }
        if !text_can_be_written(request.text.as_slice()) {
            #[cfg(verus_keep_ghost)]
            proof! {
                let at = index as int;
                if text_is_plain(requests@[at].text@) {
                    // Plain, and refused: it is too long, and it is one of
                    // the requests.
                    assert(0 <= at < requests@.len() && requests@[at].text@.len() > MAX_LINK_TEXT);
                    assert(!texts_fit(requests@));
                } else {
                    assert(!links_are_sound(requests@, plan_steps(*mounts)));
                }
            }
            return Err(LinkError::BadText(request.place.clone()));
        }
        let mut step = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                step <= steps.len(),
                index < requests.len(),
                steps@ == plan_steps(*mounts),
                forall|k: int|
                    0 <= k < step ==> !#[trigger] mount_is_under(steps@[k], requests@[index as int]),
            decreases
                steps.len() - step,
        ))]
        while step < steps.len() {
            if steps[step]
                .target
                .starts_with_the_first_name_of(&requests[index].place)
            {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(mount_is_under(steps@[step as int], requests@[index as int]));
                    assert(!links_are_sound(requests@, plan_steps(*mounts)));
                }
                return Err(LinkError::MountUnderLink(requests[index].place.clone()));
            }
            step += 1;
        }
        let mut earlier = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                earlier <= index,
                index < requests.len(),
                place_of(requests@[index as int]).len() == 1,
                forall|i: int| 0 <= i < index ==> place_of(#[trigger] requests@[i]).len() == 1,
                forall|j: int|
                    0 <= j < earlier ==> place_of(#[trigger] requests@[j]) != place_of(
                        requests@[index as int],
                    ),
            decreases
                index - earlier,
        ))]
        while earlier < index {
            if requests[earlier]
                .place
                .starts_with_the_first_name_of(&requests[index].place)
            {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(place_of(requests@[earlier as int]) =~= place_of(requests@[index as int]));
                    assert(!links_are_sound(requests@, plan_steps(*mounts)));
                }
                return Err(LinkError::DuplicateLink(requests[index].place.clone()));
            }
            earlier += 1;
        }
        index += 1;
    }
    Ok(LinkPlan { links: requests })
}

/// Why a box given a terminal cannot have it as its console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ConsoleError {
    /// The plan has no device directory at `/dev` to make the console in.
    NoDeviceDirectory,
    /// A step of the plan is at `/dev/console` or below it.
    ConsoleTaken,
}

/// Where, in `mounts`, the console of a box goes: the terminal the daemon
/// made for the box and gave it as its streams (`given_terminal`).
///
/// A terminal the daemon made lives in the daemon's terminal filesystem,
/// which the box's own instance at `/dev/pts` does not show. So the box
/// would hold a terminal with no name: `ttyname` fails on it, and a
/// program that opens its terminal by name cannot. The console is that
/// name: the given terminal, bound at `console` in the box's device
/// directory, as minimal's boxes have had it.
///
/// THEOREM M7: a box given a terminal has it at `/dev/console`, or it is
/// not launched. When `given_terminal`, the answer is `Some(at)`, where
/// step `at` is the plan's device directory ([`MountKind::Devices`]) at
/// `/dev` and no step's target is `/dev/console` or below it
/// (`console_is_sound`); or it is a refusal. A plan that already has
/// something at `/dev/console` is refused, not overridden: the console
/// is the box's terminal or nothing. Without a given terminal the answer is
/// `None` whatever the plan, and the box is launched as it was. With M3, no
/// mount of the plan hides the console made in that step
/// (`theorem_nothing_hides_the_console`).
///
/// # Errors
///
/// [`ConsoleError::ConsoleTaken`] for the first step at `/dev/console` or
/// below it, in plan order; else [`ConsoleError::NoDeviceDirectory`] when
/// no step is the device directory at `/dev`.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(Some(at)) => given_terminal && console_is_sound(plan_steps(*mounts), at as int),
            Ok(None) => !given_terminal,
            Err(_) => given_terminal,
        },
        // A refusal is for its cause: a step of the plan is at the console
        // or below it, or no step of the plan is the device directory.
        result == Err::<Option<usize>, ConsoleError>(ConsoleError::ConsoleTaken) ==> exists|k: int|
            0 <= k < plan_steps(*mounts).len() && path_starts_with(
                target_of(#[trigger] plan_steps(*mounts)[k]),
                console(),
            ),
        result == Err::<Option<usize>, ConsoleError>(ConsoleError::NoDeviceDirectory) ==> forall|k: int|
            0 <= k < plan_steps(*mounts).len() ==> !((#[trigger] plan_steps(*mounts)[k]).kind
                == MountKind::Devices && target_of(plan_steps(*mounts)[k]) == device_directory()),
))]
pub fn plan_console(
    mounts: &MountPlan,
    given_terminal: bool,
) -> Result<Option<usize>, ConsoleError> {
    if !given_terminal {
        return Ok(None);
    }
    // `dev` and `console`, byte by byte.
    let directory: [u8; 3] = [100, 101, 118];
    let name: [u8; 7] = [99, 111, 110, 115, 111, 108, 101];
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(directory@ =~= device_directory_name());
        assert(name@ =~= console_name());
    }
    let steps = mounts.steps();
    let mut found: Option<usize> = None;
    let mut index = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            given_terminal,
            index <= steps.len(),
            steps@ == plan_steps(*mounts),
            directory@ == device_directory_name(),
            name@ == console_name(),
            forall|k: int|
                0 <= k < index ==> !path_starts_with(target_of(#[trigger] steps@[k]), console()),
            match found {
                Some(at) => {
                    &&& at < index
                    &&& steps@[at as int].kind == MountKind::Devices
                    &&& target_of(steps@[at as int]) == device_directory()
                },
                None => forall|k: int|
                    0 <= k < index ==> !((#[trigger] steps@[k]).kind == MountKind::Devices
                        && target_of(steps@[k]) == device_directory()),
            },
        decreases
            steps.len() - index,
    ))]
    while index < steps.len() {
        let target = &steps[index].target;
        let in_the_directory = target.has_name_at(0, directory.as_slice());
        if in_the_directory && target.has_name_at(1, name.as_slice()) {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(path_starts_with(target_of(steps@[index as int]), console()));
            }
            return Err(ConsoleError::ConsoleTaken);
        }
        if in_the_directory
            && target.depth() == 1
            && matches!(steps[index].kind, MountKind::Devices)
        {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(target_of(steps@[index as int]) =~= device_directory());
            }
            found = Some(index);
        }
        index += 1;
    }
    match found {
        Some(at) => Ok(Some(at)),
        None => Err(ConsoleError::NoDeviceDirectory),
    }
}

/// How many leading components of step `at`'s target must be there already
/// when the launch reaches it. A component after those may be created when
/// it is missing; one of those never is.
///
/// A missing component is made only in a filesystem the launch made empty
/// for the box: the root, a tmpfs, the device directory. A bind shows a
/// directory of the host's, and a mount point made there would be a
/// directory or a file added to the host.
///
/// THEOREM M8: nothing is created below a mount the launch did not make.
/// The answer for step `at` is `Some(present)`, where `present` is as
/// `must_exist_is` says: none when no step's target is above the target;
/// else the length of the nearest such step's target when that step is a
/// tmpfs or the device directory; else the target's whole length, so that
/// nothing of it is created. For a plan that [`plan_mounts`] made, that
/// number is the only one (`theorem_what_must_exist_is_decided`), no step
/// above the target has its own target among what may be created, and a
/// target that lies in a bind, a procfs or a cgroup filesystem is created
/// nowhere (`theorem_nothing_is_created_below_a_bind`). `None` is for an
/// `at` that is no step of the plan.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Some(present) => must_exist_is(plan_steps(*mounts), at as int, present as int),
            None => at >= plan_steps(*mounts).len(),
        },
))]
pub fn components_that_must_exist(mounts: &MountPlan, at: usize) -> Option<usize> {
    let steps = mounts.steps();
    if at >= steps.len() {
        return None;
    }
    let target = &steps[at].target;
    let mut nearest: Option<usize> = None;
    let mut index = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= steps.len(),
            at < steps.len(),
            steps@ == plan_steps(*mounts),
            *target == steps@[at as int].target,
            match nearest {
                Some(k) => {
                    &&& k < index
                    &&& lies_inside(steps@, at as int, k as int)
                    &&& forall|j: int|
                        0 <= j < index && #[trigger] lies_inside(steps@, at as int, j)
                            ==> target_of(steps@[j]).len() <= target_of(steps@[k as int]).len()
                },
                None => forall|j: int|
                    0 <= j < index ==> !#[trigger] lies_inside(steps@, at as int, j),
            },
        decreases
            steps.len() - index,
    ))]
    while index < steps.len() {
        let above = &steps[index].target;
        if target.is_strictly_below(above) {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(lies_inside(steps@, at as int, index as int));
            }
            let nearer = match nearest {
                Some(k) => above.depth() > steps[k].target.depth(),
                None => true,
            };
            if nearer {
                nearest = Some(index);
            }
        } else {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(!lies_inside(steps@, at as int, index as int));
            }
        }
        index += 1;
    }
    match nearest {
        None => Some(0),
        Some(k) => {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(nearest_above(steps@, at as int, k as int));
            }
            match steps[k].kind {
                MountKind::Tmpfs { .. } | MountKind::Devices => Some(steps[k].target.depth()),
                MountKind::Bind { .. } | MountKind::Proc | MountKind::Cgroup => {
                    Some(target.depth())
                }
            }
        }
    }
}

/// Orders `requests` for a box whose identity `has_mount_map` or not (see
/// [`crate::ids::IdPlan::mount_uid_map`]).
///
/// THEOREM M1: the plan's steps are the requests: each one is among the
/// steps as many times as it was asked for, so nothing is added, dropped or
/// changed (`same_requests`).
///
/// THEOREM M2: for steps at positions `i < j`, the target at `i` is not
/// strictly below the target at `j`. A mount is made before every mount
/// inside it, so no mount is hidden by a later one above it.
///
/// THEOREM M3: no two steps share a target, and none is the box's root.
///
/// THEOREM M4: the plan is a function of the set of requests: two
/// orderings of the same requests give the same plan. For the plans that are
/// made this follows from M1 and M3
/// (`theorem_the_requests_decide_the_plan`); that a refusal names the same
/// rule whatever the order is property-tested.
///
/// THEOREM M5: if any step is an idmapped bind, `has_mount_map` was true.
///
/// THEOREM M6, for the links of a device directory: no step's target is
/// one of the [`DEVICE_LINKS`] of a device directory of the plan
/// ([`MountKind::Devices`], wherever it is) or lies below one
/// (`device_links_are_free`, with
/// `theorem_no_mount_is_reached_through_a_device_link`). That the names
/// refused are those of [`DEVICE_LINKS`] is tested.
///
/// M1, M2, M3, M5 and this part of M6 are a Verus contract on this function
/// (`same_requests`, `plan_is_sound` and `device_links_are_free`, with
/// `theorem_parents_are_mounted_first` and `theorem_no_target_twice` reading
/// M2 and M3 off it), for any number of requests. The sort is
/// written out below so that its order is proved, not assumed of a library.
///
/// # Errors
///
/// Returns the [`MountError`] for the first rule broken, in target order;
/// [`MountError::DeviceLinkTaken`] only when no other rule is broken, and
/// [`MountError::BelowDeviceFile`] only when none of those is.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Ok(plan) => {
                &&& plan_is_sound(plan_steps(plan), has_mount_map)
                // M1.
                &&& same_requests(plan_steps(plan), requests@)
                &&& plan_steps(plan).len() == requests@.len()
                // M6, for the links of a device directory.
                &&& device_links_are_free(plan_steps(plan))
            },
            Err(_) => true,
        },
        (result matches Err(MountError::DeviceLinkTaken(_))) ==> one_is_at_a_device_link(requests@),
        // A refusal for the number of mounts is for that.
        result == Err::<MountPlan, MountError>(MountError::TooManyMounts) ==> requests@.len() > MAX_MOUNTS,
        requests@.len() > MAX_MOUNTS ==> result is Err,
        // Each other refusal is for its cause, among the requests as they
        // were asked.
        result == Err::<MountPlan, MountError>(MountError::TargetIsRoot) ==> one_is_for_the_root(
            requests@,
        ),
        (result matches Err(MountError::DuplicateTarget(_))) ==> two_share_a_target(requests@),
        (result matches Err(MountError::IdmappedWithoutMountMap(_))) ==> !has_mount_map
            && one_is_idmapped(requests@),
))]
pub fn plan_mounts(
    requests: Vec<MountRequest>,
    has_mount_map: bool,
) -> Result<MountPlan, MountError> {
    if requests.len() > MAX_MOUNTS {
        return Err(MountError::TooManyMounts);
    }
    // Target order puts a path before everything below it (P3). Two requests
    // for one target end up next to each other, whatever their kinds, and are
    // refused below before either's kind is looked at, so the outcome does
    // not depend on which of the two came first (M4).
    let steps = sort_by_target(requests);
    let mut index = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            index <= steps.len(),
            sorted_by_target(steps@),
            same_requests(steps@, requests@),
            steps@.len() == requests@.len(),
            forall|k: int| 0 <= k < index ==> target_of(#[trigger] steps@[k]).len() > 0,
            forall|k: int| 0 <= k < index && k + 1 < steps@.len()
                ==> target_of(#[trigger] steps@[k]) != target_of(steps@[k + 1]),
            forall|k: int| 0 <= k < index
                ==> (kind_is_idmapped((#[trigger] steps@[k]).kind) ==> has_mount_map),
        decreases
            steps.len() - index,
    ))]
    while index < steps.len() {
        let request = &steps[index];
        if request.target.is_root() {
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_at_is_among(steps@, index as int);
                let p = lemma_among_is_at(requests@, steps@[index as int]);
                assert(target_of(requests@[p]).len() == 0);
            }
            return Err(MountError::TargetIsRoot);
        }
        if index + 1 < steps.len() {
            match steps[index + 1].target.order(&request.target) {
                Ordering::Equal => {
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        let (here, next) = (steps@[index as int], steps@[index as int + 1]);
                        if here == next {
                            lemma_at_two_is_among_twice(steps@, index as int, index as int + 1);
                            let at = lemma_among_twice_is_at_two(requests@, here);
                            assert(target_of(requests@[at.0]) == target_of(requests@[at.1]));
                        } else {
                            lemma_at_is_among(steps@, index as int);
                            lemma_at_is_among(steps@, index as int + 1);
                            let a = lemma_among_is_at(requests@, here);
                            let b = lemma_among_is_at(requests@, next);
                            assert(a != b);
                            assert(target_of(requests@[a]) == target_of(requests@[b]));
                        }
                    }
                    return Err(MountError::DuplicateTarget(request.target.clone()));
                }
                Ordering::Less | Ordering::Greater => {
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        lemma_path_lt_is_irreflexive(target_of(steps@[index as int]));
                    }
                }
            }
        }
        match request.kind {
            MountKind::Bind { idmapped, .. } => {
                if idmapped && !has_mount_map {
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        lemma_at_is_among(steps@, index as int);
                        let p = lemma_among_is_at(requests@, steps@[index as int]);
                        assert(kind_is_idmapped(requests@[p].kind));
                    }
                    return Err(MountError::IdmappedWithoutMountMap(request.target.clone()));
                }
            }
            MountKind::Tmpfs { .. } | MountKind::Proc | MountKind::Devices | MountKind::Cgroup => {}
        }
        index += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|i: int, j: int| 0 <= i < j < steps@.len() implies path_lt(
            target_of(#[trigger] steps@[i]),
            target_of(#[trigger] steps@[j]),
        ) by {
            lemma_distinct_neighbours_increase(steps@, i, j);
        }
    }
    if let Some(taken) = step_at_a_device_link(steps.as_slice()) {
        #[cfg(verus_keep_ghost)]
        proof! {
            let directory = choose|i: int|
                0 <= i < steps@.len() && (#[trigger] steps@[i]).kind == MountKind::Devices
                    && at_a_device_link(target_of(steps@[taken as int]), target_of(steps@[i]));
            lemma_at_is_among(steps@, directory);
            lemma_at_is_among(steps@, taken as int);
            let i = lemma_among_is_at(requests@, steps@[directory]);
            let k = lemma_among_is_at(requests@, steps@[taken as int]);
            assert(requests@[i].kind == MountKind::Devices && at_a_device_link(
                target_of(requests@[k]),
                target_of(requests@[i]),
            ));
        }
        return Err(MountError::DeviceLinkTaken(steps[taken].target.clone()));
    }
    if let Some(below) = step_below_a_device_file(steps.as_slice()) {
        return Err(MountError::BelowDeviceFile(steps[below].target.clone()));
    }
    Ok(MountPlan { steps })
}

/// Whether `target` lies below a file of the device directory at
/// `directory`, or below its `pts`: it is at least two names below
/// `directory`, and the first of them is a device file's or `pts`.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        true,
))]
fn is_below_a_device_file(target: &BoxPath, directory: &BoxPath) -> bool {
    if !target.is_strictly_below(directory) {
        return false;
    }
    let next = directory.depth();
    if target.depth() - next < 2 {
        return false;
    }
    // `null`, `zero`, `full`, `random`, `urandom`, `tty` and `pts`, byte
    // by byte.
    let null: [u8; 4] = [110, 117, 108, 108];
    let zero: [u8; 4] = [122, 101, 114, 111];
    let full: [u8; 4] = [102, 117, 108, 108];
    let random: [u8; 6] = [114, 97, 110, 100, 111, 109];
    let urandom: [u8; 7] = [117, 114, 97, 110, 100, 111, 109];
    let tty: [u8; 3] = [116, 116, 121];
    let pts: [u8; 3] = [112, 116, 115];
    target.has_name_at(next, null.as_slice())
        || target.has_name_at(next, zero.as_slice())
        || target.has_name_at(next, full.as_slice())
        || target.has_name_at(next, random.as_slice())
        || target.has_name_at(next, urandom.as_slice())
        || target.has_name_at(next, tty.as_slice())
        || target.has_name_at(next, pts.as_slice())
}

/// The first step below a file of a device directory of `steps` or below
/// its `pts`, for the first such directory in plan order; `None` when no
/// step is. Which names these are is tested, not proved.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Some(below) => below < steps@.len(),
            None => true,
        },
))]
fn step_below_a_device_file(steps: &[MountRequest]) -> Option<usize> {
    let mut devices = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            devices <= steps.len(),
        decreases
            steps.len() - devices,
    ))]
    while devices < steps.len() {
        if matches!(steps[devices].kind, MountKind::Devices) {
            let mut target = 0;
            #[cfg_attr(verus_keep_ghost, verus_spec(
                invariant
                    target <= steps.len(),
                    devices < steps.len(),
                decreases
                    steps.len() - target,
            ))]
            while target < steps.len() {
                if is_below_a_device_file(&steps[target].target, &steps[devices].target) {
                    return Some(target);
                }
                target += 1;
            }
        }
        devices += 1;
    }
    None
}

/// Whether `target` is a link of the device directory at `directory`, or
/// lies below one.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result == at_a_device_link(path_view(*target), path_view(*directory)),
))]
fn is_at_a_device_link(target: &BoxPath, directory: &BoxPath) -> bool {
    if !target.is_strictly_below(directory) {
        return false;
    }
    // `fd`, `stdin`, `stdout`, `stderr`, `ptmx` and `core`, byte by byte.
    let fd: [u8; 2] = [102, 100];
    let stdin: [u8; 5] = [115, 116, 100, 105, 110];
    let stdout: [u8; 6] = [115, 116, 100, 111, 117, 116];
    let stderr: [u8; 6] = [115, 116, 100, 101, 114, 114];
    let ptmx: [u8; 4] = [112, 116, 109, 120];
    let core: [u8; 4] = [99, 111, 114, 101];
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(fd@ =~= Seq::<u8>::empty().push(102u8).push(100u8));
        assert(stdin@ =~= Seq::<u8>::empty().push(115u8).push(116u8).push(100u8).push(105u8).push(
            110u8,
        ));
        assert(stdout@ =~= Seq::<u8>::empty().push(115u8).push(116u8).push(100u8).push(111u8).push(
            117u8,
        ).push(116u8));
        assert(stderr@ =~= Seq::<u8>::empty().push(115u8).push(116u8).push(100u8).push(101u8).push(
            114u8,
        ).push(114u8));
        assert(ptmx@ =~= Seq::<u8>::empty().push(112u8).push(116u8).push(109u8).push(120u8));
        assert(core@ =~= Seq::<u8>::empty().push(99u8).push(111u8).push(114u8).push(101u8));
    }
    let next = directory.depth();
    target.has_name_at(next, fd.as_slice())
        || target.has_name_at(next, stdin.as_slice())
        || target.has_name_at(next, stdout.as_slice())
        || target.has_name_at(next, stderr.as_slice())
        || target.has_name_at(next, ptmx.as_slice())
        || target.has_name_at(next, core.as_slice())
}

/// The first step that is at a link of a device directory of `steps` or
/// below one, for the first such directory in plan order; `None` when no
/// step is.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        match result {
            Some(taken) => taken < steps@.len() && exists|i: int|
                0 <= i < steps@.len() && (#[trigger] steps@[i]).kind == MountKind::Devices
                    && at_a_device_link(target_of(steps@[taken as int]), target_of(steps@[i])),
            None => device_links_are_free(steps@),
        },
))]
fn step_at_a_device_link(steps: &[MountRequest]) -> Option<usize> {
    let mut directory = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            directory <= steps.len(),
            forall|i: int, k: int|
                0 <= i < directory && 0 <= k < steps@.len() && (#[trigger] steps@[i]).kind
                    == MountKind::Devices ==> !at_a_device_link(
                    target_of(#[trigger] steps@[k]),
                    target_of(steps@[i]),
                ),
        decreases
            steps.len() - directory,
    ))]
    while directory < steps.len() {
        if matches!(steps[directory].kind, MountKind::Devices) {
            let mut index = 0;
            #[cfg_attr(verus_keep_ghost, verus_spec(
                invariant
                    index <= steps.len(),
                    directory < steps.len(),
                    steps@[directory as int].kind == MountKind::Devices,
                    forall|k: int|
                        0 <= k < index ==> !at_a_device_link(
                            target_of(#[trigger] steps@[k]),
                            target_of(steps@[directory as int]),
                        ),
                decreases
                    steps.len() - index,
            ))]
            while index < steps.len() {
                if is_at_a_device_link(&steps[index].target, &steps[directory].target) {
                    return Some(index);
                }
                index += 1;
            }
        }
        directory += 1;
    }
    None
}

/// Where `target` goes in `sorted`: after every step whose target sorts
/// before it.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result <= sorted@.len(),
        forall|k: int|
            0 <= k < result ==> path_lt(target_of(#[trigger] sorted@[k]), path_view(*target)),
        result < sorted@.len() ==> path_le(path_view(*target), target_of(sorted@[result as int])),
))]
fn insertion_point(sorted: &[MountRequest], target: &BoxPath) -> usize {
    let mut at = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            at <= sorted.len(),
            forall|k: int|
                0 <= k < at ==> path_lt(target_of(#[trigger] sorted@[k]), path_view(*target)),
        decreases
            sorted.len() - at,
    ))]
    while at < sorted.len() {
        match sorted[at].target.order(target) {
            Ordering::Less => {}
            Ordering::Equal | Ordering::Greater => return at,
        }
        at += 1;
    }
    at
}

/// The requests in target order: an insertion sort written out, so that the
/// order it leaves is proved and not assumed of a library.
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        sorted_by_target(result@),
        // M1: the sort moves the requests and does nothing else to them.
        same_requests(result@, requests@),
        result@.len() == requests@.len(),
))]
fn sort_by_target(requests: Vec<MountRequest>) -> Vec<MountRequest> {
    let mut rest = requests;
    let mut sorted: Vec<MountRequest> = Vec::new();
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            sorted_by_target(sorted@),
            forall|request: MountRequest|
                times_in(sorted@, request) + times_in(rest@, request)
                    == #[trigger] times_in(requests@, request),
            sorted@.len() + rest@.len() == requests@.len(),
        decreases
            rest@.len(),
    ))]
    while !rest.is_empty() {
        #[cfg(verus_keep_ghost)]
        proof! {
            // What is about to be taken off the end, counted where it is.
            let all = rest@;
            assert(all =~= all.drop_last().push(all.last()));
            assert forall|other: MountRequest|
                #[trigger] times_in(all, other) == times_in(all.drop_last(), other) + if all.last() == other {
                    1nat
                } else {
                    0nat
                } by {
                lemma_one_more_at_the_end(all.drop_last(), all.last(), other);
            }
        }
        let Some(request) = rest.pop() else {
            // Not reached: the loop runs only while a request is left.
            return sorted;
        };
        let at = insertion_point(sorted.as_slice(), &request.target);
        #[cfg(verus_keep_ghost)]
        proof! {
            let before = sorted@;
            let after = before.insert(at as int, request);
            assert forall|other: MountRequest|
                #[trigger] times_in(after, other) == times_in(before, other) + if request == other {
                    1nat
                } else {
                    0nat
                } by {
                lemma_one_more_anywhere(before, at as int, request, other);
            }
            assert forall|i: int, j: int| 0 <= i < j < after.len() implies path_le(
                target_of(#[trigger] after[i]),
                target_of(#[trigger] after[j]),
            ) by {
                if i < at && j > at {
                    assert(after[i] == before[i] && after[j] == before[j - 1]);
                } else if i == at && j > at {
                    assert(after[j] == before[j - 1]);
                    lemma_path_le_is_transitive(
                        target_of(request),
                        target_of(before[at as int]),
                        target_of(before[j - 1]),
                    );
                } else if i > at {
                    assert(after[i] == before[i - 1] && after[j] == before[j - 1]);
                }
            }
        }
        sorted.insert(at, request);
    }
    sorted
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        ConsoleError, DEVICE_CONSOLE, DEVICE_LINKS, DEVICE_NODES, LinkError, LinkRequest,
        MAX_LINK_TEXT, MAX_LINKS, MAX_MOUNTS, MountError, MountKind, MountRequest, SourceId,
        components_that_must_exist, plan_console, plan_links, plan_mounts,
    };
    use crate::path::BoxPath;
    use crate::path::tests::any_box_path;

    fn at(path: &[u8], kind: MountKind) -> MountRequest {
        MountRequest {
            target: BoxPath::parse(path).unwrap(),
            kind,
        }
    }

    fn bind(source: u32, idmapped: bool) -> MountKind {
        MountKind::Bind {
            source: SourceId(source),
            read_only: false,
            idmapped,
        }
    }

    #[test]
    fn a_mount_comes_before_the_mounts_inside_it() {
        let plan = plan_mounts(
            vec![
                at(b"/run/.minimal", bind(2, false)),
                at(b"/tmp", MountKind::Tmpfs { mode: 0o1777 }),
                at(b"/run", bind(1, false)),
                at(b"/proc", MountKind::Proc),
            ],
            false,
        )
        .unwrap();
        let targets: Vec<Vec<u8>> = plan.steps().iter().map(|s| s.target.render()).collect();
        assert_eq!(
            targets,
            [
                b"/proc".to_vec(),
                b"/run".to_vec(),
                b"/run/.minimal".to_vec(),
                b"/tmp".to_vec()
            ]
        );
    }

    #[test]
    fn a_target_named_twice_is_refused() {
        let twice = vec![at(b"/run", bind(1, false)), at(b"/run", MountKind::Proc)];
        assert_eq!(
            plan_mounts(twice, false),
            Err(MountError::DuplicateTarget(
                BoxPath::parse(b"/run").unwrap()
            ))
        );
    }

    /// As many mounts as [`MAX_MOUNTS`] are planned, and one more is not.
    #[test]
    fn a_box_has_a_bounded_number_of_mounts() {
        let named = |count: usize| -> Vec<MountRequest> {
            (0..count)
                .map(|index| at(format!("/m{index}").as_bytes(), MountKind::Proc))
                .collect()
        };
        assert_eq!(
            plan_mounts(named(MAX_MOUNTS), false).map(|plan| plan.steps().len()),
            Ok(MAX_MOUNTS)
        );
        assert_eq!(
            plan_mounts(named(MAX_MOUNTS + 1), false),
            Err(MountError::TooManyMounts)
        );
    }

    #[test]
    fn the_root_is_not_a_mount_target() {
        let requests = vec![at(b"/", MountKind::Tmpfs { mode: 0o755 })];
        assert_eq!(plan_mounts(requests, false), Err(MountError::TargetIsRoot));
    }

    #[test]
    fn an_idmapped_bind_needs_a_mount_map() {
        let requests = vec![at(b"/home", bind(1, true))];
        assert_eq!(
            plan_mounts(requests.clone(), false),
            Err(MountError::IdmappedWithoutMountMap(
                BoxPath::parse(b"/home").unwrap()
            ))
        );
        assert!(plan_mounts(requests, true).is_ok());
    }

    fn link(place: &[u8], text: &[u8]) -> LinkRequest {
        LinkRequest {
            place: BoxPath::parse(place).unwrap(),
            text: text.to_vec(),
        }
    }

    /// The root of a box as minimal lays it out: the system's programs
    /// bound at `/usr`, and the three names a program is started through.
    #[test]
    fn the_links_of_a_root_are_planned_as_asked() {
        let mounts = plan_mounts(
            vec![
                at(b"/usr", bind(0, false)),
                at(b"/proc", MountKind::Proc),
                at(b"/run/.minimal", bind(1, false)),
            ],
            false,
        )
        .unwrap();
        let asked = vec![
            link(b"/lib64", b"/usr/lib"),
            link(b"/bin", b"/usr/bin"),
            link(b"/lib", b"usr/lib"),
        ];
        let plan = plan_links(asked.clone(), &mounts).unwrap();
        assert_eq!(plan.links(), asked.as_slice());
    }

    #[test]
    fn a_link_is_a_name_directly_in_the_root() {
        let mounts = plan_mounts(vec![at(b"/usr", bind(0, false))], false).unwrap();
        for place in [&b"/"[..], b"/opt/bin", b"/a/b/c"] {
            assert_eq!(
                plan_links(vec![link(place, b"/usr/bin")], &mounts),
                Err(LinkError::NotInTheRoot(BoxPath::parse(place).unwrap())),
            );
        }
    }

    /// A mount at a link's name would be hidden by the link or make it
    /// impossible; a mount below it would be attached through the link.
    #[test]
    fn no_mount_is_at_a_link_or_below_one() {
        let mounts = plan_mounts(
            vec![
                at(b"/usr", bind(0, false)),
                at(b"/run/.minimal", bind(1, false)),
            ],
            false,
        )
        .unwrap();
        for place in [&b"/usr"[..], b"/run"] {
            assert_eq!(
                plan_links(
                    vec![link(b"/bin", b"/usr/bin"), link(place, b"/tmp")],
                    &mounts
                ),
                Err(LinkError::MountUnderLink(BoxPath::parse(place).unwrap())),
            );
        }
    }

    #[test]
    fn a_name_is_linked_once() {
        let mounts = plan_mounts(Vec::new(), false).unwrap();
        let twice = vec![link(b"/lib", b"/usr/lib"), link(b"/lib", b"/usr/lib64")];
        assert_eq!(
            plan_links(twice, &mounts),
            Err(LinkError::DuplicateLink(BoxPath::parse(b"/lib").unwrap())),
        );
    }

    #[test]
    fn what_a_link_points_to_is_bytes_the_kernel_takes() {
        let mounts = plan_mounts(Vec::new(), false).unwrap();
        let bad = |text: &[u8]| {
            assert_eq!(
                plan_links(vec![link(b"/bin", text)], &mounts),
                Err(LinkError::BadText(BoxPath::parse(b"/bin").unwrap())),
            );
        };
        bad(b"");
        bad(b"/usr\0/bin");
        bad(&vec![b'a'; MAX_LINK_TEXT + 1]);
        assert!(plan_links(vec![link(b"/bin", &vec![b'a'; MAX_LINK_TEXT])], &mounts).is_ok());
        // What it points to is not read: a link may point anywhere a box's
        // program could name, the parent of the root included.
        assert!(plan_links(vec![link(b"/bin", b"../../etc")], &mounts).is_ok());
    }

    #[test]
    fn a_root_has_a_bounded_number_of_links() {
        let mounts = plan_mounts(Vec::new(), false).unwrap();
        let named = |count: usize| -> Vec<LinkRequest> {
            (0..count)
                .map(|index| link(format!("/l{index}").as_bytes(), b"/usr"))
                .collect()
        };
        assert!(plan_links(named(MAX_LINKS), &mounts).is_ok());
        assert_eq!(
            plan_links(named(MAX_LINKS + 1), &mounts),
            Err(LinkError::TooManyLinks)
        );
    }

    /// A root as minimal lays one out: the device directory among binds,
    /// a tmpfs and a procfs, and `extra` besides.
    fn a_root_with(extra: Vec<MountRequest>) -> super::MountPlan {
        let mut requests = vec![
            at(b"/usr", bind(0, false)),
            at(b"/proc", MountKind::Proc),
            at(b"/dev", MountKind::Devices),
            at(b"/tmp", MountKind::Tmpfs { mode: 0o1777 }),
        ];
        requests.extend(extra);
        plan_mounts(requests, false).unwrap()
    }

    /// M6: a mount at a link of a device directory, or below one, is
    /// refused, wherever the directory is; the names refused are those of
    /// [`DEVICE_LINKS`] and no others.
    #[test]
    fn a_mount_at_a_link_of_the_device_directory_is_refused() {
        let with = |directory: &str, below: &str| {
            let target = format!("{directory}/{below}");
            plan_mounts(
                vec![
                    at(target.as_bytes(), MountKind::Tmpfs { mode: 0o755 }),
                    at(b"/usr", bind(0, false)),
                    at(directory.as_bytes(), MountKind::Devices),
                ],
                false,
            )
            .map_err(|error| match error {
                MountError::DeviceLinkTaken(taken) => taken.render(),
                other => panic!("{other:?}"),
            })
        };
        for (name, _) in DEVICE_LINKS {
            for directory in ["/dev", "/run/devices"] {
                assert_eq!(
                    with(directory, name).unwrap_err(),
                    format!("{directory}/{name}").into_bytes()
                );
                assert_eq!(
                    with(directory, &format!("{name}/below")).unwrap_err(),
                    format!("{directory}/{name}/below").into_bytes()
                );
            }
        }
        // The other names of the directory, and names that begin like a
        // link's, are free.
        for free in DEVICE_NODES.into_iter().chain([
            "shm",
            "pts",
            DEVICE_CONSOLE,
            "fds",
            "f",
            "stdin2",
            "cor",
        ]) {
            assert!(with("/dev", free).is_ok(), "{free}");
        }
        // A link's name is taken only directly in a device directory.
        assert!(with("/dev", "shm/fd").is_ok());
        // Nothing is planned below a file of the directory or below its
        // terminals, where the launch could make no mount point.
        for file in DEVICE_NODES.into_iter().chain(["pts"]) {
            for directory in ["/dev", "/run/devices"] {
                let below = plan_mounts(
                    vec![
                        at(format!("{directory}/{file}/x").as_bytes(), bind(0, false)),
                        at(directory.as_bytes(), MountKind::Devices),
                    ],
                    false,
                );
                assert_eq!(
                    below,
                    Err(MountError::BelowDeviceFile(
                        BoxPath::parse(format!("{directory}/{file}/x").as_bytes()).unwrap()
                    )),
                    "{directory}/{file}"
                );
            }
        }
        assert!(with("/dev", "shm/x").is_ok());
        assert!(with("/dev", "nullx/y").is_ok());
        let elsewhere = plan_mounts(
            vec![
                at(b"/dev", bind(1, false)),
                at(b"/dev/fd", bind(2, false)),
                at(b"/tmp/dev", MountKind::Devices),
            ],
            false,
        );
        assert!(elsewhere.is_ok());
    }

    /// M7: a box given a terminal has its console made in the device
    /// directory at `/dev`, whatever else is mounted beside or below it.
    #[test]
    fn a_given_terminal_is_the_console_in_the_device_directory() {
        let plan = a_root_with(vec![at(b"/dev/shm", MountKind::Tmpfs { mode: 0o1777 })]);
        let at = plan_console(&plan, true).unwrap().unwrap();
        assert_eq!(plan.steps()[at].target, BoxPath::parse(b"/dev").unwrap());
        assert_eq!(plan.steps()[at].kind, MountKind::Devices);
        assert_eq!(DEVICE_CONSOLE, "console");
    }

    /// Without a given terminal nothing changes, even with a mount at
    /// `/dev/console` or no device directory at all.
    #[test]
    fn a_box_with_no_given_terminal_has_no_console() {
        let taken = a_root_with(vec![at(b"/dev/console", bind(1, false))]);
        assert_eq!(plan_console(&taken, false), Ok(None));
        let bare = plan_mounts(vec![at(b"/usr", bind(0, false))], false).unwrap();
        assert_eq!(plan_console(&bare, false), Ok(None));
    }

    /// Something at `/dev/console`, or below it, is refused: the console is
    /// the given terminal or the box is not launched. So is a plan with no
    /// device directory at `/dev`: a bind there, a device directory
    /// elsewhere, or none.
    #[test]
    fn a_console_that_cannot_be_the_given_terminal_is_refused() {
        for taken in [&b"/dev/console"[..], b"/dev/console/below"] {
            let plan = a_root_with(vec![at(taken, MountKind::Tmpfs { mode: 0o755 })]);
            assert_eq!(
                plan_console(&plan, true),
                Err(ConsoleError::ConsoleTaken),
                "{taken:?}"
            );
        }
        // Names that merely begin like it are not it.
        let beside = a_root_with(vec![
            at(b"/dev/consoles", bind(1, false)),
            at(b"/devices/console", bind(2, false)),
        ]);
        assert!(plan_console(&beside, true).unwrap().is_some());
        let refused = |requests: Vec<MountRequest>| {
            let plan = plan_mounts(requests, false).unwrap();
            assert_eq!(
                plan_console(&plan, true),
                Err(ConsoleError::NoDeviceDirectory)
            );
        };
        refused(vec![at(b"/usr", bind(0, false))]);
        refused(vec![at(b"/dev", bind(0, false))]);
        refused(vec![at(b"/sys/dev", MountKind::Devices)]);
        refused(Vec::new());
    }

    /// What the shell decided for itself before M8: the nearest earlier
    /// step above the target, and by its kind none, its length or all.
    fn present_as_the_shell_had_it(steps: &[MountRequest], at: usize) -> usize {
        let components = steps[at].target.components();
        let above = steps[..at]
            .iter()
            .filter(|earlier| {
                let theirs = earlier.target.components();
                theirs.len() < components.len() && components.starts_with(theirs)
            })
            .max_by_key(|earlier| earlier.target.components().len());
        match above {
            None => 0,
            Some(step) if matches!(step.kind, MountKind::Tmpfs { .. } | MountKind::Devices) => {
                step.target.components().len()
            }
            Some(_) => components.len(),
        }
    }

    #[test]
    fn what_must_exist_goes_by_the_mount_a_target_lies_in() {
        let plan = plan_mounts(
            vec![
                at(b"/tmp", MountKind::Tmpfs { mode: 0o1777 }),
                at(b"/tmp/a/b", MountKind::Tmpfs { mode: 0o755 }),
                at(b"/tmp/a/b/c/d", bind(0, false)),
                at(b"/tmp/a/b/c/d/e/f", bind(1, false)),
                at(b"/usr", bind(2, false)),
                at(b"/usr/lib/x", MountKind::Tmpfs { mode: 0o755 }),
                at(b"/usr/lib/x/y", bind(3, false)),
                at(b"/proc", MountKind::Proc),
                at(b"/proc/sys/x", bind(4, false)),
                at(b"/dev", MountKind::Devices),
                at(b"/dev/mqueue/q", bind(5, false)),
                at(b"/sys/fs/cgroup", MountKind::Cgroup),
                at(b"/sys/fs/cgroup/x", bind(6, false)),
                at(b"/a/b/c", bind(7, false)),
            ],
            false,
        )
        .unwrap();
        let present = |path: &[u8]| {
            let target = BoxPath::parse(path).unwrap();
            let at = plan
                .steps()
                .iter()
                .position(|step| step.target == target)
                .unwrap();
            components_that_must_exist(&plan, at)
        };
        // In the root: everything may be created.
        assert_eq!(present(b"/tmp"), Some(0));
        assert_eq!(present(b"/a/b/c"), Some(0));
        assert_eq!(present(b"/sys/fs/cgroup"), Some(0));
        // In a tmpfs or the device directory: what lies below it.
        assert_eq!(present(b"/tmp/a/b"), Some(1));
        assert_eq!(present(b"/dev/mqueue/q"), Some(1));
        // The nearest mount above decides, not a farther one.
        assert_eq!(present(b"/tmp/a/b/c/d"), Some(3));
        assert_eq!(present(b"/usr/lib/x/y"), Some(3));
        // In a bind, a procfs or a cgroup filesystem: nothing.
        assert_eq!(present(b"/tmp/a/b/c/d/e/f"), Some(7));
        assert_eq!(present(b"/usr/lib/x"), Some(3));
        assert_eq!(present(b"/proc/sys/x"), Some(3));
        assert_eq!(present(b"/sys/fs/cgroup/x"), Some(4));
        // No such step.
        assert_eq!(components_that_must_exist(&plan, plan.steps().len()), None);
    }

    fn any_kind() -> impl Strategy<Value = MountKind> {
        prop_oneof![
            (0u32..4, any::<bool>(), any::<bool>()).prop_map(|(source, read_only, idmapped)| {
                MountKind::Bind {
                    source: SourceId(source),
                    read_only,
                    idmapped,
                }
            }),
            (0u16..0o2000).prop_map(|mode| MountKind::Tmpfs { mode }),
            Just(MountKind::Proc),
            Just(MountKind::Devices),
            Just(MountKind::Cgroup),
        ]
    }

    fn any_requests() -> impl Strategy<Value = Vec<MountRequest>> {
        prop::collection::vec(
            (any_box_path(), any_kind()).prop_map(|(target, kind)| MountRequest { target, kind }),
            0..6,
        )
    }

    /// Requests over a few short names, so that targets lie inside one
    /// another often.
    fn any_nested_requests() -> impl Strategy<Value = Vec<MountRequest>> {
        let name = prop_oneof![Just(b'a'), Just(b'b'), Just(b'c')];
        let target = prop::collection::vec(name, 1..5).prop_map(|names| {
            let mut spelled = Vec::new();
            for name in names {
                spelled.push(b'/');
                spelled.push(name);
            }
            BoxPath::parse(&spelled).unwrap()
        });
        prop::collection::vec(
            (target, any_kind()).prop_map(|(target, kind)| MountRequest { target, kind }),
            0..8,
        )
    }

    proptest! {
        /// M1, M2, M3 and M5 for every plan that is made.
        #[test]
        fn a_plan_is_the_requests_in_a_safe_order(
            requests in any_requests(),
            has_mount_map in any::<bool>(),
        ) {
            if let Ok(plan) = plan_mounts(requests.clone(), has_mount_map) {
                let steps = plan.steps();
                // M1: the same requests, as multisets.
                let mut wanted = requests.clone();
                wanted.sort();
                let mut got = steps.to_vec();
                got.sort();
                prop_assert_eq!(got, wanted);
                for (position, later) in steps.iter().enumerate() {
                    for earlier in &steps[..position] {
                        // M2: nothing earlier lies inside something later.
                        prop_assert!(!earlier.target.is_strictly_below(&later.target));
                        // M3: no target twice.
                        prop_assert!(earlier.target != later.target);
                    }
                    // M3: never the root.
                    prop_assert!(!later.target.is_root());
                    // M5.
                    if let MountKind::Bind { idmapped: true, .. } = later.kind {
                        prop_assert!(has_mount_map);
                    }
                }
            }
        }

        /// M6 for every plan of links that is made, over the mounts of the
        /// same root.
        #[test]
        fn planned_links_are_names_in_the_root_no_mount_is_under(
            requests in any_requests(),
            links in prop::collection::vec(
                (any_box_path(), prop::collection::vec(any::<u8>(), 0..6)),
                0..5,
            ),
        ) {
            if let Ok(mounts) = plan_mounts(requests, true) {
                let asked: Vec<LinkRequest> = links
                    .into_iter()
                    .map(|(place, text)| LinkRequest { place, text })
                    .collect();
                if let Ok(plan) = plan_links(asked.clone(), &mounts) {
                    prop_assert_eq!(plan.links(), asked.as_slice());
                    for (position, link) in plan.links().iter().enumerate() {
                        prop_assert_eq!(link.place.components().len(), 1);
                        prop_assert!(!link.text.is_empty() && !link.text.contains(&0));
                        for step in mounts.steps() {
                            prop_assert!(!step.target.starts_with(&link.place));
                        }
                        for earlier in &plan.links()[..position] {
                            prop_assert!(earlier.place != link.place);
                        }
                    }
                }
            }
        }

        /// M7 for every plan: a given terminal is the console in the device
        /// directory at `/dev`, with nothing at or below `/dev/console`, or
        /// it is refused; with none, nothing changes.
        #[test]
        fn a_given_terminal_is_the_console_or_refused(requests in any_requests()) {
            if let Ok(plan) = plan_mounts(requests, true) {
                prop_assert_eq!(plan_console(&plan, false), Ok(None));
                let console = BoxPath::parse(b"/dev/console").unwrap();
                match plan_console(&plan, true) {
                    Ok(Some(at)) => {
                        prop_assert_eq!(&plan.steps()[at].target, &BoxPath::parse(b"/dev").unwrap());
                        prop_assert_eq!(plan.steps()[at].kind, MountKind::Devices);
                        for step in plan.steps() {
                            prop_assert!(!step.target.starts_with(&console));
                        }
                    }
                    Ok(None) => prop_assert!(false, "a given terminal was dropped"),
                    Err(_) => {}
                }
            }
        }

        /// M8 for every plan that is made: the kernel's answer is what the
        /// shell decided for itself, and nothing above a target may be
        /// created.
        #[test]
        fn what_must_exist_is_what_the_shell_had(requests in any_nested_requests()) {
            if let Ok(plan) = plan_mounts(requests, true) {
                let steps = plan.steps();
                for at in 0..steps.len() {
                    let present = components_that_must_exist(&plan, at);
                    prop_assert_eq!(present, Some(present_as_the_shell_had_it(steps, at)));
                    for above in steps {
                        if steps[at].target.is_strictly_below(&above.target) {
                            prop_assert!(Some(above.target.depth()) <= present);
                        }
                    }
                }
                prop_assert_eq!(components_that_must_exist(&plan, steps.len()), None);
            }
        }

        /// M4: the outcome, plan or error, ignores the order of the requests.
        #[test]
        fn the_outcome_ignores_request_order(
            requests in any_requests(),
            has_mount_map in any::<bool>(),
        ) {
            let mut reversed = requests.clone();
            reversed.reverse();
            prop_assert_eq!(
                plan_mounts(requests, has_mount_map),
                plan_mounts(reversed, has_mount_map)
            );
        }
    }
}
